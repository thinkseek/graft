package federation

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

var (
	ErrInvalidSignature    = errors.New("invalid ed25519 signature")
	ErrUnauthorizedSigner  = errors.New("signer not authorized in .graft/delegates.json")
	ErrInsufficientQuorum  = errors.New("quorum threshold not met")
	ErrInvalidDelegates    = errors.New("invalid delegates configuration")
	ErrInvalidFencingToken = errors.New("invalid fencing token")
)

// KeyPair wraps an Ed25519 identity used by Graft nodes, Spawn workers, and Attesters (zero external deps).
type KeyPair struct {
	Public  ed25519.PublicKey
	Private ed25519.PrivateKey
}

func GenerateKeyPair() (KeyPair, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return KeyPair{}, err
	}
	return KeyPair{Public: pub, Private: priv}, nil
}

func (k KeyPair) PubKeyHex() string {
	return hex.EncodeToString(k.Public)
}

func (k KeyPair) Fingerprint() string {
	return FingerprintHex(k.PubKeyHex())
}

func FingerprintHex(pubHex string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(pubHex))))
	return "ed25519:" + hex.EncodeToString(sum[:8])
}

func SignHex(priv ed25519.PrivateKey, msg []byte) string {
	return hex.EncodeToString(ed25519.Sign(priv, msg))
}

func VerifyHex(pubHex string, msg []byte, sigHex string) error {
	pub, err := hex.DecodeString(strings.TrimSpace(pubHex))
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: malformed public key", ErrInvalidSignature)
	}
	sig, err := hex.DecodeString(strings.TrimSpace(sigHex))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return fmt.Errorf("%w: malformed signature", ErrInvalidSignature)
	}
	if !ed25519.Verify(ed25519.PublicKey(pub), msg, sig) {
		return ErrInvalidSignature
	}
	return nil
}

// NodeAuthority mirrors thinkseek/spawn crates/spawn-core/src/authority.rs::NodeAuthority 1:1.
type NodeAuthority struct {
	NodeID string `json:"node_id"`
	BootID string `json:"boot_id"`
}

func (n NodeAuthority) Valid() bool {
	return validID(n.NodeID) && validID(n.BootID)
}

func validID(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r <= 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// FencingToken mirrors thinkseek/spawn crates/spawn-core/src/authority.rs::FencingToken 1:1.
type FencingToken struct {
	NodeID     string `json:"node_id"`
	BootID     string `json:"boot_id"`
	LeaseEpoch uint64 `json:"lease_epoch"`
}

func (f FencingToken) Holder() NodeAuthority {
	return NodeAuthority{NodeID: f.NodeID, BootID: f.BootID}
}

// FencingVerdictKind is a closed sum type matching spawn-core::authority::FencingVerdict.
type FencingVerdictKind string

const (
	FencingAccepted     FencingVerdictKind = "accepted"
	FencingStaleEpoch   FencingVerdictKind = "stale_epoch"
	FencingStaleBoot    FencingVerdictKind = "stale_boot"
	FencingNodeMismatch FencingVerdictKind = "node_mismatch"
)

type FencingVerdict struct {
	Kind           FencingVerdictKind `json:"kind"`
	CurrentEpoch   uint64             `json:"current_epoch,omitempty"`
	ReportedEpoch  uint64             `json:"reported_epoch,omitempty"`
	CurrentBootID  string             `json:"current_boot_id,omitempty"`
	ReportedBootID string             `json:"reported_boot_id,omitempty"`
	HolderNodeID   string             `json:"holder_node_id,omitempty"`
	ReportedNodeID string             `json:"reported_node_id,omitempty"`
}

// Judge compares reported against the authoritative grant using spawn-core's exact precedence:
// node_id first, then boot_id, then lease_epoch.
func (f FencingToken) Judge(reported FencingToken) FencingVerdict {
	if !f.Holder().Valid() || f.NodeID != reported.NodeID {
		return FencingVerdict{
			Kind:           FencingNodeMismatch,
			HolderNodeID:   f.NodeID,
			ReportedNodeID: reported.NodeID,
		}
	}
	if f.BootID != reported.BootID {
		return FencingVerdict{
			Kind:           FencingStaleBoot,
			CurrentBootID:  f.BootID,
			ReportedBootID: reported.BootID,
		}
	}
	if f.LeaseEpoch != reported.LeaseEpoch {
		return FencingVerdict{
			Kind:          FencingStaleEpoch,
			CurrentEpoch:  f.LeaseEpoch,
			ReportedEpoch: reported.LeaseEpoch,
		}
	}
	return FencingVerdict{Kind: FencingAccepted}
}

// Delegate describes one trusted Ed25519 authority in trusted base `.graft/delegates.json`.
type Delegate struct {
	ID     string   `json:"id"`
	PubKey string   `json:"pub_key"`
	Roles  []string `json:"roles"` // sequencer | attester | delegate
}

// DelegatesConfig is the repository-anchored cryptographic trust root stored in trusted `base_oid` `.graft/delegates.json`.
type DelegatesConfig struct {
	Version         int        `json:"version"`
	Quorum          int        `json:"quorum"`
	SequencerPubKey string     `json:"sequencer_pub_key,omitempty"`
	Delegates       []Delegate `json:"delegates"`
}

func ParseDelegatesConfig(raw string) (DelegatesConfig, error) {
	var cfg DelegatesConfig
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return DelegatesConfig{}, fmt.Errorf("%w: %v", ErrInvalidDelegates, err)
	}
	if cfg.Version == 0 {
		cfg.Version = 1
	}
	if cfg.Quorum <= 0 || cfg.Quorum > len(cfg.Delegates) {
		return DelegatesConfig{}, fmt.Errorf("%w: invalid quorum %d for %d delegates", ErrInvalidDelegates, cfg.Quorum, len(cfg.Delegates))
	}
	seen := map[string]bool{}
	for i := range cfg.Delegates {
		pk := strings.ToLower(strings.TrimSpace(cfg.Delegates[i].PubKey))
		if _, err := hex.DecodeString(pk); err != nil || len(pk) != ed25519.PublicKeySize*2 {
			return DelegatesConfig{}, fmt.Errorf("%w: delegate %q invalid pub_key", ErrInvalidDelegates, cfg.Delegates[i].ID)
		}
		if seen[pk] {
			return DelegatesConfig{}, fmt.Errorf("%w: duplicate delegate pub_key", ErrInvalidDelegates)
		}
		seen[pk] = true
		cfg.Delegates[i].PubKey = pk
	}
	cfg.SequencerPubKey = strings.ToLower(strings.TrimSpace(cfg.SequencerPubKey))
	return cfg, nil
}

func (c DelegatesConfig) HasRole(pubHex, role string) bool {
	target := strings.ToLower(strings.TrimSpace(pubHex))
	for _, d := range c.Delegates {
		if d.PubKey != target {
			continue
		}
		if role == "" {
			return true
		}
		for _, r := range d.Roles {
			if r == role || r == "delegate" {
				return true
			}
		}
	}
	return false
}

// QuorumCert authorizes a new per-repo sequencer Term via >= Quorum Ed25519 delegate signatures.
type QuorumCert struct {
	Repo         string            `json:"repo"`
	Term         uint64            `json:"term"`
	NodeID       string            `json:"node_id"`
	BootID       string            `json:"boot_id"`
	LeaderPubKey string            `json:"leader_pub_key"`
	IssuedAt     time.Time         `json:"issued_at"`
	Signatures   map[string]string `json:"signatures"` // delegatePubKeyHex -> ed25519 sig hex
}

func (q QuorumCert) signingBytes() []byte {
	canon := fmt.Sprintf("graft:quorum-cert:v1|%s|%d|%s|%s|%s|%s",
		q.Repo, q.Term, q.NodeID, q.BootID,
		strings.ToLower(strings.TrimSpace(q.LeaderPubKey)),
		q.IssuedAt.UTC().Format(time.RFC3339Nano),
	)
	return []byte(canon)
}

func SignQuorumCert(q *QuorumCert, kp KeyPair) {
	if q.Signatures == nil {
		q.Signatures = map[string]string{}
	}
	q.LeaderPubKey = strings.ToLower(strings.TrimSpace(q.LeaderPubKey))
	q.Signatures[kp.PubKeyHex()] = SignHex(kp.Private, q.signingBytes())
}

func VerifyQuorumCert(cfg DelegatesConfig, q QuorumCert) error {
	if q.Term == 0 || !validID(q.NodeID) || !validID(q.BootID) {
		return fmt.Errorf("%w: invalid term or node authority", ErrInvalidFencingToken)
	}
	if !cfg.HasRole(q.LeaderPubKey, "sequencer") {
		return fmt.Errorf("%w: leader %s lacks sequencer role", ErrUnauthorizedSigner, FingerprintHex(q.LeaderPubKey))
	}
	msg := q.signingBytes()
	validCount := 0
	seen := map[string]bool{}
	for pub, sig := range q.Signatures {
		norm := strings.ToLower(strings.TrimSpace(pub))
		if seen[norm] || !cfg.HasRole(norm, "delegate") {
			continue
		}
		if VerifyHex(norm, msg, sig) == nil {
			seen[norm] = true
			validCount++
		}
	}
	if validCount < cfg.Quorum {
		return fmt.Errorf("%w: got %d valid delegate signatures, need %d", ErrInsufficientQuorum, validCount, cfg.Quorum)
	}
	return nil
}

// COBKind is a closed sum type for Git-native signed Collaborative Objects stored under `refs/graft/cob/<kind>/<id>`.
type COBKind string

const (
	COBChange      COBKind = "change"
	COBReview      COBKind = "review"
	COBAttestation COBKind = "attestation"
	COBQuorumCert  COBKind = "quorum_cert"
)

func (k COBKind) Valid() bool {
	return k == COBChange || k == COBReview || k == COBAttestation || k == COBQuorumCert
}

// SignedCOB is a deterministic, self-verifying collaborative metadata object replicated via standard Git refs.
type SignedCOB struct {
	Version      int             `json:"version"`
	Kind         COBKind         `json:"kind"`
	Repo         string          `json:"repo"`
	ID           string          `json:"id"`
	Seq          uint64          `json:"seq"`
	AuthorPubKey string          `json:"author_pub_key"`
	AuthorID     string          `json:"author_id,omitempty"`
	Timestamp    time.Time       `json:"timestamp"`
	Payload      json.RawMessage `json:"payload"`
	Signature    string          `json:"signature"`
}

func (c SignedCOB) RefName() string {
	return fmt.Sprintf("refs/graft/cob/%s/%s", c.Kind, c.ID)
}

func (c SignedCOB) signingBytes() ([]byte, error) {
	normPayload, err := canonicalJSON(c.Payload)
	if err != nil {
		return nil, err
	}
	payloadHash := sha256.Sum256(normPayload)
	canon := fmt.Sprintf("graft:cob:v1|%d|%s|%s|%s|%d|%s|%s|%s",
		c.Version, c.Kind, c.Repo, c.ID, c.Seq,
		strings.ToLower(strings.TrimSpace(c.AuthorPubKey)),
		c.Timestamp.UTC().Format(time.RFC3339Nano),
		hex.EncodeToString(payloadHash[:]),
	)
	return []byte(canon), nil
}

func SignCOB(c *SignedCOB, kp KeyPair) error {
	if c.Version == 0 {
		c.Version = 1
	}
	if c.Timestamp.IsZero() {
		c.Timestamp = time.Now().UTC()
	}
	c.AuthorPubKey = kp.PubKeyHex()
	msg, err := c.signingBytes()
	if err != nil {
		return err
	}
	c.Signature = SignHex(kp.Private, msg)
	return nil
}

func VerifyCOB(c SignedCOB) error {
	if !c.Kind.Valid() || !validID(c.ID) || c.Repo == "" {
		return fmt.Errorf("%w: invalid COB metadata", ErrInvalidSignature)
	}
	msg, err := c.signingBytes()
	if err != nil {
		return err
	}
	return VerifyHex(c.AuthorPubKey, msg, c.Signature)
}

// VerifyCOBAuthorized verifies both Ed25519 signature integrity and delegate role authorization against trusted `.graft/delegates.json`.
func VerifyCOBAuthorized(cfg DelegatesConfig, c SignedCOB, requiredRole string) error {
	if err := VerifyCOB(c); err != nil {
		return err
	}
	if !cfg.HasRole(c.AuthorPubKey, requiredRole) {
		return fmt.Errorf("%w: %s lacks role %q", ErrUnauthorizedSigner, FingerprintHex(c.AuthorPubKey), requiredRole)
	}
	return nil
}

// StateDigest computes a deterministic SHA-256 fingerprint of sorted COB identities + signatures
// to prove byte-level CRDT convergence across independent offline nodes.
func StateDigest(cobs []SignedCOB) string {
	cp := append([]SignedCOB(nil), cobs...)
	sort.Slice(cp, func(i, j int) bool {
		if cp[i].Kind != cp[j].Kind {
			return cp[i].Kind < cp[j].Kind
		}
		if cp[i].ID != cp[j].ID {
			return cp[i].ID < cp[j].ID
		}
		return cp[i].Seq < cp[j].Seq
	})
	h := sha256.New()
	for _, c := range cp {
		msg, _ := c.signingBytes()
		h.Write(msg)
		h.Write([]byte("|" + strings.ToLower(c.Signature) + "\n"))
	}
	return hex.EncodeToString(h.Sum(nil))
}

func canonicalJSON(raw json.RawMessage) ([]byte, error) {
	if len(raw) == 0 {
		return []byte("null"), nil
	}
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, err
	}
	// Go's encoding/json deterministically sorts all map keys recursively.
	return json.Marshal(v)
}
