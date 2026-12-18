package wire

import (
	"github.com/nwverse/graft/internal/federation"
	"github.com/nwverse/graft/internal/model"
)

// COBWriteRequest stores a verified signed COB into Data Plane's hidden `refs/graft/cob/<kind>/<id>` namespace.
type COBWriteRequest struct {
	Owner string               `json:"owner"`
	Name  string               `json:"name"`
	COB   federation.SignedCOB `json:"cob"`
}

type COBWriteResponse struct {
	RefName string `json:"ref_name"`
	BlobOID string `json:"blob_oid"`
}

type COBListRequest struct {
	Owner  string `json:"owner"`
	Name   string `json:"name"`
	Prefix string `json:"prefix,omitempty"` // default "refs/graft/cob/"
}

type COBListResponse struct {
	COBs []federation.SignedCOB `json:"cobs"`
}

// PeerSyncRequest pulls refs/heads/* and refs/graft/cob/* from a peer Graft node over standard Git Smart HTTP v2.
type PeerSyncRequest struct {
	Owner      string `json:"owner"`
	Name       string `json:"name"`
	PeerGitURL string `json:"peer_git_url"` // e.g. http://peer/all/owner/repo.git
}

type PeerSyncResponse struct {
	FetchedRefs int                    `json:"fetched_refs"`
	COBs        []federation.SignedCOB `json:"cobs"`
}

// FailoverRequest atomically advances Data Plane's persisted FencingEpoch watermark using a verified QuorumCert.
type FailoverRequest struct {
	Owner string                `json:"owner"`
	Name  string                `json:"name"`
	Cert  federation.QuorumCert `json:"cert"`
}

type FailoverResponse struct {
	PersistedTerm uint64 `json:"persisted_term"`
	NodeID        string `json:"node_id"`
	BootID        string `json:"boot_id"`
	LeaderPubKey  string `json:"leader_pub_key"`
}

// SpawnBundleIngestRequest mirrors thinkseek/spawn `AgentReturn` (base..head git bundle + SHA-256 + FencingToken)
// so any DB-blind `spawn-node` worker can deliver work directly into Graft's zero-worktree Reftable ODB.
type SpawnBundleIngestRequest struct {
	Owner        string                  `json:"owner"`
	Name         string                  `json:"name"`
	TaskID       string                  `json:"task_id"`
	Title        string                  `json:"title,omitempty"`
	TargetBranch string                  `json:"target_branch,omitempty"`
	BaseOID      string                  `json:"base_oid"`
	HeadOID      string                  `json:"head_oid"`
	BundleSHA256 string                  `json:"bundle_sha256"`
	BundleBase64 string                  `json:"bundle_base64"`
	Authority    federation.FencingToken `json:"authority"`
	Actor        string                  `json:"actor,omitempty"`
	SignedChange *federation.SignedCOB   `json:"signed_change,omitempty"`
}

type SpawnBundleIngestDPRequest struct {
	Owner        string `json:"owner"`
	Name         string `json:"name"`
	TargetRef    string `json:"target_ref"`
	BundleSHA256 string `json:"bundle_sha256"`
	BundleBytes  []byte `json:"bundle_bytes"`
	FencingEpoch uint64 `json:"fencing_epoch"`
}

type SpawnBundleIngestDPResponse struct {
	RefName string `json:"ref_name"`
	HeadOID string `json:"head_oid"`
}

type SpawnBundleIngestResponse struct {
	FencingVerdict federation.FencingVerdict `json:"fencing_verdict"`
	Change         model.Change              `json:"change"`
	COBRef         string                    `json:"cob_ref,omitempty"`
}

// FederationSyncResponse summarizes deterministic CRDT convergence after pulling from a peer Graft node.
type FederationSyncResponse struct {
	Repo            string `json:"repo"`
	PeerGitURL      string `json:"peer_git_url"`
	TotalCOBs       int    `json:"total_cobs"`
	ValidCOBs       int    `json:"valid_cobs"`
	RejectedCOBs    int    `json:"rejected_cobs"`
	ProjectedChange int    `json:"projected_changes"`
	ProjectedAttest int    `json:"projected_attestations"`
	StateDigest     string `json:"state_digest"`
}
