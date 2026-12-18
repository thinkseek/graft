package store

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/nwverse/graft/internal/model"
)

var (
	ErrNotFound      = errors.New("not found")
	ErrAlreadyExists = errors.New("already exists")
	ErrLeaseConflict = errors.New("lease conflict")
)

type RepoState struct {
	Config           model.RepoConfig     `json:"config"`
	NextChangeNumber int                  `json:"next_change_number"`
	Changes          []model.Change       `json:"changes,omitempty"`
	Leases           []model.Lease        `json:"leases,omitempty"`
	Attestations     []model.Attestation  `json:"attestations,omitempty"`
	Artifacts        []model.ArtifactMeta `json:"artifacts,omitempty"`
	Shadow           *model.ShadowStatus  `json:"shadow,omitempty"`
}

type Store struct {
	root   string
	mu     sync.RWMutex
	repos  map[string]*RepoState
	events map[string][]model.Event
	subs   map[string]map[chan model.Event]struct{}
	seq    int64
}

func Open(dataDir string) (*Store, error) {
	if err := os.MkdirAll(filepath.Join(dataDir, "repos"), 0o755); err != nil {
		return nil, err
	}
	s := &Store{
		root:   dataDir,
		repos:  map[string]*RepoState{},
		events: map[string][]model.Event{},
		subs:   map[string]map[chan model.Event]struct{}{},
	}
	if err := s.loadAll(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) RepoDir(owner, name string) string {
	return filepath.Join(s.root, "repos", owner, name)
}

func (s *Store) GitDir(owner, name string) string {
	return filepath.Join(s.RepoDir(owner, name), "repo.git")
}

func (s *Store) HooksDir(owner, name string) string {
	return filepath.Join(s.RepoDir(owner, name), "hooks")
}

func (s *Store) statePath(owner, name string) string {
	return filepath.Join(s.RepoDir(owner, name), "state.json")
}

func (s *Store) loadAll() error {
	reposRoot := filepath.Join(s.root, "repos")
	owners, err := os.ReadDir(reposRoot)
	if err != nil {
		return err
	}
	for _, ownerEntry := range owners {
		if !ownerEntry.IsDir() {
			continue
		}
		names, err := os.ReadDir(filepath.Join(reposRoot, ownerEntry.Name()))
		if err != nil {
			continue
		}
		for _, nameEntry := range names {
			if !nameEntry.IsDir() {
				continue
			}
			sp := s.statePath(ownerEntry.Name(), nameEntry.Name())
			raw, err := os.ReadFile(sp)
			if err != nil {
				continue
			}
			var st RepoState
			if err := json.Unmarshal(raw, &st); err != nil {
				return fmt.Errorf("corrupt state %s: %w", sp, err)
			}
			if st.NextChangeNumber <= 0 {
				st.NextChangeNumber = 1
			}
			s.repos[st.Config.FullName()] = &st
		}
	}
	return nil
}

func (s *Store) persistLocked(st *RepoState) error {
	dir := s.RepoDir(st.Config.Owner, st.Config.Name)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "state-*.json.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return err
	}
	return os.Rename(tmpName, s.statePath(st.Config.Owner, st.Config.Name))
}

func (s *Store) CreateRepo(cfg model.RepoConfig) (model.RepoConfig, error) {
	if err := cfg.Normalize(); err != nil {
		return model.RepoConfig{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	key := cfg.FullName()
	if _, exists := s.repos[key]; exists {
		return model.RepoConfig{}, ErrAlreadyExists
	}
	st := &RepoState{
		Config:           cfg,
		NextChangeNumber: 1,
	}
	if err := s.persistLocked(st); err != nil {
		return model.RepoConfig{}, err
	}
	s.repos[key] = st
	s.publishLocked(key, "repo.created", cfg)
	return cfg, nil
}

func (s *Store) GetRepo(owner, name string) (model.RepoConfig, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	st, ok := s.repos[owner+"/"+name]
	if !ok {
		return model.RepoConfig{}, ErrNotFound
	}
	return st.Config, nil
}

func (s *Store) ListRepos() []model.RepoConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]model.RepoConfig, 0, len(s.repos))
	for _, st := range s.repos {
		out = append(out, st.Config)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].FullName() < out[j].FullName() })
	return out
}

func (s *Store) UpsertChange(owner, name string, c model.Change) (model.Change, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := owner + "/" + name
	st, ok := s.repos[key]
	if !ok {
		return model.Change{}, ErrNotFound
	}
	if c.UpdatedAt.IsZero() {
		c.UpdatedAt = time.Now().UTC()
	}
	if c.TargetBranch == "" {
		c.TargetBranch = st.Config.DefaultBranch
	}
	if c.State == "" {
		c.State = model.ChangeOpen
	}
	for i := range st.Changes {
		matchNum := c.Number > 0 && st.Changes[i].Number == c.Number
		matchID := c.ChangeID != "" && st.Changes[i].ChangeID == c.ChangeID
		matchRef := c.Number == 0 && c.ChangeID == "" && c.SourceRef != "" &&
			st.Changes[i].SourceRef == c.SourceRef &&
			(st.Changes[i].State == model.ChangeOpen || st.Changes[i].State == model.ChangeQueued)
		if matchNum || matchID || matchRef {
			c.Number = st.Changes[i].Number
			if c.ChangeID == "" {
				c.ChangeID = st.Changes[i].ChangeID
			}
			st.Changes[i] = c
			if err := s.persistLocked(st); err != nil {
				return model.Change{}, err
			}
			s.publishLocked(key, "change.updated", c)
			return c, nil
		}
	}
	if c.Number <= 0 {
		c.Number = st.NextChangeNumber
		st.NextChangeNumber++
	} else if c.Number >= st.NextChangeNumber {
		st.NextChangeNumber = c.Number + 1
	}
	if c.ChangeID == "" {
		c.ChangeID = fmt.Sprintf("chg-%d", c.Number)
	}
	st.Changes = append(st.Changes, c)
	if err := s.persistLocked(st); err != nil {
		return model.Change{}, err
	}
	s.publishLocked(key, "change.created", c)
	return c, nil
}

func (s *Store) ListChanges(owner, name string, stateFilter model.ChangeStateKind) ([]model.Change, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	st, ok := s.repos[owner+"/"+name]
	if !ok {
		return nil, ErrNotFound
	}
	out := make([]model.Change, 0, len(st.Changes))
	for _, c := range st.Changes {
		if stateFilter != "" && c.State != stateFilter {
			continue
		}
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Number < out[j].Number })
	return out, nil
}

func (s *Store) GetChange(owner, name string, number int) (model.Change, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	st, ok := s.repos[owner+"/"+name]
	if !ok {
		return model.Change{}, ErrNotFound
	}
	for _, c := range st.Changes {
		if c.Number == number {
			return c, nil
		}
	}
	return model.Change{}, ErrNotFound
}

// AcquireLease enforces atomic, TTL-bounded ownership on an issue or path prefix (replaces manual Claim: comments).
func (s *Store) AcquireLease(owner, name string, req model.Lease, ttl time.Duration) (model.Lease, *model.Lease, error) {
	if !req.ScopeKind.Valid() || strings.TrimSpace(req.ScopeValue) == "" {
		return model.Lease{}, nil, fmt.Errorf("invalid lease scope")
	}
	if ttl <= 0 {
		ttl = 2 * time.Hour
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	key := owner + "/" + name
	st, ok := s.repos[key]
	if !ok {
		return model.Lease{}, nil, ErrNotFound
	}
	now := time.Now().UTC()
	active := st.Leases[:0]
	for _, l := range st.Leases {
		if l.ExpiresAt.After(now) {
			active = append(active, l)
		}
	}
	st.Leases = active

	for i := range st.Leases {
		existing := st.Leases[i]
		if !scopesOverlap(existing.ScopeKind, existing.ScopeValue, req.ScopeKind, req.ScopeValue) {
			continue
		}
		if sameHolder(existing.Holder, req.Holder) {
			st.Leases[i].ExpiresAt = now.Add(ttl)
			if err := s.persistLocked(st); err != nil {
				return model.Lease{}, nil, err
			}
			s.publishLocked(key, "lease.renewed", st.Leases[i])
			return st.Leases[i], nil, nil
		}
		conflict := existing
		return model.Lease{}, &conflict, ErrLeaseConflict
	}

	req.ID = fmt.Sprintf("lease-%d", now.UnixNano())
	req.AcquiredAt = now
	req.ExpiresAt = now.Add(ttl)
	st.Leases = append(st.Leases, req)
	if err := s.persistLocked(st); err != nil {
		return model.Lease{}, nil, err
	}
	s.publishLocked(key, "lease.acquired", req)
	return req, nil, nil
}

func (s *Store) ListActiveLeases(owner, name string) ([]model.Lease, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	st, ok := s.repos[owner+"/"+name]
	if !ok {
		return nil, ErrNotFound
	}
	now := time.Now().UTC()
	var out []model.Lease
	for _, l := range st.Leases {
		if l.ExpiresAt.After(now) {
			out = append(out, l)
		}
	}
	return out, nil
}

func (s *Store) ReleaseLease(owner, name, leaseID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := owner + "/" + name
	st, ok := s.repos[key]
	if !ok {
		return ErrNotFound
	}
	for i := range st.Leases {
		if st.Leases[i].ID == leaseID {
			removed := st.Leases[i]
			st.Leases = append(st.Leases[:i], st.Leases[i+1:]...)
			if err := s.persistLocked(st); err != nil {
				return err
			}
			s.publishLocked(key, "lease.released", removed)
			return nil
		}
	}
	return ErrNotFound
}

// CheckLeaseContention checks whether an incoming push conflicts with any active lease held by another actor.
func (s *Store) CheckLeaseContention(owner, name, claimIssue string, paths []string, holder model.Principal) ([]model.Lease, error) {
	leases, err := s.ListActiveLeases(owner, name)
	if err != nil {
		return nil, err
	}
	var conflicts []model.Lease
	for _, l := range leases {
		if sameHolder(l.Holder, holder) {
			continue
		}
		if l.ScopeKind == model.LeaseScopeIssue && claimIssue != "" && l.ScopeValue == claimIssue {
			conflicts = append(conflicts, l)
			continue
		}
		if l.ScopeKind == model.LeaseScopePathPrefix {
			for _, p := range paths {
				if strings.HasPrefix(p, l.ScopeValue) {
					conflicts = append(conflicts, l)
					break
				}
			}
		}
	}
	return conflicts, nil
}

// RecordAttestation binds verification proof strictly to (base_oid, head_oid, check_id, policy_hash)
// and automatically computes BaseAlsoFailed via O(1) lookup against base_oid attestations.
func (s *Store) RecordAttestation(owner, name string, att model.Attestation) (model.Attestation, error) {
	if !att.Verdict.Valid() || att.CheckID == "" || att.HeadOID == "" {
		return model.Attestation{}, fmt.Errorf("invalid attestation")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	key := owner + "/" + name
	st, ok := s.repos[key]
	if !ok {
		return model.Attestation{}, ErrNotFound
	}
	if att.RecordedAt.IsZero() {
		att.RecordedAt = time.Now().UTC()
	}
	if att.ID == "" {
		sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%s|%s|%d", att.CheckID, att.BaseOID, att.HeadOID, att.PolicyHash, att.RecordedAt.UnixNano())))
		att.ID = "att-" + hex.EncodeToString(sum[:8])
	}
	// Clean-main blame attribution: did the exact same check already fail on base_oid itself?
	if att.Verdict == model.VerdictFail && att.BaseOID != "" && att.BaseOID != att.HeadOID {
		if latestBase, ok := latestAttestationLocked(st.Attestations, att.BaseOID, att.CheckID); ok && latestBase.Verdict == model.VerdictFail {
			att.BaseAlsoFailed = true
		}
	}
	st.Attestations = append(st.Attestations, att)
	if err := s.persistLocked(st); err != nil {
		return model.Attestation{}, err
	}
	s.publishLocked(key, "attestation.recorded", att)
	return att, nil
}

// LatestAttestations returns the newest attestation per check_id for a head OID (fixing #34709 check-run superseding).
func (s *Store) LatestAttestations(owner, name, headOID, baseOID string) ([]model.Attestation, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	st, ok := s.repos[owner+"/"+name]
	if !ok {
		return nil, ErrNotFound
	}
	byCheck := map[string]model.Attestation{}
	for _, a := range st.Attestations {
		if a.HeadOID != headOID {
			continue
		}
		if baseOID != "" && a.BaseOID != "" && a.BaseOID != baseOID {
			continue
		}
		prev, exists := byCheck[a.CheckID]
		if !exists || a.RecordedAt.After(prev.RecordedAt) {
			byCheck[a.CheckID] = a
		}
	}
	out := make([]model.Attestation, 0, len(byCheck))
	for _, a := range byCheck {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CheckID < out[j].CheckID })
	return out, nil
}

// PutArtifact stores review screenshots/logs in content-addressed storage outside Git packfiles.
func (s *Store) PutArtifact(owner, name, filename, contentType string, changeNum int, data []byte) (model.ArtifactMeta, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := owner + "/" + name
	st, ok := s.repos[key]
	if !ok {
		return model.ArtifactMeta{}, ErrNotFound
	}
	sum := sha256.Sum256(data)
	digest := hex.EncodeToString(sum[:])
	artDir := filepath.Join(s.RepoDir(owner, name), "artifacts", digest[:2])
	if err := os.MkdirAll(artDir, 0o755); err != nil {
		return model.ArtifactMeta{}, err
	}
	artPath := filepath.Join(artDir, digest)
	if _, err := os.Stat(artPath); err != nil {
		if err := os.WriteFile(artPath, data, 0o644); err != nil {
			return model.ArtifactMeta{}, err
		}
	}
	meta := model.ArtifactMeta{
		Digest:       digest,
		Filename:     filename,
		ContentType:  contentType,
		SizeBytes:    int64(len(data)),
		ChangeNumber: changeNum,
		CreatedAt:    time.Now().UTC(),
	}
	st.Artifacts = append(st.Artifacts, meta)
	if err := s.persistLocked(st); err != nil {
		return model.ArtifactMeta{}, err
	}
	s.publishLocked(key, "artifact.stored", meta)
	return meta, nil
}

func (s *Store) GetArtifact(owner, name, digest string) ([]byte, model.ArtifactMeta, error) {
	if len(digest) != 64 {
		return nil, model.ArtifactMeta{}, ErrNotFound
	}
	s.mu.RLock()
	st, ok := s.repos[owner+"/"+name]
	if !ok {
		s.mu.RUnlock()
		return nil, model.ArtifactMeta{}, ErrNotFound
	}
	var meta model.ArtifactMeta
	found := false
	for _, a := range st.Artifacts {
		if a.Digest == digest {
			meta = a
			found = true
			break
		}
	}
	s.mu.RUnlock()
	if !found {
		return nil, model.ArtifactMeta{}, ErrNotFound
	}
	data, err := os.ReadFile(filepath.Join(s.RepoDir(owner, name), "artifacts", digest[:2], digest))
	if err != nil {
		return nil, model.ArtifactMeta{}, err
	}
	return data, meta, nil
}

func (s *Store) SetShadowStatus(owner, name string, status model.ShadowStatus) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := owner + "/" + name
	st, ok := s.repos[key]
	if !ok {
		return ErrNotFound
	}
	cp := status
	st.Shadow = &cp
	if err := s.persistLocked(st); err != nil {
		return err
	}
	s.publishLocked(key, "shadow.synced", cp)
	return nil
}

func (s *Store) GetShadowStatus(owner, name string) (model.ShadowStatus, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	st, ok := s.repos[owner+"/"+name]
	if !ok {
		return model.ShadowStatus{}, ErrNotFound
	}
	if st.Shadow == nil {
		return model.ShadowStatus{
			Repo:        st.Config.FullName(),
			UpstreamURL: st.Config.UpstreamURL,
			Mode:        st.Config.Mode,
			BaseBranch:  st.Config.DefaultBranch,
		}, nil
	}
	return *st.Shadow, nil
}

// Subscribe returns a channel receiving live repo events for SSE consumers (replaces polling).
func (s *Store) Subscribe(owner, name string) (<-chan model.Event, func()) {
	key := owner + "/" + name
	ch := make(chan model.Event, 32)
	s.mu.Lock()
	if s.subs[key] == nil {
		s.subs[key] = map[chan model.Event]struct{}{}
	}
	s.subs[key][ch] = struct{}{}
	s.mu.Unlock()
	return ch, func() {
		s.mu.Lock()
		delete(s.subs[key], ch)
		close(ch)
		s.mu.Unlock()
	}
}

func (s *Store) publishLocked(repoKey, typ string, data any) {
	s.seq++
	ev := model.Event{Seq: s.seq, Type: typ, Repo: repoKey, At: time.Now().UTC(), Data: data}
	hist := append(s.events[repoKey], ev)
	if len(hist) > 200 {
		hist = hist[len(hist)-200:]
	}
	s.events[repoKey] = hist
	for ch := range s.subs[repoKey] {
		select {
		case ch <- ev:
		default:
		}
	}
}

func latestAttestationLocked(all []model.Attestation, headOID, checkID string) (model.Attestation, bool) {
	var best model.Attestation
	found := false
	for _, a := range all {
		if a.HeadOID == headOID && a.CheckID == checkID {
			if !found || a.RecordedAt.After(best.RecordedAt) {
				best = a
				found = true
			}
		}
	}
	return best, found
}

func scopesOverlap(k1 model.LeaseScopeKind, v1 string, k2 model.LeaseScopeKind, v2 string) bool {
	if k1 != k2 {
		return false
	}
	if k1 == model.LeaseScopeIssue {
		return v1 == v2
	}
	return strings.HasPrefix(v1, v2) || strings.HasPrefix(v2, v1)
}

func sameHolder(a, b model.Principal) bool {
	if a.Login != b.Login {
		return false
	}
	if a.AgentID != "" || b.AgentID != "" {
		return a.AgentID == b.AgentID && a.SessionID == b.SessionID
	}
	return true
}
