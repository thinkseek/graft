package model

import (
	"fmt"
	"strings"
	"time"
)

// NodeRole is a closed sum type for graftd process roles.
type NodeRole string

const (
	RoleAllInOne     NodeRole = "all-in-one"
	RoleControlPlane NodeRole = "control-plane"
	RoleDataPlane    NodeRole = "data-plane"
)

func (r NodeRole) Valid() bool {
	return r == RoleAllInOne || r == RoleControlPlane || r == RoleDataPlane
}

// RepoModeKind is a closed sum type for repository authority mode.
type RepoModeKind string

const (
	ModeShadowReadOnly     RepoModeKind = "shadow_read_only"
	ModeShadowWriteThrough RepoModeKind = "shadow_write_through"
	ModePrimary            RepoModeKind = "primary"
)

func (m RepoModeKind) Valid() bool {
	return m == ModeShadowReadOnly || m == ModeShadowWriteThrough || m == ModePrimary
}

// DefaultHiddenRefPrefixes strips binary/evidence branches (311+ on nwverse/persona) from default Git views.
var DefaultHiddenRefPrefixes = []string{
	"refs/heads/artifacts/",
	"refs/heads/pr-assets/",
	"refs/heads/screenshots/",
	"refs/heads/evidence/",
	"refs/heads/assets/",
}

// DefaultProtectedPaths guards gate/constitution files against untrusted edits without explicit authorization.
var DefaultProtectedPaths = []string{
	"docs/SUPER_RULES.md",
	".github/",
	"scripts/hooks/",
	"schema/core-paths.txt",
}

// DefaultHotspotPaths highlights shared budgets/ratchets where concurrent PRs frequently cause main drift.
var DefaultHotspotPaths = []string{
	"web/src/startup-preload.ts",
	"web/package-lock.json",
	"server/internal/archguard/testdata/",
	"server/internal/assistant/testdata/prompt_sizes.json",
	"schema/module-classification.txt",
	"schema/core-paths.txt",
	"docs/README.md",
	"server/internal/i18n/",
	"server/internal/db/migrations/",
	"scripts/ci/",
}

type RepoConfig struct {
	Owner           string       `json:"owner"`
	Name            string       `json:"name"`
	DefaultBranch   string       `json:"default_branch"`
	Mode            RepoModeKind `json:"mode"`
	UpstreamURL     string       `json:"upstream_url,omitempty"`
	MirrorURL       string       `json:"mirror_url,omitempty"`
	BundleURI       string       `json:"bundle_uri,omitempty"` // Optional Git Protocol v2 bundle-uri (CDN/R2/LAN bootstrap).
	HideRefPrefixes []string     `json:"hide_ref_prefixes"`
	ProtectedPaths  []string     `json:"protected_paths"`
	HotspotPaths    []string     `json:"hotspot_paths"`
	PrivacyLiterals []string     `json:"privacy_literals,omitempty"`
	RejectAITrailer bool         `json:"reject_ai_trailer"`
	CreatedAt       time.Time    `json:"created_at"`
}

func (c RepoConfig) FullName() string { return c.Owner + "/" + c.Name }

func (c *RepoConfig) Normalize() error {
	if !ValidSegment(c.Owner) || !ValidSegment(c.Name) {
		return fmt.Errorf("invalid repo identity %q/%q", c.Owner, c.Name)
	}
	if c.DefaultBranch == "" {
		c.DefaultBranch = "main"
	}
	if c.Mode == "" {
		if c.UpstreamURL != "" {
			c.Mode = ModeShadowReadOnly
		} else {
			c.Mode = ModePrimary
		}
	}
	if !c.Mode.Valid() {
		return fmt.Errorf("invalid repo mode %q", c.Mode)
	}
	if c.HideRefPrefixes == nil {
		c.HideRefPrefixes = append([]string(nil), DefaultHiddenRefPrefixes...)
	}
	if c.ProtectedPaths == nil {
		c.ProtectedPaths = append([]string(nil), DefaultProtectedPaths...)
	}
	if c.HotspotPaths == nil {
		c.HotspotPaths = append([]string(nil), DefaultHotspotPaths...)
	}
	if c.CreatedAt.IsZero() {
		c.CreatedAt = time.Now().UTC()
	}
	return nil
}

// ValidSegment validates owner/repo path segments without path traversal.
func ValidSegment(s string) bool {
	if s == "" || len(s) > 100 || s == "." || s == ".." {
		return false
	}
	for _, r := range s {
		ok := (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') ||
			(r >= '0' && r <= '9') || r == '-' || r == '_' || r == '.'
		if !ok {
			return false
		}
	}
	return !strings.HasPrefix(s, ".") && !strings.HasSuffix(s, ".git")
}

// MergeabilityKind is a closed sum type (never GitHub's opaque UNKNOWN).
type MergeabilityKind string

const (
	MergeClean     MergeabilityKind = "clean"
	MergeConflict  MergeabilityKind = "conflict"
	MergeUnchecked MergeabilityKind = "unchecked"
)

type Mergeability struct {
	Kind           MergeabilityKind `json:"kind"`
	BaseOID        string           `json:"base_oid,omitempty"`
	HeadOID        string           `json:"head_oid,omitempty"`
	ResultTreeOID  string           `json:"result_tree_oid,omitempty"`
	ConflictPaths  []string         `json:"conflict_paths,omitempty"`
	MechanicalOnly bool             `json:"mechanical_only,omitempty"`
	Reason         string           `json:"reason,omitempty"`
}

// ChangeStateKind is a closed sum type for Change/PR lifecycle.
type ChangeStateKind string

const (
	ChangeOpen   ChangeStateKind = "open"
	ChangeQueued ChangeStateKind = "queued"
	ChangeMerged ChangeStateKind = "merged"
	ChangeClosed ChangeStateKind = "closed"
)

type PrincipalKind string

const (
	PrincipalHuman PrincipalKind = "human"
	PrincipalAgent PrincipalKind = "agent"
)

type Principal struct {
	Kind      PrincipalKind `json:"kind"`
	Login     string        `json:"login"`
	AgentID   string        `json:"agent_id,omitempty"`
	MachineID string        `json:"machine_id,omitempty"`
	SessionID string        `json:"session_id,omitempty"`
}

type Change struct {
	Number             int             `json:"number"`
	ChangeID           string          `json:"change_id"`
	Title              string          `json:"title"`
	SourceRef          string          `json:"source_ref"`
	TargetBranch       string          `json:"target_branch"`
	BaseOID            string          `json:"base_oid"`
	HeadOID            string          `json:"head_oid"`
	State              ChangeStateKind `json:"state"`
	Draft              bool            `json:"draft,omitempty"`
	Author             Principal       `json:"author"`
	ClaimIssue         string          `json:"claim_issue,omitempty"`
	TouchedPaths       []string        `json:"touched_paths,omitempty"`
	DeletedPaths       []string        `json:"deleted_paths,omitempty"`
	BlastModules       []string        `json:"blast_modules,omitempty"`
	CorePaths          []string        `json:"core_paths,omitempty"`
	HotspotHits        []string        `json:"hotspot_hits,omitempty"`
	ProtectedHits      []string        `json:"protected_hits,omitempty"`
	Mergeability       Mergeability    `json:"mergeability"`
	TrainPosition      int             `json:"train_position,omitempty"`
	SpeculativeTreeOID string          `json:"speculative_tree_oid,omitempty"`
	MergedCommitOID    string          `json:"merged_commit_oid,omitempty"`
	UpstreamURL        string          `json:"upstream_url,omitempty"`
	UpdatedAt          time.Time       `json:"updated_at"`
}

// LeaseScopeKind is a closed sum type for enforceable ownership scopes.
type LeaseScopeKind string

const (
	LeaseScopeIssue      LeaseScopeKind = "issue"
	LeaseScopePathPrefix LeaseScopeKind = "path_prefix"
)

func (k LeaseScopeKind) Valid() bool {
	return k == LeaseScopeIssue || k == LeaseScopePathPrefix
}

type Lease struct {
	ID         string         `json:"id"`
	ScopeKind  LeaseScopeKind `json:"scope_kind"`
	ScopeValue string         `json:"scope_value"`
	Holder     Principal      `json:"holder"`
	AcquiredAt time.Time      `json:"acquired_at"`
	ExpiresAt  time.Time      `json:"expires_at"`
}

// AttestationVerdictKind is a closed sum type for exact-head verification proofs.
type AttestationVerdictKind string

const (
	VerdictPass       AttestationVerdictKind = "pass"
	VerdictFail       AttestationVerdictKind = "fail"
	VerdictInfraError AttestationVerdictKind = "infra_error"
)

func (v AttestationVerdictKind) Valid() bool {
	return v == VerdictPass || v == VerdictFail || v == VerdictInfraError
}

type Attestation struct {
	ID             string                 `json:"id"`
	CheckID        string                 `json:"check_id"`
	BaseOID        string                 `json:"base_oid"`
	HeadOID        string                 `json:"head_oid"`
	PolicyHash     string                 `json:"policy_hash"`
	Verdict        AttestationVerdictKind `json:"verdict"`
	BaseAlsoFailed bool                   `json:"base_also_failed,omitempty"`
	DurationMS     int64                  `json:"duration_ms,omitempty"`
	Summary        string                 `json:"summary,omitempty"`
	ArtifactDigest string                 `json:"artifact_digest,omitempty"`
	RecordedAt     time.Time              `json:"recorded_at"`
}

type PolicyVerdictKind string

const (
	PolicyAllow  PolicyVerdictKind = "allow"
	PolicyReject PolicyVerdictKind = "reject"
)

type PolicyVerdict struct {
	Kind         PolicyVerdictKind `json:"kind"`
	Code         string            `json:"code,omitempty"`
	RuleID       string            `json:"rule_id,omitempty"`
	Summary      string            `json:"summary,omitempty"`
	Paths        []string          `json:"paths,omitempty"`
	Warnings     []string          `json:"warnings,omitempty"`
	CorePaths    []string          `json:"core_paths,omitempty"`
	BlastModules []string          `json:"blast_modules,omitempty"`
	HotspotHits  []string          `json:"hotspot_hits,omitempty"`
	PolicyHash   string            `json:"policy_hash"`
}

type OverlapPair struct {
	ChangeA        int      `json:"change_a"`
	ChangeB        int      `json:"change_b"`
	TitleA         string   `json:"title_a"`
	TitleB         string   `json:"title_b"`
	SharedPaths    []string `json:"shared_paths"`
	MergeConflict  bool     `json:"merge_conflict"`
	ConflictPaths  []string `json:"conflict_paths,omitempty"`
	MechanicalOnly bool     `json:"mechanical_only,omitempty"`
}

type HotspotContention struct {
	Hotspot string `json:"hotspot"`
	Changes []int  `json:"changes"`
}

type RadarReport struct {
	Repo              string              `json:"repo"`
	BaseBranch        string              `json:"base_branch"`
	BaseOID           string              `json:"base_oid"`
	ActiveChanges     int                 `json:"active_changes"`
	PairOverlaps      []OverlapPair       `json:"pair_overlaps"`
	HotspotContention []HotspotContention `json:"hotspot_contention"`
	GeneratedAt       time.Time           `json:"generated_at"`
}

type TrainEntryStatus string

const (
	TrainClean   TrainEntryStatus = "clean"
	TrainBlocked TrainEntryStatus = "blocked"
	TrainSkipped TrainEntryStatus = "skipped"
)

type TrainEntry struct {
	Position          int              `json:"position"`
	ChangeNumber      int              `json:"change_number"`
	ChangeID          string           `json:"change_id"`
	Title             string           `json:"title"`
	BaseOID           string           `json:"base_oid"`
	HeadOID           string           `json:"head_oid"`
	Status            TrainEntryStatus `json:"status"`
	CumulativeTreeOID string           `json:"cumulative_tree_oid,omitempty"`
	ConflictPaths     []string         `json:"conflict_paths,omitempty"`
	MechanicalOnly    bool             `json:"mechanical_only,omitempty"`
	HotspotHits       []string         `json:"hotspot_hits,omitempty"`
	Reason            string           `json:"reason,omitempty"`
}

type TrainReport struct {
	Repo              string           `json:"repo"`
	BaseBranch        string           `json:"base_branch"`
	BaseOID           string           `json:"base_oid"`
	FinalTreeOID      string           `json:"final_tree_oid"`
	CleanCount        int              `json:"clean_count"`
	BlockedCount      int              `json:"blocked_count"`
	CumulativeHotspot map[string][]int `json:"cumulative_hotspots,omitempty"`
	Entries           []TrainEntry     `json:"entries"`
	GeneratedAt       time.Time        `json:"generated_at"`
}

type ShadowStatus struct {
	Repo               string         `json:"repo"`
	UpstreamURL        string         `json:"upstream_url"`
	Mode               RepoModeKind   `json:"mode"`
	LastSyncAt         time.Time      `json:"last_sync_at"`
	LastError          string         `json:"last_error,omitempty"`
	BaseBranch         string         `json:"base_branch"`
	BaseOID            string         `json:"base_oid,omitempty"`
	UpstreamRefCount   int            `json:"upstream_ref_count"`
	KeptRefCount       int            `json:"kept_ref_count"`
	HiddenRefCount     int            `json:"hidden_ref_count"`
	HiddenPrefixCounts map[string]int `json:"hidden_prefix_counts,omitempty"`
	RepoDiskBytes      int64          `json:"repo_disk_bytes"`
	OpenPRCount        int            `json:"open_pr_count"`
	CleanPRCount       int            `json:"clean_pr_count"`
	ConflictPRCount    int            `json:"conflict_pr_count"`
	OverlapPairCount   int            `json:"overlap_pair_count"`
	HotspotContention  int            `json:"hotspot_contention"`
	TrainCleanCount    int            `json:"train_clean_count"`
	TrainBlockedCount  int            `json:"train_blocked_count"`
	PrunedPRRefs       int            `json:"pruned_pr_refs,omitempty"`
	ETagHit            bool           `json:"etag_hit,omitempty"`
	SyncDurationMS     int64          `json:"sync_duration_ms,omitempty"`
	Warnings           []string       `json:"warnings,omitempty"`
	DriftAlerts        []string       `json:"drift_alerts,omitempty"`
}

// ShadowSnapshot records one compact point-in-time observation for Phase 0 telemetry & drift hit-rate tracking (#37).
type ShadowSnapshot struct {
	SyncedAt          time.Time `json:"synced_at"`
	BaseOID           string    `json:"base_oid"`
	RepoDiskBytes     int64     `json:"repo_disk_bytes"`
	HiddenRefCount    int       `json:"hidden_ref_count"`
	OpenPRCount       int       `json:"open_pr_count"`
	ConflictPRCount   int       `json:"conflict_pr_count"`
	OverlapPairCount  int       `json:"overlap_pair_count"`
	HotspotContention int       `json:"hotspot_contention"`
	TrainCleanCount   int       `json:"train_clean_count"`
	TrainBlockedCount int       `json:"train_blocked_count"`
	ETagHit           bool      `json:"etag_hit,omitempty"`
	PrunedPRRefs      int       `json:"pruned_pr_refs,omitempty"`
	SyncDurationMS    int64     `json:"sync_duration_ms,omitempty"`
	AlertedPRs        []int     `json:"alerted_prs,omitempty"`
}

// DriftHitRecord tracks observed follow-ups on PRs that Graft previously flagged with conflict/hotspot alerts (#37).
type DriftHitRecord struct {
	ObservedAt     time.Time `json:"observed_at"`
	PRNumber       int       `json:"pr_number"`
	BaseOID        string    `json:"base_oid"`
	PreviousAlerts []string  `json:"previous_alerts"`
	Outcome        string    `json:"outcome"` // closed_or_merged_after_alert | conflict_resolved
}

// ShadowReport summarizes rolling Phase 0 telemetry & drift-prediction evidence for a shadowed repository (#37).
type ShadowReport struct {
	Repo               string           `json:"repo"`
	SamplesCount       int              `json:"samples_count"`
	WindowStart        time.Time        `json:"window_start,omitempty"`
	WindowEnd          time.Time        `json:"window_end,omitempty"`
	AvgSyncDurationMS  int64            `json:"avg_sync_duration_ms"`
	ETagHitCount       int              `json:"etag_hit_count"`
	ETagHitRate        float64          `json:"etag_hit_rate"`
	LatestDiskBytes    int64            `json:"latest_disk_bytes"`
	HiddenRefCount     int              `json:"hidden_ref_count"`
	TotalAlertedPRs    int              `json:"total_alerted_prs"`
	ConfirmedFollowups int              `json:"confirmed_followups"`
	RecentSnapshots    []ShadowSnapshot `json:"recent_snapshots,omitempty"`
	DriftLedger        []DriftHitRecord `json:"drift_ledger,omitempty"`
}

type ArtifactMeta struct {
	Digest       string    `json:"digest"`
	Filename     string    `json:"filename"`
	ContentType  string    `json:"content_type"`
	SizeBytes    int64     `json:"size_bytes"`
	ChangeNumber int       `json:"change_number,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
}

type Event struct {
	Seq  int64     `json:"seq"`
	Type string    `json:"type"`
	Repo string    `json:"repo"`
	At   time.Time `json:"at"`
	Data any       `json:"data,omitempty"`
}
