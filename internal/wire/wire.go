package wire

import (
	"context"
	"time"

	"github.com/nwverse/graft/internal/model"
)

const InternalTokenHeader = "X-Graft-Internal-Token"

type RepoKey struct {
	Owner string `json:"owner"`
	Name  string `json:"name"`
}

type Ref struct {
	Name string `json:"name"`
	OID  string `json:"oid"`
}

type CommitMeta struct {
	OID         string   `json:"oid"`
	TreeOID     string   `json:"tree_oid"`
	Parents     []string `json:"parents,omitempty"`
	AuthorName  string   `json:"author_name"`
	AuthorEmail string   `json:"author_email"`
	AuthorDate  string   `json:"author_date"`
	Subject     string   `json:"subject"`
	Body        string   `json:"body,omitempty"`
}

type EnsureRepoRequest struct {
	Owner         string `json:"owner"`
	Name          string `json:"name"`
	DefaultBranch string `json:"default_branch"`
	BundleURI     string `json:"bundle_uri,omitempty"`
}

type ResolveRefRequest struct {
	Owner  string   `json:"owner"`
	Name   string   `json:"name"`
	Rev    string   `json:"rev"`
	GitEnv []string `json:"git_env,omitempty"`
}

type ResolveRefResponse struct {
	OID   string `json:"oid,omitempty"`
	Found bool   `json:"found"`
}

type CommitInfoRequest struct {
	Owner  string   `json:"owner"`
	Name   string   `json:"name"`
	Rev    string   `json:"rev"`
	GitEnv []string `json:"git_env,omitempty"`
}

type DiffRequest struct {
	Owner  string   `json:"owner"`
	Name   string   `json:"name"`
	Base   string   `json:"base"`
	Head   string   `json:"head"`
	GitEnv []string `json:"git_env,omitempty"`
}

type DiffResponse struct {
	MergeBase string   `json:"merge_base,omitempty"`
	HasMB     bool     `json:"has_merge_base"`
	Added     []string `json:"added,omitempty"`
	Modified  []string `json:"modified,omitempty"`
	Deleted   []string `json:"deleted,omitempty"`
	All       []string `json:"all,omitempty"`
}

type ReadBlobRequest struct {
	Owner  string   `json:"owner"`
	Name   string   `json:"name"`
	Rev    string   `json:"rev"`
	Path   string   `json:"path"`
	GitEnv []string `json:"git_env,omitempty"`
}

type ReadBlobResponse struct {
	Content string `json:"content,omitempty"`
	Found   bool   `json:"found"`
}

// MergeTreeJob describes one in-memory ORT 3-way merge executed in batch via `git merge-tree --stdin`.
type MergeTreeJob struct {
	MergeBase string `json:"merge_base,omitempty"`
	TreeA     string `json:"tree_a"`
	TreeB     string `json:"tree_b"`
}

type MergeTreeResult struct {
	Clean         bool     `json:"clean"`
	TreeOID       string   `json:"tree_oid,omitempty"`
	ConflictPaths []string `json:"conflict_paths,omitempty"`
	Error         string   `json:"error,omitempty"`
}

type BatchMergeTreeRequest struct {
	Owner  string         `json:"owner"`
	Name   string         `json:"name"`
	GitEnv []string       `json:"git_env,omitempty"`
	Jobs   []MergeTreeJob `json:"jobs"`
}

type BatchMergeTreeResponse struct {
	Results []MergeTreeResult `json:"results"`
}

// ScanRequest runs secret/privacy/trailer inspection locally inside Data Plane quarantine so raw diffs never traverse CP.
type ScanRequest struct {
	Owner           string   `json:"owner"`
	Name            string   `json:"name"`
	BaseOID         string   `json:"base_oid"`
	HeadOID         string   `json:"head_oid"`
	PrivacyLiterals []string `json:"privacy_literals,omitempty"`
	RejectAITrailer bool     `json:"reject_ai_trailer"`
	GitEnv          []string `json:"git_env,omitempty"`
}

type ScanResponse struct {
	Allowed bool     `json:"allowed"`
	Code    string   `json:"code,omitempty"`
	RuleID  string   `json:"rule_id,omitempty"`
	Summary string   `json:"summary,omitempty"`
	Paths   []string `json:"paths,omitempty"`
}

type UpdateRefRequest struct {
	Owner          string `json:"owner"`
	Name           string `json:"name"`
	Ref            string `json:"ref"`
	NewOID         string `json:"new_oid"`
	ExpectedOldOID string `json:"expected_old_oid,omitempty"`
	FencingEpoch   uint64 `json:"fencing_epoch"`
}

type LandRequest struct {
	Owner         string `json:"owner"`
	Name          string `json:"name"`
	TargetBranch  string `json:"target_branch"`
	ExpectedBase  string `json:"expected_base"`
	HeadOID       string `json:"head_oid"`
	Actor         string `json:"actor"`
	CommitMessage string `json:"commit_message"`
	FencingEpoch  uint64 `json:"fencing_epoch"`
}

type LandResponse struct {
	Clean         bool     `json:"clean"`
	CommitOID     string   `json:"commit_oid,omitempty"`
	TreeOID       string   `json:"tree_oid,omitempty"`
	ConflictPaths []string `json:"conflict_paths,omitempty"`
}

type ShadowFetchRequest struct {
	Owner           string   `json:"owner"`
	Name            string   `json:"name"`
	UpstreamURL     string   `json:"upstream_url"`
	DefaultBranch   string   `json:"default_branch"`
	HideRefPrefixes []string `json:"hide_ref_prefixes"`
	ShallowDepth    int      `json:"shallow_depth"`
	FetchAllKept    bool     `json:"fetch_all_kept"`
	PRNumbers       []int    `json:"pr_numbers,omitempty"`
	FencingEpoch    uint64   `json:"fencing_epoch"`
}

type ShadowFetchResponse struct {
	BaseOID            string         `json:"base_oid"`
	UpstreamRefCount   int            `json:"upstream_ref_count"`
	KeptRefCount       int            `json:"kept_ref_count"`
	HiddenRefCount     int            `json:"hidden_ref_count"`
	HiddenPrefixCounts map[string]int `json:"hidden_prefix_counts,omitempty"`
	KeptRefs           []Ref          `json:"kept_refs,omitempty"`
	PRHeads            map[int]string `json:"pr_heads,omitempty"`
	PrunedPRRefs       int            `json:"pruned_pr_refs,omitempty"`
	PRFetchWarnings    []string       `json:"pr_fetch_warnings,omitempty"`
	RepoDiskBytes      int64          `json:"repo_disk_bytes"`
}

type MaintainRequest struct {
	Owner                 string `json:"owner"`
	Name                  string `json:"name"`
	DefaultBranch         string `json:"default_branch,omitempty"`
	ArtifactMaxAgeSeconds int64  `json:"artifact_max_age_seconds,omitempty"`
	RefreshBundle         bool   `json:"refresh_bundle,omitempty"`
}

type MaintainResponse struct {
	DiskBytesBefore     int64  `json:"disk_bytes_before"`
	DiskBytesAfter      int64  `json:"disk_bytes_after"`
	PacksBefore         int    `json:"packs_before"`
	PacksAfter          int    `json:"packs_after"`
	ArtifactsSwept      int    `json:"artifacts_swept"`
	ArtifactsBytesSwept int64  `json:"artifacts_bytes_swept"`
	CommitGraphWritten  bool   `json:"commit_graph_written"`
	BundleBytes         int64  `json:"bundle_bytes,omitempty"`
	BundleURI           string `json:"bundle_uri,omitempty"`
	DurationMS          int64  `json:"duration_ms"`
}

// AuthorizeGitRequest is sent by Data Plane to Control Plane on every Git Smart HTTP discovery/RPC.
type AuthorizeGitRequest struct {
	Owner   string `json:"owner"`
	Name    string `json:"name"`
	Service string `json:"service"` // git-upload-pack | git-receive-pack
	Actor   string `json:"actor"`
	View    string `json:"view"` // default | all
}

type AuthorizeGitResponse struct {
	Allowed         bool               `json:"allowed"`
	Reason          string             `json:"reason,omitempty"`
	DefaultBranch   string             `json:"default_branch"`
	Mode            model.RepoModeKind `json:"mode"`
	HideRefPrefixes []string           `json:"hide_ref_prefixes,omitempty"`
	BundleURI       string             `json:"bundle_uri,omitempty"`
}

type HookRefUpdate struct {
	OldOID  string `json:"old_oid"`
	NewOID  string `json:"new_oid"`
	RefName string `json:"ref_name"`
}

type HookRequest struct {
	Kind        string          `json:"kind"` // pre-receive | proc-receive | post-receive
	Repo        string          `json:"repo"`
	Actor       string          `json:"actor"`
	Updates     []HookRefUpdate `json:"updates"`
	PushOptions []string        `json:"push_options,omitempty"`
	GitEnv      []string        `json:"git_env,omitempty"`
}

type HookRefResult struct {
	RefName   string `json:"ref_name"`
	OK        bool   `json:"ok"`
	ActualRef string `json:"actual_ref,omitempty"`
	NewOID    string `json:"new_oid,omitempty"`
	Reason    string `json:"reason,omitempty"`
}

type HookResponse struct {
	Allowed  bool            `json:"allowed"`
	Messages []string        `json:"messages,omitempty"`
	Results  []HookRefResult `json:"results,omitempty"`
}

// DataPlaneClient is the sole boundary through which Control Plane invokes Git ODB, merge compute, and artifact IO.
type DataPlaneClient interface {
	EnsureRepo(ctx context.Context, req EnsureRepoRequest) error
	ListRefs(ctx context.Context, key RepoKey) ([]Ref, error)
	ResolveRef(ctx context.Context, req ResolveRefRequest) (ResolveRefResponse, error)
	CommitInfo(ctx context.Context, req CommitInfoRequest) (CommitMeta, error)
	Diff(ctx context.Context, req DiffRequest) (DiffResponse, error)
	ReadBlob(ctx context.Context, req ReadBlobRequest) (ReadBlobResponse, error)
	BatchMergeTree(ctx context.Context, req BatchMergeTreeRequest) (BatchMergeTreeResponse, error)
	ScanQuarantine(ctx context.Context, req ScanRequest) (ScanResponse, error)
	UpdateRef(ctx context.Context, req UpdateRefRequest) error
	Land(ctx context.Context, req LandRequest) (LandResponse, error)
	ShadowFetch(ctx context.Context, req ShadowFetchRequest) (ShadowFetchResponse, error)
	Maintain(ctx context.Context, req MaintainRequest) (MaintainResponse, error)
	WriteCOB(ctx context.Context, req COBWriteRequest) (COBWriteResponse, error)
	ListCOBs(ctx context.Context, req COBListRequest) (COBListResponse, error)
	SyncPeer(ctx context.Context, req PeerSyncRequest) (PeerSyncResponse, error)
	ApplyFailover(ctx context.Context, req FailoverRequest) (FailoverResponse, error)
	IngestBundle(ctx context.Context, req SpawnBundleIngestDPRequest) (SpawnBundleIngestDPResponse, error)
	PutArtifact(ctx context.Context, owner, name, filename, contentType string, changeNum int, data []byte) (model.ArtifactMeta, error)
	GetArtifact(ctx context.Context, owner, name, digest string) ([]byte, model.ArtifactMeta, error)
}

// ControlPlaneClient is the sole boundary through which Data Plane queries authorization and receive hooks.
type ControlPlaneClient interface {
	AuthorizeGit(ctx context.Context, req AuthorizeGitRequest) (AuthorizeGitResponse, error)
	HandleHook(ctx context.Context, req HookRequest) (HookResponse, error)
}

// PersonaPRStatus aligns directly with nwverse/persona `repositorywire.AdapterPRGetResult` + `DeliveryGateState`.
type PersonaPRStatus struct {
	Number        string    `json:"number"`
	CanonicalURL  string    `json:"canonical_url"`
	Title         string    `json:"title"`
	State         string    `json:"state"` // open | merged | closed
	Draft         bool      `json:"draft"`
	HeadSHA       string    `json:"head_sha"`
	HeadRef       string    `json:"head_ref"`
	BaseRef       string    `json:"base_ref"`
	BaseSHA       string    `json:"base_sha"`
	MergeCommit   string    `json:"merge_commit,omitempty"`
	Mergeable     string    `json:"mergeable"` // clean | conflict | unchecked (never opaque UNKNOWN)
	CIState       string    `json:"ci_state"`  // passed | failed | pending | unknown
	Author        string    `json:"author"`
	TrainPosition int       `json:"train_position,omitempty"`
	BlastModules  []string  `json:"blast_modules,omitempty"`
	HotspotHits   []string  `json:"hotspot_hits,omitempty"`
	UpdatedAt     time.Time `json:"updated_at"`
}
