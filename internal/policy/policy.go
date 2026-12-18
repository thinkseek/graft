package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/nwverse/graft/internal/model"
)

type SecretRule struct {
	ID      string
	Pattern *regexp.Regexp
}

var defaultSecretRules = []SecretRule{
	{ID: "github-pat", Pattern: regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b`)},
	{ID: "anthropic-key", Pattern: regexp.MustCompile(`\bsk-ant-[A-Za-z0-9_-]{20,}\b`)},
	{ID: "openai-key", Pattern: regexp.MustCompile(`\bsk-(?:proj|live)-[A-Za-z0-9_-]{20,}\b`)},
	{ID: "aws-access-key", Pattern: regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)},
	{ID: "private-key-pem", Pattern: regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----`)},
}

var aiTrailerPattern = regexp.MustCompile(`(?im)^\s*(?:Co-Authored-By:\s*.*(?:claude|anthropic|openai|codex|gemini|copilot|cursor|antigravity)|Generated with\b)`)

// TrustedPolicy is constructed exclusively from RepoConfig + blobs read from the trusted base tree.
// Pure data & logic: zero IO and zero gitexec dependency.
type TrustedPolicy struct {
	CorePaths       []string
	ProtectedPaths  []string
	HotspotPaths    []string
	GeneratedGlobs  []string
	PrivacyLiterals []string
	RejectAITrailer bool
	PolicyHash      string
}

type repoPolicyOverlay struct {
	ProtectedPaths  []string `json:"protected_paths,omitempty"`
	HotspotPaths    []string `json:"hotspot_paths,omitempty"`
	GeneratedGlobs  []string `json:"generated_globs,omitempty"`
	PrivacyLiterals []string `json:"privacy_literals,omitempty"`
}

func BuildTrustedPolicy(cfg model.RepoConfig, corePathsRaw, gitAttrsRaw, overlayRaw string) TrustedPolicy {
	tp := TrustedPolicy{
		ProtectedPaths:  append([]string(nil), cfg.ProtectedPaths...),
		HotspotPaths:    append([]string(nil), cfg.HotspotPaths...),
		PrivacyLiterals: append([]string(nil), cfg.PrivacyLiterals...),
		RejectAITrailer: cfg.RejectAITrailer,
		GeneratedGlobs: []string{
			"*_gen.go",
			"*.pb.go",
			"package-lock.json",
			"pnpm-lock.yaml",
			"Cargo.lock",
			"*_baseline.json",
		},
	}
	if corePathsRaw != "" {
		tp.CorePaths = parseLineList(corePathsRaw)
	}
	if gitAttrsRaw != "" {
		tp.GeneratedGlobs = append(tp.GeneratedGlobs, parseGeneratedAttrs(gitAttrsRaw)...)
	}
	if overlayRaw != "" {
		var ov repoPolicyOverlay
		if json.Unmarshal([]byte(overlayRaw), &ov) == nil {
			tp.ProtectedPaths = append(tp.ProtectedPaths, ov.ProtectedPaths...)
			tp.HotspotPaths = append(tp.HotspotPaths, ov.HotspotPaths...)
			tp.GeneratedGlobs = append(tp.GeneratedGlobs, ov.GeneratedGlobs...)
			tp.PrivacyLiterals = append(tp.PrivacyLiterals, ov.PrivacyLiterals...)
		}
	}
	tp.CorePaths = dedupSort(tp.CorePaths)
	tp.ProtectedPaths = dedupSort(tp.ProtectedPaths)
	tp.HotspotPaths = dedupSort(tp.HotspotPaths)
	tp.GeneratedGlobs = dedupSort(tp.GeneratedGlobs)
	tp.PolicyHash = hashPolicy(tp)
	return tp
}

type BlastSummary struct {
	Modules        []string
	CorePaths      []string
	ProtectedPaths []string
	HotspotHits    []string
}

func AnalyzeBlast(tp TrustedPolicy, paths []string) BlastSummary {
	var bs BlastSummary
	modSet := map[string]bool{}
	for _, p := range paths {
		modSet[classifyModule(p)] = true
		if matchesAnyPrefixOrGlob(p, tp.CorePaths) {
			bs.CorePaths = append(bs.CorePaths, p)
		}
		if matchesAnyPrefixOrGlob(p, tp.ProtectedPaths) {
			bs.ProtectedPaths = append(bs.ProtectedPaths, p)
		}
		if matchesAnyPrefixOrGlob(p, tp.HotspotPaths) {
			bs.HotspotHits = append(bs.HotspotHits, p)
		}
	}
	for m := range modSet {
		bs.Modules = append(bs.Modules, m)
	}
	sort.Strings(bs.Modules)
	bs.CorePaths = dedupSort(bs.CorePaths)
	bs.ProtectedPaths = dedupSort(bs.ProtectedPaths)
	bs.HotspotHits = dedupSort(bs.HotspotHits)
	return bs
}

func IsMechanicalOnly(tp TrustedPolicy, paths []string) bool {
	if len(paths) == 0 {
		return false
	}
	for _, p := range paths {
		if !matchesAnyPrefixOrGlob(p, tp.GeneratedGlobs) {
			return false
		}
	}
	return true
}

// EvaluatePathPolicy checks protected-path guardrails and computes blast/warning metadata in Control Plane.
func EvaluatePathPolicy(tp TrustedPolicy, touchedPaths []string, allowProtected bool) model.PolicyVerdict {
	blast := AnalyzeBlast(tp, touchedPaths)
	if len(blast.ProtectedPaths) > 0 && !allowProtected {
		return model.PolicyVerdict{
			Kind:       model.PolicyReject,
			Code:       "protected_path",
			RuleID:     "trusted-base-guard",
			Summary:    "push modifies protected gate/constitution paths without -o allow-protected=true: " + strings.Join(blast.ProtectedPaths, ", "),
			Paths:      blast.ProtectedPaths,
			PolicyHash: tp.PolicyHash,
		}
	}
	v := model.PolicyVerdict{
		Kind:         model.PolicyAllow,
		CorePaths:    blast.CorePaths,
		BlastModules: blast.Modules,
		HotspotHits:  blast.HotspotHits,
		PolicyHash:   tp.PolicyHash,
	}
	if len(blast.CorePaths) > 0 {
		v.Warnings = append(v.Warnings, "core-paths touched ("+strings.Join(blast.CorePaths, ", ")+"): strict core review required")
	}
	if len(blast.HotspotHits) > 0 {
		v.Warnings = append(v.Warnings, "shared budget/ratchet hotspots touched: "+strings.Join(blast.HotspotHits, ", "))
	}
	return v
}

type ContentFinding struct {
	Allowed bool
	Code    string
	RuleID  string
	Summary string
	Paths   []string
}

// ScanContent executes inside Data Plane against quarantined commit messages and added diff lines.
func ScanContent(commitMsgs, unifiedDiff string, privacyLiterals []string, rejectAITrailer bool) ContentFinding {
	if commitMsgs != "" {
		if ruleID := matchSecret(commitMsgs, privacyLiterals); ruleID != "" {
			return ContentFinding{
				Allowed: false,
				Code:    "privacy_violation",
				RuleID:  ruleID,
				Summary: "commit message matched secret/privacy rule: " + ruleID,
			}
		}
		if rejectAITrailer && aiTrailerPattern.MatchString(commitMsgs) {
			return ContentFinding{
				Allowed: false,
				Code:    "ai_trailer",
				RuleID:  "zero-co-author-trailer",
				Summary: "commit message contains forbidden AI attribution / Co-Authored-By trailer",
			}
		}
	}
	curFile := ""
	for _, line := range strings.Split(unifiedDiff, "\n") {
		if strings.HasPrefix(line, "+++ b/") {
			curFile = strings.TrimPrefix(line, "+++ b/")
			continue
		}
		if !strings.HasPrefix(line, "+") || strings.HasPrefix(line, "+++") {
			continue
		}
		if ruleID := matchSecret(line[1:], privacyLiterals); ruleID != "" {
			return ContentFinding{
				Allowed: false,
				Code:    "privacy_violation",
				RuleID:  ruleID,
				Summary: "added content matched secret/privacy rule " + ruleID + " in " + curFile,
				Paths:   []string{curFile},
			}
		}
	}
	return ContentFinding{Allowed: true}
}

func matchSecret(text string, literals []string) string {
	for _, r := range defaultSecretRules {
		if r.Pattern.MatchString(text) {
			return r.ID
		}
	}
	for _, lit := range literals {
		if lit != "" && strings.Contains(text, lit) {
			return "private-literal"
		}
	}
	return ""
}

func parseLineList(raw string) []string {
	var out []string
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if fields := strings.Fields(line); len(fields) > 0 {
			out = append(out, fields[0])
		}
	}
	return out
}

func parseGeneratedAttrs(raw string) []string {
	var out []string
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.Contains(line, "linguist-generated=true") || strings.Contains(line, "linguist-generated ") {
			if fields := strings.Fields(line); len(fields) > 0 {
				out = append(out, fields[0])
			}
		}
	}
	return out
}

func classifyModule(p string) string {
	parts := strings.Split(strings.TrimPrefix(p, "./"), "/")
	if len(parts) == 1 {
		return "(root)"
	}
	if len(parts) >= 3 && parts[0] == "server" && parts[1] == "internal" {
		return "server/internal/" + parts[2]
	}
	if len(parts) >= 3 && parts[0] == "web" && parts[1] == "src" {
		return "web/src/" + parts[2]
	}
	if len(parts) >= 2 {
		return parts[0] + "/" + parts[1]
	}
	return parts[0]
}

func matchesAnyPrefixOrGlob(p string, rules []string) bool {
	base := path.Base(p)
	for _, r := range rules {
		if r == "" {
			continue
		}
		if strings.HasSuffix(r, "/") {
			if strings.HasPrefix(p, r) {
				return true
			}
			continue
		}
		if p == r || strings.HasPrefix(p, r+"/") {
			return true
		}
		if ok, _ := path.Match(r, p); ok {
			return true
		}
		if ok, _ := path.Match(r, base); ok {
			return true
		}
	}
	return false
}

func dedupSort(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

func hashPolicy(tp TrustedPolicy) string {
	h := sha256.New()
	raw, _ := json.Marshal(tp)
	h.Write(raw)
	return hex.EncodeToString(h.Sum(nil))[:16]
}
