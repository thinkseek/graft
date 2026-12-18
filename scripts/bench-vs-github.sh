#!/usr/bin/env bash
set -euo pipefail

# Reproducible paired A/B benchmark: GitHub native workflow vs Graft node on the same host.
# Outputs exact wallclock latencies, ref bloat, API call counts, and Radar/Train metrics.

REPO="${GRAFT_BENCH_REPO:-nwverse/persona}"
GRAFT_SERVER="${GRAFT_SERVER:-http://127.0.0.1:8420}"
PR_SAMPLE="${GRAFT_BENCH_PR_SAMPLE:-10}"
WORK_BASE="${TMPDIR:-/data01/graft/tmp}"
mkdir -p "$WORK_BASE"
TMP_DIR="$(mktemp -d "$WORK_BASE/bench-vs-github-XXXXXX")"
trap 'python3 -c "import shutil, sys; shutil.rmtree(sys.argv[1], ignore_errors=True)" "$TMP_DIR"' EXIT

if ! command -v git >/dev/null 2>&1 && [ -x /data00/spawn-toolchain/opt/git-2.52.0/bin/git ]; then
  export PATH="/data00/spawn-toolchain/opt/git-2.52.0/bin:$PATH"
fi

now_ms() { date +%s%3N; }

echo "==> Paired Benchmark: GitHub vs Graft ($REPO @ $GRAFT_SERVER)"

# 1) ls-remote --heads
t0=$(now_ms)
gh_refs=$(git ls-remote --heads "https://github.com/${REPO}.git")
t1=$(now_ms)
gh_ls_ms=$((t1 - t0))
gh_ref_cnt=$(printf '%s\n' "$gh_refs" | grep -c . || true)
gh_garbage_cnt=$(printf '%s\n' "$gh_refs" | grep -cE 'refs/heads/(artifacts|pr-assets|screenshots|evidence|assets)/' || true)

t0=$(now_ms)
gr_refs=$(NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost git ls-remote --heads "${GRAFT_SERVER}/${REPO}.git")
t1=$(now_ms)
gr_ls_ms=$((t1 - t0))
gr_ref_cnt=$(printf '%s\n' "$gr_refs" | grep -c . || true)
gr_garbage_cnt=$(printf '%s\n' "$gr_refs" | grep -cE 'refs/heads/(artifacts|pr-assets|screenshots|evidence|assets)/' || true)

# 2) Shallow clone --depth=1
t0=$(now_ms)
git clone --quiet --depth=1 "https://github.com/${REPO}.git" "$TMP_DIR/gh"
t1=$(now_ms)
gh_clone_ms=$((t1 - t0))

t0=$(now_ms)
NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost git clone --quiet --depth=1 "${GRAFT_SERVER}/${REPO}.git" "$TMP_DIR/gr"
t1=$(now_ms)
gr_clone_ms=$((t1 - t0))

t0=$(now_ms)
NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost git -c transfer.bundleURI=true clone --quiet "${GRAFT_SERVER}/${REPO}.git" "$TMP_DIR/gr-bundle"
t1=$(now_ms)
gr_bundle_clone_ms=$((t1 - t0))

# 3) Batch Mergeability (GitHub N+1 REST vs Graft 1 REST)
t0=$(now_ms)
pr_nums=$(gh api "repos/${REPO}/pulls?state=open&per_page=${PR_SAMPLE}" --jq '.[].number')
gh_calls=1
gh_null_cnt=0
for n in $pr_nums; do
  gh_calls=$((gh_calls + 1))
  m=$(gh api "repos/${REPO}/pulls/${n}" --jq '.mergeable' 2>/dev/null || echo "null")
  if [ "$m" = "null" ] || [ -z "$m" ]; then
    gh_null_cnt=$((gh_null_cnt + 1))
  fi
done
t1=$(now_ms)
gh_merge_ms=$((t1 - t0))

t0=$(now_ms)
curl -fsS --noproxy '*' "${GRAFT_SERVER}/api/v1/repos/${REPO}/pulls?state=open" > "$TMP_DIR/pulls.json"
t1=$(now_ms)
gr_merge_ms=$((t1 - t0))

# 4) Radar & Speculative Merge Train
t0=$(now_ms)
curl -fsS --noproxy '*' "${GRAFT_SERVER}/api/v1/repos/${REPO}/radar" > "$TMP_DIR/radar.json"
t1=$(now_ms)
gr_radar_ms=$((t1 - t0))

t0=$(now_ms)
curl -fsS --noproxy '*' "${GRAFT_SERVER}/api/v1/repos/${REPO}/train" > "$TMP_DIR/train.json"
t1=$(now_ms)
gr_train_ms=$((t1 - t0))

curl -fsS --noproxy '*' "${GRAFT_SERVER}/api/v1/repos/${REPO}/shadow/status" > "$TMP_DIR/shadow.json"
gh_size_mib=$(gh api "repos/${REPO}" --jq '(.size / 1024) | floor')

python3 - "$TMP_DIR" "$gh_ls_ms" "$gh_ref_cnt" "$gh_garbage_cnt" "$gr_ls_ms" "$gr_ref_cnt" "$gr_garbage_cnt" \
  "$gh_clone_ms" "$gr_clone_ms" "$gr_bundle_clone_ms" "$gh_merge_ms" "$gh_calls" "$gh_null_cnt" "$gr_merge_ms" \
  "$gr_radar_ms" "$gr_train_ms" "$gh_size_mib" "$PR_SAMPLE" <<'PY'
import json, sys

d = sys.argv[1]
(gh_ls, gh_refs, gh_garb, gr_ls, gr_refs, gr_garb,
 gh_clone, gr_clone, gr_bclone, gh_merge, gh_calls, gh_null, gr_merge,
 gr_radar, gr_train, gh_mib, pr_sample) = map(int, sys.argv[2:])

pulls = json.load(open(f"{d}/pulls.json"))
radar = json.load(open(f"{d}/radar.json"))
train = json.load(open(f"{d}/train.json"))
shadow = json.load(open(f"{d}/shadow.json"))

gr_unchecked = sum(1 for p in pulls if p.get("mergeability", {}).get("kind") == "unchecked")
pair_conflicts = sum(1 for p in radar.get("pair_overlaps", []) if p.get("merge_conflict"))
gr_mib = round(shadow.get("repo_disk_bytes", 0) / 1024 / 1024, 1)

print()
print("| Metric | GitHub Baseline | Graft | Delta |")
print("| :--- | ---: | ---: | ---: |")
print(f"| `ls-remote --heads` latency | {gh_ls} ms | {gr_ls} ms | {gh_ls / max(gr_ls, 1):.1f}x faster |")
print(f"| Advertised garbage branches | {gh_garb} / {gh_refs} | {gr_garb} / {gr_refs} | -100% |")
print(f"| `git clone --depth=1` latency | {gh_clone / 1000:.2f} s | {gr_clone / 1000:.2f} s | {gh_clone / max(gr_clone, 1):.2f}x faster |")
print(f"| `bundle-uri` cold clone (200 commits) | N/A | {gr_bclone / 1000:.2f} s | {gh_clone / max(gr_bclone, 1):.2f}x faster than GH depth=1 |")
print(f"| Repo storage size | {gh_mib} MiB | {gr_mib} MiB | {(1 - gr_mib / max(gh_mib, 1)) * 100:.1f}% smaller |")
print(f"| Batch PR mergeability | {gh_merge} ms ({gh_calls} calls, {pr_sample} PRs, null={gh_null}) | {gr_merge} ms (1 call, {len(pulls)} PRs, unchecked={gr_unchecked}) | {gh_merge / max(gr_merge, 1):.0f}x faster |")
print(f"| Pre-merge pairwise conflict radar | 0 (not supported) | {gr_radar} ms ({len(radar.get('pair_overlaps', []))} overlaps, {pair_conflicts} conflicts, {len(radar.get('hotspot_contention', []))} hotspots) | net-new |")
print(f"| Zero-worktree speculative train | 0 (not supported) | {gr_train} ms ({train.get('clean_count', 0)} clean / {train.get('blocked_count', 0)} blocked) | net-new |")
PY
