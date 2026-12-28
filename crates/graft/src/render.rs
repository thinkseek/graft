//! Output formatting: Go-compatible indented JSON and human-readable reports.
//!
//! The Go CLI always prints the raw JSON response after `json.Indent`; the
//! Rust cutover adds human reports by default and keeps `--json` for exact
//! machine output. Every human formatter degrades to the pretty JSON when a
//! response uses an unexpected shape, so information is never silently lost.

use serde_json::Value;

use crate::args::Command;
use graft_core::text::short_oid;

/// Pretty-print a JSON body with two-space indentation, mirroring Go's
/// `json.Indent`; non-JSON bodies are returned verbatim.
pub fn pretty_json(body: &[u8]) -> String {
    match serde_json::from_slice::<Value>(body) {
        Ok(value) => match serde_json::to_string_pretty(&value) {
            Ok(text) => format!("{text}\n"),
            Err(_) => lossy(body),
        },
        Err(_) => lossy(body),
    }
}

fn lossy(body: &[u8]) -> String {
    let text = String::from_utf8_lossy(body);
    if text.ends_with('\n') {
        text.into_owned()
    } else {
        format!("{text}\n")
    }
}

/// Fall back to pretty JSON when a list-shaped response is actually an object.
fn json_fallback(value: &Value) -> String {
    pretty_json(&serde_json::to_vec(value).unwrap_or_default())
}

fn as_str<'a>(value: &'a Value, key: &str) -> &'a str {
    value.get(key).and_then(Value::as_str).unwrap_or("")
}

fn as_i64(value: &Value, key: &str) -> i64 {
    value
        .get(key)
        .and_then(|v| v.as_i64().or_else(|| v.as_u64().map(|u| u as i64)))
        .unwrap_or(0)
}

fn as_array<'a>(value: &'a Value, key: &str) -> &'a [Value] {
    value
        .get(key)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

/// Render a successful response for the given command.
pub fn render(command: &Command, body: &[u8], as_json: bool) -> String {
    if as_json {
        return pretty_json(body);
    }
    let value = match serde_json::from_slice::<Value>(body) {
        Ok(value) => value,
        Err(_) => return lossy(body),
    };
    match command {
        Command::RepoList(_) => render_repo_list(&value),
        Command::RepoCreate(_) => render_repo_mutation(&value, "Created"),
        Command::RepoUpdate(_) => render_repo_mutation(&value, "Updated"),
        Command::RepoDelete(_) => render_repo_delete(&value),
        Command::Metrics(_) => render_metrics(&value),
        Command::Changes(_) => render_changes(&value),
        Command::Change(_) => render_change(&value),
        Command::Radar(_) => render_radar(&value),
        Command::Train(_) => render_train(&value),
        Command::Land(_) => render_land(&value),
        Command::LeaseList(_) => render_lease_list(&value),
        Command::LeaseClaim(_) => render_lease_mutation(&value, "claimed"),
        Command::LeaseRenew(_) => render_lease_mutation(&value, "renewed"),
        Command::LeaseRelease(_) => render_lease_release(&value),
        Command::CheckRecord(_) => render_check_record(&value),
        Command::CheckList(_) => render_check_list(&value),
        Command::ArtifactPut(_) => render_artifact_put(&value),
        Command::ArtifactList(_) => render_artifact_list(&value),
        Command::ArtifactGet(_) | Command::ArtifactMigrateRefs(_) => json_fallback(&value),
        Command::EventsWatch(_) => String::new(),
        Command::ShadowSync(_) | Command::ShadowStatus(_) => render_shadow_status(&value),
        Command::ShadowReport(_) => render_shadow_report(&value),
        Command::Peer(_) => render_peer_status(&value),
        Command::Maintain(_) => render_maintain(&value),
        Command::Doctor(_) => render_doctor(&value),
        Command::Help | Command::Version => String::new(),
    }
}

/// Compact one-line representation of an SSE event for `graft events watch`.
#[must_use]
pub fn event_line(id: &str, kind: &str, data: &str) -> String {
    // Prefer the structured `type`/`repo` fields inside the data envelope.
    let mut label = kind.to_owned();
    let mut repo = String::new();
    let mut detail = String::new();
    if let Ok(v) = serde_json::from_str::<Value>(data) {
        if label.is_empty() {
            label = v
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or("event")
                .to_owned();
        }
        repo = as_str(&v, "repo").to_owned();
        if let Some(d) = v.get("data") {
            detail = compact_data(d);
        }
    }
    let mut line = if id.is_empty() {
        label.clone()
    } else {
        format!("#{id} {label}")
    };
    if !repo.is_empty() {
        line.push_str(&format!(" {repo}"));
    }
    if !detail.is_empty() {
        line.push_str(&format!(" — {detail}"));
    }
    line
}

fn compact_data(value: &Value) -> String {
    match value {
        Value::Object(map) => map
            .iter()
            .take(4)
            .map(|(k, v)| {
                let text = match v {
                    Value::String(s) => s.clone(),
                    other => other.to_string(),
                };
                format!("{k}={}", truncate(&text, 48))
            })
            .collect::<Vec<_>>()
            .join(" "),
        other => truncate(&other.to_string(), 120),
    }
}

fn truncate(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        text.to_owned()
    } else {
        let head: String = text.chars().take(max).collect();
        format!("{head}…")
    }
}

fn render_repo_list(value: &Value) -> String {
    let repos = match value.as_array() {
        Some(items) => items,
        None if value.is_null() => return "No repositories registered.\n".to_owned(),
        None => return json_fallback(value),
    };
    if repos.is_empty() {
        return "No repositories registered.\n".to_owned();
    }
    let mut out = String::new();
    for repo in repos {
        let owner = as_str(repo, "owner");
        let name = as_str(repo, "name");
        let mode = as_str(repo, "mode");
        let branch = as_str(repo, "default_branch");
        let upstream = as_str(repo, "upstream_url");
        out.push_str(&format!("{owner}/{name}"));
        if !mode.is_empty() {
            out.push_str(&format!("  [{mode}]"));
        }
        if !branch.is_empty() {
            out.push_str(&format!("  branch={branch}"));
        }
        if !upstream.is_empty() {
            out.push_str(&format!("  upstream={upstream}"));
        }
        out.push('\n');
    }
    out
}

fn render_repo_mutation(value: &Value, verb: &str) -> String {
    let owner = as_str(value, "owner");
    let name = as_str(value, "name");
    let mode = as_str(value, "mode");
    let branch = as_str(value, "default_branch");
    let mut out = format!("{verb} repository {owner}/{name}");
    if !mode.is_empty() {
        out.push_str(&format!(" ({mode})"));
    }
    if !branch.is_empty() {
        out.push_str(&format!(" on {branch}"));
    }
    out.push_str(".\n");
    out
}

fn render_changes(value: &Value) -> String {
    let changes = match value.as_array() {
        Some(items) => items,
        None if value.is_null() => return "No changes.\n".to_owned(),
        None => return json_fallback(value),
    };
    if changes.is_empty() {
        return "No changes.\n".to_owned();
    }
    let mut out = String::new();
    for change in changes {
        let number = as_i64(change, "number");
        let state = as_str(change, "state");
        let title = as_str(change, "title");
        let author = change
            .get("author")
            .and_then(|a| a.get("login"))
            .and_then(Value::as_str)
            .unwrap_or("");
        out.push_str(&format!("#{number:<5} [{state:<8}] {title}"));
        if !author.is_empty() {
            out.push_str(&format!("  ({author})"));
        }
        out.push('\n');
    }
    out
}

fn render_change(value: &Value) -> String {
    // GET /pulls/{n} returns {"change": {...}, "attestations": [...]}.
    let change = value.get("change").unwrap_or(value);
    let mut out = String::new();
    out.push_str(&format!(
        "Change #{} — {}\n",
        as_i64(change, "number"),
        as_str(change, "title")
    ));
    out.push_str(&format!("  state: {}\n", as_str(change, "state")));
    let author = change
        .get("author")
        .and_then(|a| a.get("login"))
        .and_then(Value::as_str)
        .unwrap_or("");
    if !author.is_empty() {
        out.push_str(&format!("  author: {author}\n"));
    }
    out.push_str(&format!(
        "  ref: {} -> {}\n",
        as_str(change, "source_ref"),
        as_str(change, "target_branch")
    ));
    let head = as_str(change, "head_oid");
    let base = as_str(change, "base_oid");
    if !head.is_empty() {
        out.push_str(&format!("  head: {}\n", short_oid(head)));
    }
    if !base.is_empty() {
        out.push_str(&format!("  base: {}\n", short_oid(base)));
    }
    let mergeability = change.get("mergeability");
    if let Some(kind) = mergeability
        .and_then(|m| m.get("kind"))
        .and_then(Value::as_str)
        .filter(|kind| !kind.is_empty())
    {
        out.push_str(&format!("  mergeability: {kind}\n"));
    }
    let train_position = as_i64(change, "train_position");
    if train_position != 0 {
        out.push_str(&format!("  train_position: {train_position}\n"));
    }
    let attestations = value.get("attestations").and_then(Value::as_array);
    if let Some(atts) = attestations
        && !atts.is_empty()
    {
        out.push_str(&format!("  attestations: {}\n", atts.len()));
    }
    out
}

fn render_radar(value: &Value) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "Radar for {}\n",
        if as_str(value, "repo").is_empty() {
            "-"
        } else {
            as_str(value, "repo")
        }
    ));
    out.push_str(&format!(
        "  active changes: {}\n",
        as_i64(value, "active_changes")
    ));
    let base = as_str(value, "base_oid");
    if !base.is_empty() {
        out.push_str(&format!("  base: {}\n", short_oid(base)));
    }
    let overlaps = as_array(value, "pair_overlaps");
    if !overlaps.is_empty() {
        out.push_str(&format!("  overlap pairs: {}\n", overlaps.len()));
        for pair in overlaps {
            let a = as_i64(pair, "change_a");
            let b = as_i64(pair, "change_b");
            let conflict = pair
                .get("merge_conflict")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let shared = as_array(pair, "shared_paths").len();
            let verdict = if conflict { "CONFLICT" } else { "overlap" };
            out.push_str(&format!(
                "    #{a} <> #{b}  {verdict}  shared_paths={shared}\n"
            ));
        }
    }
    let hotspots = as_array(value, "hotspot_contention");
    if !hotspots.is_empty() {
        out.push_str(&format!("  hotspot contention: {}\n", hotspots.len()));
        for spot in hotspots {
            let hotspot = as_str(spot, "hotspot");
            let changes = spot
                .get("changes")
                .and_then(Value::as_array)
                .map(|c| {
                    c.iter()
                        .filter_map(Value::as_i64)
                        .map(|n| format!("#{n}"))
                        .collect::<Vec<_>>()
                        .join(", ")
                })
                .unwrap_or_default();
            out.push_str(&format!("    {hotspot}: {changes}\n"));
        }
    }
    let dangling = as_array(value, "dangling_deletions");
    if !dangling.is_empty() {
        out.push_str(&format!("  dangling deletions: {}\n", dangling.len()));
        for item in dangling {
            let path = as_str(item, "deleted_path");
            let deleted_by = as_i64(item, "deleted_by");
            let referenced_by = as_i64(item, "referenced_by");
            let reason = item
                .get("reason")
                .map(|r| {
                    let kind = as_str(r, "kind");
                    let ref_path = as_str(r, "referencing_path");
                    if ref_path.is_empty() {
                        kind.to_string()
                    } else {
                        format!("{kind} ({ref_path})")
                    }
                })
                .unwrap_or_default();
            out.push_str(&format!(
                "    {path}: deleted by #{deleted_by}, referenced by #{referenced_by} [{reason}]\n"
            ));
        }
    }
    let budget = as_array(value, "budget_alerts");
    if !budget.is_empty() {
        out.push_str(&format!("  budget alerts: {}\n", budget.len()));
        for item in budget {
            let summary = as_str(item, "summary");
            out.push_str(&format!("    {summary}\n"));
        }
    }
    if overlaps.is_empty() && hotspots.is_empty() && dangling.is_empty() && budget.is_empty() {
        out.push_str("  no overlaps or hotspot contention detected.\n");
    }
    out
}

fn render_train(value: &Value) -> String {
    let mut out = String::new();
    out.push_str(&format!("Train for {}\n", as_str(value, "repo")));
    out.push_str(&format!(
        "  clean: {}  blocked: {}\n",
        as_i64(value, "clean_count"),
        as_i64(value, "blocked_count")
    ));
    let entries = as_array(value, "entries");
    for entry in entries {
        let position = as_i64(entry, "position");
        let number = as_i64(entry, "change_number");
        let status = as_str(entry, "status");
        let title = as_str(entry, "title");
        out.push_str(&format!("  {position}. #{number} [{status}] {title}\n"));
        if status == "blocked" {
            let reason = as_str(entry, "reason");
            if !reason.is_empty() {
                out.push_str(&format!("      reason: {reason}\n"));
            }
            let conflicts = as_array(entry, "conflict_paths");
            if !conflicts.is_empty() {
                let paths = conflicts
                    .iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(", ");
                out.push_str(&format!("      conflicts: {paths}\n"));
            }
        }
    }
    let final_tree = as_str(value, "final_tree_oid");
    if !final_tree.is_empty() {
        out.push_str(&format!("  final tree: {}\n", short_oid(final_tree)));
    }
    out
}

fn render_land(value: &Value) -> String {
    let number = as_i64(value, "number");
    let commit = as_str(value, "merged_commit_oid");
    let state = as_str(value, "state");
    let mut out = String::new();
    if number != 0 {
        out.push_str(&format!("Landed change #{number}"));
    } else {
        out.push_str("Land result");
    }
    if !state.is_empty() {
        out.push_str(&format!(" [{state}]"));
    }
    if !commit.is_empty() {
        out.push_str(&format!(" merge={}", short_oid(commit)));
    }
    out.push_str(".\n");
    out
}

fn render_lease_list(value: &Value) -> String {
    let leases = match value.as_array() {
        Some(items) => items,
        None if value.is_null() => return "No active leases.\n".to_owned(),
        None => return json_fallback(value),
    };
    if leases.is_empty() {
        return "No active leases.\n".to_owned();
    }
    let mut out = String::new();
    for lease in leases {
        let id = as_str(lease, "id");
        let kind = as_str(lease, "scope_kind");
        let scope = as_str(lease, "scope_value");
        let login = lease
            .get("holder")
            .and_then(|h| h.get("login"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let agent_id = lease
            .get("holder")
            .and_then(|h| h.get("agent_id"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let holder = match (login.is_empty(), agent_id.is_empty()) {
            (false, false) => format!("{login}/{agent_id}"),
            (false, true) => login.to_owned(),
            (true, false) => agent_id.to_owned(),
            (true, true) => "-".to_owned(),
        };
        let expires = as_str(lease, "expires_at");
        out.push_str(&format!("{id}  {kind}:{scope}  holder={holder}"));
        if !expires.is_empty() {
            out.push_str(&format!("  expires={expires}"));
        }
        out.push('\n');
    }
    out
}

fn render_lease_mutation(value: &Value, verb: &str) -> String {
    let id = as_str(value, "id");
    let kind = as_str(value, "scope_kind");
    let scope = as_str(value, "scope_value");
    let expires = as_str(value, "expires_at");
    let mut out = format!("Lease {id} {verb} for {kind}:{scope}");
    if !expires.is_empty() {
        out.push_str(&format!(" (expires {expires})"));
    }
    out.push_str(".\n");
    out
}

fn render_lease_release(value: &Value) -> String {
    if value
        .get("released")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        "Lease released.\n".to_owned()
    } else {
        json_fallback(value)
    }
}

fn render_check_record(value: &Value) -> String {
    let id = as_str(value, "id");
    let check = as_str(value, "check_id");
    let verdict = as_str(value, "verdict");
    let head = short_oid(as_str(value, "head_oid"));
    let mut out = format!("Recorded check {check} [{verdict}] on {head}");
    if !id.is_empty() {
        out.push_str(&format!(" (id={id})"));
    }
    out.push('\n');
    let summary = as_str(value, "summary");
    if !summary.is_empty() {
        out.push_str(&format!("  {summary}\n"));
    }
    out
}

fn render_check_list(value: &Value) -> String {
    let atts = match value.as_array() {
        Some(items) => items,
        None if value.is_null() => return "No attestations recorded.\n".to_owned(),
        None => return json_fallback(value),
    };
    if atts.is_empty() {
        return "No attestations recorded.\n".to_owned();
    }
    let mut out = String::new();
    out.push_str("CHECK   STATUS   HEAD        POLICY       SUMMARY\n");
    for att in atts {
        let check = as_str(att, "check_id");
        let verdict = as_str(att, "verdict");
        let head = short_oid(as_str(att, "head_oid"));
        let policy = short_oid(as_str(att, "policy_hash"));
        let summary = truncate(as_str(att, "summary"), 40);
        out.push_str(&format!(
            "{check:<8} {verdict:<8} {head:<11} {policy:<12} {summary}\n"
        ));
    }
    out
}

fn render_artifact_put(value: &Value) -> String {
    let digest = as_str(value, "digest");
    let name = as_str(value, "filename");
    let size = as_i64(value, "size_bytes");
    let ct = as_str(value, "content_type");
    let mut out = format!("Stored artifact {digest}");
    if !name.is_empty() {
        out.push_str(&format!(" ({name})"));
    }
    out.push_str(&format!(" {size} bytes"));
    if !ct.is_empty() {
        out.push_str(&format!(" type={ct}"));
    }
    out.push('\n');
    out
}

fn render_artifact_list(value: &Value) -> String {
    let arts = match value.as_array() {
        Some(items) => items,
        None if value.is_null() => return "No artifacts stored.\n".to_owned(),
        None => return json_fallback(value),
    };
    if arts.is_empty() {
        return "No artifacts stored.\n".to_owned();
    }
    let mut out = String::new();
    out.push_str("DIGEST        NAME             SIZE      TYPE\n");
    for art in arts {
        let digest = short_oid(as_str(art, "digest"));
        let name = truncate(as_str(art, "filename"), 16);
        let size = as_i64(art, "size_bytes");
        let ct = as_str(art, "content_type");
        out.push_str(&format!("{digest:<13} {name:<16} {size:<9} {ct}\n"));
    }
    out
}

fn render_shadow_status(value: &Value) -> String {
    let mut out = String::new();
    out.push_str(&format!("Shadow status for {}\n", as_str(value, "repo")));
    let mode = as_str(value, "mode");
    if !mode.is_empty() {
        out.push_str(&format!("  mode: {mode}\n"));
    }
    let last_sync = as_str(value, "last_sync_at");
    if !last_sync.is_empty() {
        out.push_str(&format!("  last_sync: {last_sync}\n"));
    }
    out.push_str(&format!(
        "  refs: upstream={} kept={} hidden={}\n",
        as_i64(value, "upstream_ref_count"),
        as_i64(value, "kept_ref_count"),
        as_i64(value, "hidden_ref_count")
    ));
    out.push_str(&format!(
        "  prs: open={} clean={} conflict={}\n",
        as_i64(value, "open_pr_count"),
        as_i64(value, "clean_pr_count"),
        as_i64(value, "conflict_pr_count")
    ));
    out.push_str(&format!(
        "  radar: overlaps={} hotspots={} train_clean={} train_blocked={}\n",
        as_i64(value, "overlap_pair_count"),
        as_i64(value, "hotspot_contention"),
        as_i64(value, "train_clean_count"),
        as_i64(value, "train_blocked_count")
    ));
    let last_error = as_str(value, "last_error");
    if !last_error.is_empty() {
        out.push_str(&format!("  last_error: {last_error}\n"));
    }
    out
}

/// Extract the `kind` tag of an internally-tagged enum field (e.g. `state`).
fn tag_kind(value: &Value, field: &str) -> String {
    match value.get(field) {
        Some(Value::Object(map)) => map
            .get("kind")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        Some(Value::String(s)) => s.clone(),
        _ => String::new(),
    }
}

/// Human table for `graft repo delete`.
fn render_repo_delete(value: &Value) -> String {
    let deleted = as_str(value, "deleted");
    if deleted.is_empty() {
        return json_fallback(value);
    }
    format!("Deleted {deleted} (CP state removed; bare ODB preserved).\n")
}

/// Concise daemon totals + per-repository metrics table for `graft metrics`.
fn render_metrics(value: &Value) -> String {
    let version = as_str(value, "version");
    let commit = as_str(value, "commit");
    let role = as_str(value, "role");
    let uptime = as_i64(value, "uptime_secs");
    let totals = value.get("totals").cloned().unwrap_or(Value::Null);
    let t = |key: &str| as_i64(&totals, key);

    let mut out = String::new();
    out.push_str(&format!(
        "Graft metrics  v{version} ({commit}) role={role} uptime={uptime}s\n"
    ));
    out.push_str(&format!(
        "Totals: fetches={} pushes={} queued={} lands={} (failed={}) train={} \
         peer_ok={} peer_fail={} peer_push={} ff={} diverged={} shadow_ok={} shadow_fail={}\n",
        t("git_fetches"),
        t("git_pushes"),
        t("changes_queued"),
        t("lands_ok"),
        t("lands_failed"),
        t("train_executes"),
        t("peer_reconcile_ok"),
        t("peer_reconcile_failed"),
        t("peer_pushes"),
        t("peer_fast_forwards"),
        t("peer_diverged"),
        t("shadow_sync_ok"),
        t("shadow_sync_failed"),
    ));

    let repos = as_array(value, "repos");
    if repos.is_empty() {
        out.push_str("No repositories registered.\n");
    } else {
        out.push('\n');
        out.push_str(&format!(
            "{:<20} {:<15} {:<12} {:<10} {:>5} {:>5} {:>5} {:>5} {:>6}\n",
            "REPO", "MODE", "PEER", "RELATION", "FAILS", "FETCH", "PUSH", "LAND", "PSYNC"
        ));
        for repo in repos {
            let name = as_str(repo, "repo");
            let mode = as_str(repo, "mode");
            let counters = repo.get("counters").cloned().unwrap_or(Value::Null);
            let c = |key: &str| as_i64(&counters, key);
            let peer_syncs = c("peer_reconcile_ok") + c("peer_reconcile_failed");
            let (peer_state, relation, failures) = match repo.get("peer") {
                Some(peer) if !peer.is_null() => (
                    tag_kind(peer, "state"),
                    tag_kind(peer, "relation"),
                    as_i64(peer, "consecutive_failures"),
                ),
                _ => ("-".to_string(), "-".to_string(), 0),
            };
            out.push_str(&format!(
                "{:<20} {:<15} {:<12} {:<10} {:>5} {:>5} {:>5} {:>5} {:>6}\n",
                truncate(name, 20),
                mode,
                if peer_state.is_empty() {
                    "-"
                } else {
                    &peer_state
                },
                if relation.is_empty() { "-" } else { &relation },
                failures,
                c("git_fetches"),
                c("git_pushes"),
                c("lands_ok"),
                peer_syncs,
            ));
        }
    }

    let unhealthy = as_array(value, "unhealthy_peers");
    if unhealthy.is_empty() {
        out.push_str("\nUnhealthy peers: none\n");
    } else {
        let names: Vec<&str> = unhealthy.iter().filter_map(Value::as_str).collect();
        out.push_str(&format!("\nUnhealthy peers: {}\n", names.join(", ")));
    }
    out
}

/// Compact human table for a [`PeerStatus`](graft_core::model::PeerStatus).
fn render_peer_status(value: &Value) -> String {
    let repo = as_str(value, "repo");
    let state = tag_kind(value, "state");
    let relation = tag_kind(value, "relation");
    let branch = as_str(value, "branch");
    let local = as_str(value, "local_oid");
    let peer = as_str(value, "peer_oid");
    let synced = as_str(value, "last_synced_oid");
    let failures = as_i64(value, "consecutive_failures");
    let mut out = String::new();
    out.push_str(&format!("Peer status for {repo}\n"));
    // Compact aligned table.
    out.push_str(&format!(
        "{:<14} {:<14} {:<10} {:>8}\n",
        "STATE", "RELATION", "BRANCH", "FAILS"
    ));
    out.push_str(&format!(
        "{:<14} {:<14} {:<10} {:>8}\n",
        if state.is_empty() { "idle" } else { &state },
        if relation.is_empty() {
            "empty_both"
        } else {
            &relation
        },
        if branch.is_empty() { "main" } else { &branch },
        failures
    ));
    out.push('\n');
    let fmt_oid = |oid: &str| -> String {
        if oid.is_empty() {
            "-".to_string()
        } else {
            short_oid(oid)
        }
    };
    out.push_str(&format!("  local : {}\n", fmt_oid(local)));
    out.push_str(&format!("  peer  : {}\n", fmt_oid(peer)));
    out.push_str(&format!("  synced: {}\n", fmt_oid(synced)));
    let last_sync = as_str(value, "last_sync_at");
    if !last_sync.is_empty() {
        out.push_str(&format!("  at    : {last_sync}\n"));
    }
    let staged = as_str(value, "staged_oid");
    if !staged.is_empty() {
        let staged_at = as_str(value, "staged_at");
        if staged_at.is_empty() {
            out.push_str(&format!("  staged: {}\n", fmt_oid(staged)));
        } else {
            out.push_str(&format!(
                "  staged: {} (since {staged_at})\n",
                fmt_oid(staged)
            ));
        }
    }
    let archive = as_str(value, "diverged_archive_ref");
    if !archive.is_empty() {
        out.push_str(&format!("  archive: {archive}\n"));
        out.push_str(&format!(
            "  diverged change: #{}\n",
            as_i64(value, "diverged_change_number")
        ));
    }
    let error = as_str(value, "last_error");
    if !error.is_empty() {
        out.push_str(&format!("  error : {error}\n"));
    }
    out
}

fn render_shadow_report(value: &Value) -> String {
    let mut out = String::new();
    let basis = value
        .get("observation_basis")
        .and_then(|v| v.get("kind"))
        .and_then(Value::as_str)
        .unwrap_or("passive_shadow_correlation");
    out.push_str(&format!("Shadow report for {}\n", as_str(value, "repo")));
    if basis == "passive_shadow_correlation" {
        out.push_str(
            "  observation basis: passive_shadow_correlation (read-only; no causal interception)\n",
        );
    } else {
        out.push_str(&format!("  observation basis: {basis}\n"));
    }
    out.push_str(&format!("  samples: {}\n", as_i64(value, "samples_count")));
    out.push_str(&format!(
        "  avg sync duration: {} ms\n",
        as_i64(value, "avg_sync_duration_ms")
    ));
    out.push_str(&format!(
        "  etag hits: {} (rate {:.2})\n",
        as_i64(value, "etag_hit_count"),
        value
            .get("etag_hit_rate")
            .and_then(Value::as_f64)
            .unwrap_or(0.0)
    ));
    out.push_str(&format!(
        "  latest disk bytes: {}\n",
        as_i64(value, "latest_disk_bytes")
    ));
    out.push_str(&format!(
        "  alerted PRs: {} confirmed follow-ups: {}\n",
        as_i64(value, "total_alerted_prs"),
        as_i64(value, "confirmed_followups")
    ));
    let pred_hits = as_i64(value, "predicted_hits");
    let false_pos = as_i64(value, "false_positives");
    let classified = as_i64(value, "classified_followup_count");
    let confirmed = as_i64(value, "confirmed_followups");
    let legacy = as_i64(value, "legacy_followup_count");
    let obs_pre_cnt = as_i64(value, "observed_pre_merge_resolution_count");
    let obs_pre_rate = value
        .get("observed_pre_merge_resolution_rate")
        .and_then(Value::as_f64)
        .unwrap_or(0.0);
    let early_cnt = as_i64(value, "early_interception_count");
    let hit_rate = value
        .get("prediction_hit_rate")
        .and_then(Value::as_f64)
        .unwrap_or(0.0);
    let hit_rate_all = value
        .get("prediction_hit_rate_all_followups")
        .and_then(Value::as_f64)
        .unwrap_or(0.0);
    let early_rate = value
        .get("early_interception_rate")
        .and_then(Value::as_f64)
        .unwrap_or(0.0);
    if value.get("prediction_hit_rate").is_some() || pred_hits > 0 || false_pos > 0 {
        out.push_str(&format!(
            "  prediction hit rate (classified): {:.1}% (hits={} false_positives={} classified={}/{} legacy={} all_followups={:.1}%)\n",
            hit_rate * 100.0,
            pred_hits,
            false_pos,
            classified,
            confirmed,
            legacy,
            hit_rate_all * 100.0
        ));
        out.push_str(&format!(
            "  observed pre-merge resolution: {:.1}% ({}/{})\n",
            obs_pre_rate * 100.0,
            obs_pre_cnt,
            confirmed
        ));
        if basis == "passive_shadow_correlation" {
            out.push_str(&format!(
                "  causal early interception: {:.1}% ({}/{}, passive shadow)\n",
                early_rate * 100.0,
                early_cnt,
                confirmed
            ));
        } else {
            out.push_str(&format!(
                "  causal early interception: {:.1}% ({}/{})\n",
                early_rate * 100.0,
                early_cnt,
                confirmed
            ));
        }
        out.push_str(&format!(
            "  outcomes: resolved={} closed={} regression={} merged_fix={} merged_unchanged={} legacy={}\n",
            as_i64(value, "resolved_before_merge_count"),
            as_i64(value, "closed_without_merge_count"),
            as_i64(value, "main_regression_confirmed_count"),
            as_i64(value, "merged_after_fix_count"),
            as_i64(value, "merged_unchanged_count"),
            legacy
        ));
    }
    let ledger = as_array(value, "drift_ledger");
    if !ledger.is_empty() {
        out.push_str(&format!("  drift records: {}\n", ledger.len()));
    }
    out
}

fn render_maintain(value: &Value) -> String {
    let mut out = String::new();
    out.push_str("Maintenance complete.\n");
    out.push_str(&format!(
        "  disk: {} -> {} bytes\n",
        as_i64(value, "disk_bytes_before"),
        as_i64(value, "disk_bytes_after")
    ));
    out.push_str(&format!(
        "  packs: {} -> {}\n",
        as_i64(value, "packs_before"),
        as_i64(value, "packs_after")
    ));
    out.push_str(&format!(
        "  artifacts swept: {} ({} bytes)\n",
        as_i64(value, "artifacts_swept"),
        as_i64(value, "artifacts_bytes_swept")
    ));
    let graph = value
        .get("commit_graph_written")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    out.push_str(&format!("  commit graph written: {graph}\n"));
    let bundle_bytes = as_i64(value, "bundle_bytes");
    if bundle_bytes != 0 {
        out.push_str(&format!("  bundle bytes: {bundle_bytes}\n"));
    }
    let bundle_uri = as_str(value, "bundle_uri");
    if !bundle_uri.is_empty() {
        out.push_str(&format!("  bundle uri: {bundle_uri}\n"));
    }
    out.push_str(&format!(
        "  duration: {} ms\n",
        as_i64(value, "duration_ms")
    ));
    out
}

fn render_doctor(value: &Value) -> String {
    let checks = as_array(value, "checks");
    let mut out = String::new();
    for check in checks {
        let name = as_str(check, "name");
        let ok = check.get("ok").and_then(Value::as_bool).unwrap_or(false);
        let detail = as_str(check, "detail");
        let label = if ok { "PASS" } else { "FAIL" };
        out.push_str(&format!("  [{label}] {name}"));
        if !detail.is_empty() {
            out.push_str(&format!(" — {detail}"));
        }
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::args::{DoctorArgs, GlobalOpts};

    fn global(json: bool) -> GlobalOpts {
        GlobalOpts {
            server: "http://127.0.0.1:8420".to_owned(),
            actor: String::new(),
            token: String::new(),
            json,
        }
    }

    #[test]
    fn pretty_json_matches_indented_shape() {
        let out = pretty_json(br#"{"b":1,"a":[1,2]}"#);
        assert!(out.contains("\"b\": 1"));
        assert!(out.contains("\"a\": ["));
        assert!(out.ends_with('\n'));
    }

    #[test]
    fn pretty_json_passes_through_non_json() {
        assert_eq!(pretty_json(b"not json"), "not json\n");
    }

    #[test]
    fn render_peer_status_compact_table_reads_tagged_enums() {
        let body = serde_json::json!({
            "repo": "o/r",
            "branch": "main",
            "state": {"kind": "diverged"},
            "relation": {"kind": "diverged", "merge_base": "b".repeat(40)},
            "local_oid": "a".repeat(40),
            "peer_oid": "c".repeat(40),
            "last_synced_oid": "b".repeat(40),
            "consecutive_failures": 2,
            "diverged_archive_ref": "refs/graft/peer-diverged/main/1700-cccccccc",
            "diverged_change_number": 7,
            "last_error": "boom"
        });
        let out = render_peer_status(&body);
        assert!(out.contains("Peer status for o/r"));
        assert!(out.contains("diverged"));
        assert!(out.contains("STATE"));
        assert!(out.contains("RELATION"));
        assert!(out.contains("2"));
        assert!(out.contains("refs/graft/peer-diverged/main/1700-cccccccc"));
        assert!(out.contains("#7"));
        assert!(out.contains("boom"));
        // OIDs are compacted to 12 chars.
        assert!(out.contains(&"a".repeat(12)));
        assert!(!out.contains(&"a".repeat(40)));
    }

    #[test]
    fn render_peer_status_handles_multibyte_utf8_oids_without_panic() {
        let oid = format!("a{}", "あ".repeat(15));
        let body = serde_json::json!({
            "repo": "o/r",
            "local_oid": oid,
            "peer_oid": "b".repeat(40),
            "last_synced_oid": oid,
        });
        let out = render_peer_status(&body);
        assert!(out.contains(&short_oid(&oid)));
        assert!(out.contains(&"b".repeat(12)));
    }

    #[test]
    fn render_peer_status_idle_defaults() {
        let body = serde_json::json!({"repo":"o/r"});
        let out = render_peer_status(&body);
        assert!(out.contains("idle"));
        assert!(out.contains("empty_both"));
        assert!(out.contains("-"));
    }

    #[test]
    fn render_repo_list_human() {
        let body = br#"[{"owner":"o","name":"r","mode":"primary","default_branch":"main"}]"#;
        let cmd = Command::RepoList(crate::args::RepoListArgs {
            global: global(false),
        });
        let out = render(&cmd, body, false);
        assert!(out.contains("o/r"));
        assert!(out.contains("[primary]"));
    }

    #[test]
    fn render_doctor_lists_checks() {
        let body = br#"{"healthy":true,"checks":[{"name":"graftd","ok":true,"detail":"role=all_in_one"},{"name":"git","ok":true,"detail":"git version 2.43"}]}"#;
        let cmd = Command::Doctor(DoctorArgs {
            global: global(false),
        });
        let out = render(&cmd, body, false);
        assert!(out.contains("[PASS] graftd"));
        assert!(out.contains("[PASS] git"));
    }

    #[test]
    fn null_list_payloads_render_empty_state() {
        let lease_cmd = Command::LeaseList(crate::args::CommonArgs {
            global: global(false),
            repo: crate::args::RepoRef {
                owner: "o".to_owned(),
                name: "r".to_owned(),
            },
        });
        assert_eq!(render(&lease_cmd, b"null", false), "No active leases.\n");

        let changes_cmd = Command::Changes(crate::args::ChangesArgs {
            global: global(false),
            repo: crate::args::RepoRef {
                owner: "o".to_owned(),
                name: "r".to_owned(),
            },
            state: String::new(),
        });
        assert_eq!(render(&changes_cmd, b"null", false), "No changes.\n");
    }

    #[test]
    fn check_list_renders_compact_table() {
        let body = br#"[{"check_id":"build","verdict":"pass","head_oid":"0123456789abcdef","policy_hash":"ph123","summary":"ok"}]"#;
        let cmd = Command::CheckList(crate::args::CheckListArgs {
            global: global(false),
            repo: crate::args::RepoRef {
                owner: "o".to_owned(),
                name: "r".to_owned(),
            },
            head: String::new(),
        });
        let out = render(&cmd, body, false);
        assert!(out.contains("CHECK"));
        assert!(out.contains("build"));
        assert!(out.contains("pass"));
        assert!(out.contains("0123456789ab"));
    }

    #[test]
    fn artifact_list_and_put_render() {
        let list_cmd = Command::ArtifactList(crate::args::ArtifactListArgs {
            global: global(false),
            repo: crate::args::RepoRef {
                owner: "o".to_owned(),
                name: "r".to_owned(),
            },
            change: None,
        });
        let body = br#"[{"digest":"sha256:abcd1234","filename":"a.bin","content_type":"application/octet-stream","size_bytes":7}]"#;
        let out = render(&list_cmd, body, false);
        assert!(out.contains("a.bin"));
        assert!(out.contains("7"));

        let put_cmd = Command::ArtifactPut(crate::args::ArtifactPutArgs {
            global: global(false),
            repo: crate::args::RepoRef {
                owner: "o".to_owned(),
                name: "r".to_owned(),
            },
            file: String::new(),
            data: String::new(),
            name: "a.bin".to_owned(),
            content_type: "text/plain".to_owned(),
            change: 0,
        });
        let out = render(&put_cmd, br#"{"digest":"sha256:z","filename":"a.bin","size_bytes":3,"content_type":"text/plain"}"#, false);
        assert!(out.contains("Stored artifact"));
        assert!(out.contains("a.bin"));
    }

    #[test]
    fn lease_release_renders() {
        let cmd = Command::LeaseRelease(crate::args::LeaseReleaseArgs {
            global: global(false),
            repo: crate::args::RepoRef {
                owner: "o".to_owned(),
                name: "r".to_owned(),
            },
            lease_id: "l1".to_owned(),
        });
        assert_eq!(
            render(&cmd, br#"{"released":true}"#, false),
            "Lease released.\n"
        );
    }

    #[test]
    fn event_line_is_compact_and_uses_envelope_fields() {
        let data = r#"{"seq":3,"type":"repo.updated","repo":"o/r","data":{"mode":"primary"}}"#;
        let line = event_line("3", "repo.updated", data);
        assert!(line.contains("#3"));
        assert!(line.contains("repo.updated"));
        assert!(line.contains("o/r"));
        assert!(line.contains("mode=primary"));
    }

    #[test]
    fn event_line_falls_back_to_kind_when_data_unparseable() {
        let line = event_line("", "ping", ": connected");
        assert_eq!(line, "ping");
    }
}
