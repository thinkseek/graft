//! Output formatting: Go-compatible indented JSON and human-readable reports.
//!
//! The Go CLI always prints the raw JSON response after `json.Indent`; the
//! Rust cutover adds human reports by default and keeps `--json` for exact
//! machine output. Every human formatter degrades to the pretty JSON when a
//! response uses an unexpected shape, so information is never silently lost.

use std::fmt::Write as _;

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

fn nested_str<'a>(value: &'a Value, outer: &str, inner: &str) -> &'a str {
    value
        .get(outer)
        .and_then(|v| v.get(inner))
        .and_then(Value::as_str)
        .unwrap_or("")
}

fn as_i64(value: &Value, key: &str) -> i64 {
    value
        .get(key)
        .and_then(|v| {
            v.as_i64()
                .or_else(|| v.as_u64().map(|u| i64::try_from(u).unwrap_or(i64::MAX)))
        })
        .unwrap_or(0)
}

fn as_f64(value: &Value, key: &str) -> f64 {
    value.get(key).and_then(Value::as_f64).unwrap_or(0.0)
}

fn as_bool(value: &Value, key: &str) -> bool {
    value.get(key).and_then(Value::as_bool).unwrap_or(false)
}

fn as_array<'a>(value: &'a Value, key: &str) -> &'a [Value] {
    value
        .get(key)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

fn render_list(
    value: &Value,
    empty_msg: &str,
    render_items: impl FnOnce(&[Value], &mut String),
) -> String {
    let items = match value.as_array() {
        Some(items) if !items.is_empty() => items,
        Some(_) => return empty_msg.to_owned(),
        None if value.is_null() => return empty_msg.to_owned(),
        None => return json_fallback(value),
    };
    let mut out = String::new();
    render_items(items, &mut out);
    out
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
        Command::RepoGet(_) => render_repo_get(&value),
        Command::RepoCreate(_) => render_repo_mutation(&value, "Created"),
        Command::RepoUpdate(_) => render_repo_mutation(&value, "Updated"),
        Command::RepoDelete(_) => render_repo_delete(&value),
        Command::Metrics(_) => render_metrics(&value),
        Command::Changes(_) => render_changes(&value),
        Command::Change(_) => render_change(&value, "Change"),
        Command::ChangeCreate(_) => render_change(&value, "Created change"),
        Command::ChangeClose(_) => render_change(&value, "Closed change"),
        Command::ChangeDiff(_) => render_change_diff(&value),
        Command::Review(args) => render_note(
            &value,
            matches!(args.action, crate::args::ReviewAction::Comment { .. }),
        ),
        Command::ApprovalCreate(_) => render_approval_create(&value),
        Command::Radar(_) => render_radar(&value),
        Command::Scan(_) => render_scan(&value),
        Command::Train(args) => match args.action {
            crate::args::TrainAction::Execute => render_train_execute(&value),
            crate::args::TrainAction::Plan { .. } => render_train_plan(&value),
            crate::args::TrainAction::Bisect { .. } => render_train_bisect(&value),
            crate::args::TrainAction::ExecuteBatch { .. } => render_train_execute_batch(&value),
            _ => render_train(&value),
        },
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
        Command::Fleet(_) => render_fleet_train(&value),
        Command::Peer(a) if a.action == crate::args::PeerAction::Heal => render_peer_heal(&value),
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
    render_list(value, "No repositories registered.\n", |repos, out| {
        for repo in repos {
            let _ = write!(out, "{}/{}", as_str(repo, "owner"), as_str(repo, "name"));
            let mode = as_str(repo, "mode");
            if !mode.is_empty() {
                let _ = write!(out, "  [{mode}]");
            }
            let branch = as_str(repo, "default_branch");
            if !branch.is_empty() {
                let _ = write!(out, "  branch={branch}");
            }
            let upstream = as_str(repo, "upstream_url");
            if !upstream.is_empty() {
                let _ = write!(out, "  upstream={upstream}");
            }
            out.push('\n');
        }
    })
}

fn render_repo_get(value: &Value) -> String {
    if !value.is_object() {
        return json_fallback(value);
    }
    let list = |key: &str| {
        as_array(value, key)
            .iter()
            .filter_map(Value::as_str)
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(", ")
    };
    let bundle = tag_kind(value, "bundle_access");
    let lease = tag_kind(value, "lease_enforcement");
    format!(
        "repo: {}/{}\nmode: {}\ndefault_branch: {}\nupstream_url: {}\nbundle_access: {}\nlease_enforcement: {}\nreject_ai_trailer: {}\nclosed_change_retention_seconds: {}\nrequired_checks: {}\nhide_ref_prefixes: {}\nscan_exclude_globs: {}\nhotspot_paths: {}\n",
        as_str(value, "owner"),
        as_str(value, "name"),
        as_str(value, "mode"),
        as_str(value, "default_branch"),
        as_str(value, "upstream_url"),
        if bundle.is_empty() {
            "authenticated"
        } else {
            bundle
        },
        if lease.is_empty() { "warn_only" } else { lease },
        as_bool(value, "reject_ai_trailer"),
        as_i64(value, "closed_change_retention_seconds"),
        list("required_checks"),
        list("hide_ref_prefixes"),
        list("scan_exclude_globs"),
        list("hotspot_paths"),
    )
}

fn render_repo_mutation(value: &Value, verb: &str) -> String {
    let mut out = format!(
        "{verb} repository {}/{}",
        as_str(value, "owner"),
        as_str(value, "name")
    );
    let mode = as_str(value, "mode");
    if !mode.is_empty() {
        let _ = write!(out, " ({mode})");
    }
    let branch = as_str(value, "default_branch");
    if !branch.is_empty() {
        let _ = write!(out, " on {branch}");
    }
    out.push_str(".\n");
    let bundle_access = tag_kind(value, "bundle_access");
    if !bundle_access.is_empty() {
        let _ = writeln!(out, "  bundle_access: {bundle_access}");
    }
    for (key, show) in [
        ("required_checks", true),
        ("hide_ref_prefixes", verb == "Updated"),
    ] {
        let items: Vec<&str> = as_array(value, key)
            .iter()
            .filter_map(Value::as_str)
            .filter(|s| !s.is_empty())
            .collect();
        if show && !items.is_empty() {
            let _ = writeln!(out, "  {key}: {}", items.join(", "));
        }
    }
    let ret = value
        .get("closed_change_retention_seconds")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    if ret > 0 {
        let _ = writeln!(out, "  closed_retention_secs: {ret}");
    }
    out
}

fn render_changes(value: &Value) -> String {
    render_list(value, "No changes.\n", |changes, out| {
        for change in changes {
            let _ = write!(
                out,
                "#{:<5} [{:<8}] {}",
                as_i64(change, "number"),
                as_str(change, "state"),
                as_str(change, "title")
            );
            let author = nested_str(change, "author", "login");
            if !author.is_empty() {
                let _ = write!(out, "  ({author})");
            }
            out.push('\n');
        }
    })
}

fn render_change(value: &Value, heading: &str) -> String {
    // GET /pulls/{n} returns {"change": {...}, "attestations": [...]}.
    let change = value.get("change").unwrap_or(value);
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{heading} #{} — {}",
        as_i64(change, "number"),
        as_str(change, "title")
    );
    let _ = writeln!(out, "  state: {}", as_str(change, "state"));
    let author = nested_str(change, "author", "login");
    if !author.is_empty() {
        let _ = writeln!(out, "  author: {author}");
    }
    let _ = writeln!(
        out,
        "  ref: {} -> {}",
        as_str(change, "source_ref"),
        as_str(change, "target_branch")
    );
    let head = as_str(change, "head_oid");
    if !head.is_empty() {
        let _ = writeln!(out, "  head: {}", short_oid(head));
    }
    let base = as_str(change, "base_oid");
    if !base.is_empty() {
        let _ = writeln!(out, "  base: {}", short_oid(base));
    }
    let mergeability = nested_str(change, "mergeability", "kind");
    if !mergeability.is_empty() {
        let _ = writeln!(out, "  mergeability: {mergeability}");
    }
    let train_position = as_i64(change, "train_position");
    if train_position != 0 {
        let _ = writeln!(out, "  train_position: {train_position}");
    }
    let atts = as_array(value, "attestations");
    if !atts.is_empty() {
        let _ = writeln!(out, "  attestations: {}", atts.len());
    }
    out
}

fn render_change_diff(value: &Value) -> String {
    let trunc = value
        .get("truncated_at")
        .and_then(Value::as_u64)
        .map_or_else(String::new, |n| format!(" [truncated at {n} bytes]"));
    let mut out = format!(
        "Diff {}..{} ({} files){trunc}\n",
        short_oid(as_str(value, "base")),
        short_oid(as_str(value, "head")),
        as_i64(value, "files_changed")
    );
    let diff = as_str(value, "diff");
    out.push_str(if diff.is_empty() { "No diff.\n" } else { diff });
    if !out.ends_with('\n') {
        out.push('\n');
    }
    out
}

fn render_note(value: &Value, is_comment: bool) -> String {
    let (id, num) = (as_str(value, "id"), as_i64(value, "change_number"));
    let mut out = if is_comment {
        format!("Comment {id} on #{num}")
    } else {
        format!("Review {id} on #{num} [{}]", as_str(value, "state"))
    };
    let (path, line) = (as_str(value, "path"), as_i64(value, "line"));
    if is_comment && !path.is_empty() {
        let _ = write!(out, " {path}");
        if line > 0 {
            let _ = write!(out, ":{line}");
        }
    }
    let author = nested_str(value, "author", "login");
    if !author.is_empty() {
        let _ = write!(out, " by {author}");
    }
    let commit = as_str(value, "commit_id");
    if !commit.is_empty() {
        let _ = write!(out, " ({})", short_oid(commit));
    }
    let body = as_str(value, "body");
    if body.is_empty() {
        out.push('\n');
    } else {
        let _ = write!(out, "\n  {body}\n");
    }
    out
}

fn render_approval_create(value: &Value) -> String {
    let mut out = format!(
        "Created approval {} for {} {}@{}\n  token: {}\n",
        as_str(value, "id"),
        as_str(value, "repo"),
        as_str(value, "ref"),
        short_oid(as_str(value, "head_oid")),
        as_str(value, "token")
    );
    for (label, val) in [
        ("expires", as_str(value, "expires_at")),
        ("issued_by", nested_str(value, "issued_by", "login")),
    ] {
        if !val.is_empty() {
            let _ = writeln!(out, "  {label}: {val}");
        }
    }
    out
}

fn render_radar(value: &Value) -> String {
    let mut out = String::new();
    let repo = as_str(value, "repo");
    let _ = writeln!(
        out,
        "Radar for {}",
        if repo.is_empty() { "-" } else { repo }
    );
    let _ = writeln!(out, "  active changes: {}", as_i64(value, "active_changes"));
    let base = as_str(value, "base_oid");
    if !base.is_empty() {
        let _ = writeln!(out, "  base: {}", short_oid(base));
    }
    let overlaps = as_array(value, "pair_overlaps");
    if !overlaps.is_empty() {
        let _ = writeln!(out, "  overlap pairs: {}", overlaps.len());
        for pair in overlaps {
            let verdict = if as_bool(pair, "merge_conflict") {
                "CONFLICT"
            } else {
                "overlap"
            };
            let _ = writeln!(
                out,
                "    #{} <> #{}  {verdict}  shared_paths={}",
                as_i64(pair, "change_a"),
                as_i64(pair, "change_b"),
                as_array(pair, "shared_paths").len()
            );
        }
    }
    let hotspots = as_array(value, "hotspot_contention");
    if !hotspots.is_empty() {
        let _ = writeln!(out, "  hotspot contention: {}", hotspots.len());
        for spot in hotspots {
            let changes = as_array(spot, "changes")
                .iter()
                .filter_map(Value::as_i64)
                .map(|n| format!("#{n}"))
                .collect::<Vec<_>>()
                .join(", ");
            let _ = writeln!(out, "    {}: {changes}", as_str(spot, "hotspot"));
        }
    }
    let dangling = as_array(value, "dangling_deletions");
    if !dangling.is_empty() {
        let _ = writeln!(out, "  dangling deletions: {}", dangling.len());
        for item in dangling {
            let reason = item.get("reason").map_or_else(String::new, |r| {
                let kind = as_str(r, "kind");
                let ref_path = as_str(r, "referencing_path");
                if ref_path.is_empty() {
                    kind.to_owned()
                } else {
                    format!("{kind} ({ref_path})")
                }
            });
            let _ = writeln!(
                out,
                "    {}: deleted by #{}, referenced by #{} [{reason}]",
                as_str(item, "deleted_path"),
                as_i64(item, "deleted_by"),
                as_i64(item, "referenced_by")
            );
        }
    }
    let budget = as_array(value, "budget_alerts");
    if !budget.is_empty() {
        let _ = writeln!(out, "  budget alerts: {}", budget.len());
        for item in budget {
            let _ = writeln!(out, "    {}", as_str(item, "summary"));
        }
    }
    if overlaps.is_empty() && hotspots.is_empty() && dangling.is_empty() && budget.is_empty() {
        out.push_str("  no overlaps or hotspot contention detected.\n");
    }
    out
}

fn render_train_entries(entries: &[Value], out: &mut String) {
    for entry in entries {
        let status = as_str(entry, "status");
        let _ = write!(
            out,
            "  {}. #{} [{status}] {}",
            as_i64(entry, "position"),
            as_i64(entry, "change_number"),
            as_str(entry, "title")
        );
        let spec = as_str(entry, "speculative_commit_oid");
        if !spec.is_empty() {
            let _ = write!(out, " spec={}", short_oid(spec));
        }
        out.push('\n');
        if status == "blocked" {
            let reason = as_str(entry, "reason");
            if !reason.is_empty() {
                let _ = writeln!(out, "      reason: {reason}");
            }
            let conflicts = as_array(entry, "conflict_paths");
            if !conflicts.is_empty() {
                let paths = conflicts
                    .iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(", ");
                let _ = writeln!(out, "      conflicts: {paths}");
            }
        }
    }
}

fn render_train(value: &Value) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Train for {}", as_str(value, "repo"));
    let _ = writeln!(
        out,
        "  clean: {}  blocked: {}",
        as_i64(value, "clean_count"),
        as_i64(value, "blocked_count")
    );
    render_train_entries(as_array(value, "entries"), &mut out);
    let final_tree = as_str(value, "final_tree_oid");
    if !final_tree.is_empty() {
        let _ = writeln!(out, "  final tree: {}", short_oid(final_tree));
    }
    out
}

fn render_scan(value: &Value) -> String {
    let mut out = String::new();
    let outcome = value.get("outcome").unwrap_or(&Value::Null);
    let (kind, reason) = (as_str(outcome, "kind"), as_str(outcome, "reason"));
    let has_diff = value.get("new_findings").is_some();
    let findings = as_array(value, if has_diff { "new_findings" } else { "findings" });
    let label = match (kind, has_diff, findings.is_empty()) {
        ("truncated", _, _) => "TRUNCATED".to_owned(),
        (_, true, true) => "CLEAN".to_owned(),
        (_, true, false) => "FINDINGS".to_owned(),
        _ => kind.to_ascii_uppercase(),
    };
    let _ = write!(out, "Scan {}: {label}", as_str(value, "repo"));
    if !reason.is_empty() {
        let _ = write!(out, " ({reason})");
    }
    let _ = write!(out, "\n  rev: {}", short_oid(as_str(value, "rev_oid")));
    let mb = as_str(value, "merge_base_oid");
    if !mb.is_empty() {
        let _ = write!(out, "  merge-base: {}", short_oid(mb));
    }
    let pol = as_str(value, "policy_hash");
    if !pol.is_empty() {
        let _ = write!(out, "  policy: {}", short_oid(pol));
    }
    let _ = writeln!(
        out,
        "\n  entries: {}  unique: {} (scanned={}, cached={})  excluded: {}  oversized: {}  binary: {}  bytes: {}  {}ms",
        as_i64(value, "total_entries"),
        as_i64(value, "unique_blobs"),
        as_i64(value, "scanned_blobs"),
        as_i64(value, "cached_blobs"),
        as_i64(value, "excluded_paths"),
        as_i64(value, "oversized_blobs"),
        as_i64(value, "binary_blobs"),
        as_i64(value, "scanned_bytes"),
        as_i64(value, "duration_ms"),
    );
    let (bp, bw) = (
        as_str(value, "baseline_path"),
        as_str(value, "baseline_written"),
    );
    if has_diff {
        let _ = writeln!(
            out,
            "  baseline: {bp} (baselined={}, new={})",
            as_i64(value, "baselined_count"),
            findings.len()
        );
    } else if !bw.is_empty() {
        let _ = writeln!(
            out,
            "  baseline written: {bw} ({} entries)",
            as_i64(value, "baseline_entries")
        );
    }
    for f in findings {
        let _ = writeln!(
            out,
            "  - [{}/{}] {} ({})",
            as_str(f, "code"),
            as_str(f, "rule_id"),
            as_str(f, "path"),
            short_oid(as_str(f, "blob_oid"))
        );
    }
    out
}

fn render_batch_plan_body(value: &Value, indent: &str, out: &mut String) {
    let _ = writeln!(
        out,
        "{indent}base: {}  batch: {}  tree: {}  included: {}  excluded: {}",
        short_oid(as_str(value, "base_oid")),
        short_oid(as_str(value, "batch_digest")),
        short_oid(as_str(value, "final_tree_oid")),
        as_array(value, "included").len(),
        as_array(value, "excluded").len(),
    );
    let spec_ref = as_str(value, "speculative_ref");
    let spec_oid = as_str(value, "speculative_commit_oid");
    if !spec_ref.is_empty() || !spec_oid.is_empty() {
        let _ = writeln!(
            out,
            "{indent}materialized: {} ({})",
            spec_ref,
            short_oid(spec_oid)
        );
    }
    if let Some(dv) = value.get("drift_verdict").filter(|v| !v.is_null()) {
        let kind = as_str(dv, "kind");
        let extra = as_str(dv, "reason");
        let overlaps = as_array(dv, "overlapping_paths");
        if !extra.is_empty() {
            let _ = writeln!(out, "{indent}drift: {kind} ({extra})");
        } else if !overlaps.is_empty() {
            let _ = writeln!(out, "{indent}drift: {kind} ({} paths)", overlaps.len());
        } else {
            let _ = writeln!(out, "{indent}drift: {kind}");
        }
    }
    render_train_entries(as_array(value, "included"), out);
    render_train_entries(as_array(value, "excluded"), out);
}

fn render_train_plan(value: &Value) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Train plan for {}", as_str(value, "repo"));
    render_batch_plan_body(value, "  ", &mut out);
    out
}

fn render_train_bisect(value: &Value) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Train bisect for {} (base={}, split={})",
        as_str(value, "repo"),
        short_oid(as_str(value, "base_oid")),
        as_i64(value, "split_index"),
    );
    let _ = writeln!(out, "  Left:");
    render_batch_plan_body(value.get("left").unwrap_or(&Value::Null), "    ", &mut out);
    let _ = writeln!(out, "  Right:");
    render_batch_plan_body(value.get("right").unwrap_or(&Value::Null), "    ", &mut out);
    out
}

fn render_train_execute(value: &Value) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "Train execute for {} ({})",
        as_str(value, "repo"),
        as_str(value, "base_branch")
    );
    let _ = writeln!(
        out,
        "  base: {} -> {}",
        short_oid(as_str(value, "old_base_oid")),
        short_oid(as_str(value, "new_base_oid"))
    );
    let nums = |key| {
        let s = as_array(value, key)
            .iter()
            .filter_map(Value::as_i64)
            .map(|n| format!("#{n}"))
            .collect::<Vec<_>>()
            .join(", ");
        if s.is_empty() { "none".to_owned() } else { s }
    };
    let _ = writeln!(
        out,
        "  landed: {}  evicted: {}",
        nums("landed_numbers"),
        nums("evicted_numbers")
    );
    let policy = as_str(value, "policy_hash");
    if !policy.is_empty() {
        let _ = writeln!(out, "  policy: {}", short_oid(policy));
    }
    render_train_entries(as_array(value, "entries"), &mut out);
    out
}

fn render_train_execute_batch(value: &Value) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Train batch execute for {}", as_str(value, "repo"));
    let _ = writeln!(
        out,
        "  base: {} -> {}",
        short_oid(as_str(value, "base_oid")),
        short_oid(as_str(value, "new_base_oid"))
    );
    let digest = as_str(value, "batch_digest");
    if !digest.is_empty() {
        let _ = writeln!(out, "  batch digest: {}", short_oid(digest));
    }
    let commit = as_str(value, "speculative_commit_oid");
    if !commit.is_empty() {
        let _ = writeln!(out, "  commit: {}", short_oid(commit));
    }
    let nums = as_array(value, "landed_changes")
        .iter()
        .filter_map(Value::as_i64)
        .map(|n| format!("#{n}"))
        .collect::<Vec<_>>()
        .join(", ");
    let landed = if nums.is_empty() {
        "none".to_owned()
    } else {
        nums
    };
    let _ = writeln!(
        out,
        "  landed: {}  leases released: {}",
        landed,
        as_i64(value, "released_leases")
    );
    out
}

fn render_land(value: &Value) -> String {
    let number = as_i64(value, "number");
    let mut out = if number != 0 {
        format!("Landed change #{number}")
    } else {
        "Land result".to_owned()
    };
    let state = as_str(value, "state");
    if !state.is_empty() {
        let _ = write!(out, " [{state}]");
    }
    let commit = as_str(value, "merged_commit_oid");
    if !commit.is_empty() {
        let _ = write!(out, " merge={}", short_oid(commit));
    }
    out.push_str(".\n");
    out
}

fn render_lease_list(value: &Value) -> String {
    render_list(value, "No active leases.\n", |leases, out| {
        for lease in leases {
            let login = nested_str(lease, "holder", "login");
            let agent_id = nested_str(lease, "holder", "agent_id");
            let holder = match (login.is_empty(), agent_id.is_empty()) {
                (false, false) => format!("{login}/{agent_id}"),
                (false, true) => login.to_owned(),
                (true, false) => agent_id.to_owned(),
                (true, true) => "-".to_owned(),
            };
            let _ = write!(
                out,
                "{}  {}:{}  holder={holder}",
                as_str(lease, "id"),
                as_str(lease, "scope_kind"),
                as_str(lease, "scope_value")
            );
            let expires = as_str(lease, "expires_at");
            if !expires.is_empty() {
                let _ = write!(out, "  expires={expires}");
            }
            out.push('\n');
        }
    })
}

fn render_lease_mutation(value: &Value, verb: &str) -> String {
    let mut out = format!(
        "Lease {} {verb} for {}:{}",
        as_str(value, "id"),
        as_str(value, "scope_kind"),
        as_str(value, "scope_value")
    );
    let expires = as_str(value, "expires_at");
    if !expires.is_empty() {
        let _ = write!(out, " (expires {expires})");
    }
    out.push_str(".\n");
    out
}

fn render_lease_release(value: &Value) -> String {
    if as_bool(value, "released") {
        "Lease released.\n".to_owned()
    } else {
        json_fallback(value)
    }
}

fn render_check_record(value: &Value) -> String {
    let mut out = format!(
        "Recorded check {} [{}] on {}",
        as_str(value, "check_id"),
        as_str(value, "verdict"),
        short_oid(as_str(value, "head_oid"))
    );
    let id = as_str(value, "id");
    if !id.is_empty() {
        let _ = write!(out, " (id={id})");
    }
    out.push('\n');
    let summary = as_str(value, "summary");
    if !summary.is_empty() {
        let _ = writeln!(out, "  {summary}");
    }
    out
}

fn render_check_list(value: &Value) -> String {
    render_list(value, "No attestations recorded.\n", |atts, out| {
        out.push_str("CHECK   STATUS   HEAD        POLICY       SUMMARY\n");
        for att in atts {
            let _ = writeln!(
                out,
                "{:<8} {:<8} {:<11} {:<12} {}",
                as_str(att, "check_id"),
                as_str(att, "verdict"),
                short_oid(as_str(att, "head_oid")),
                short_oid(as_str(att, "policy_hash")),
                truncate(as_str(att, "summary"), 40)
            );
        }
    })
}

fn render_artifact_put(value: &Value) -> String {
    let mut out = format!("Stored artifact {}", as_str(value, "digest"));
    let name = as_str(value, "filename");
    if !name.is_empty() {
        let _ = write!(out, " ({name})");
    }
    let _ = write!(out, " {} bytes", as_i64(value, "size_bytes"));
    let ct = as_str(value, "content_type");
    if !ct.is_empty() {
        let _ = write!(out, " type={ct}");
    }
    out.push('\n');
    out
}

fn render_artifact_list(value: &Value) -> String {
    render_list(value, "No artifacts stored.\n", |arts, out| {
        out.push_str("DIGEST        NAME             SIZE      TYPE\n");
        for art in arts {
            let _ = writeln!(
                out,
                "{:<13} {:<16} {:<9} {}",
                short_oid(as_str(art, "digest")),
                truncate(as_str(art, "filename"), 16),
                as_i64(art, "size_bytes"),
                as_str(art, "content_type")
            );
        }
    })
}

fn render_shadow_status(value: &Value) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "Shadow status for {}", as_str(value, "repo"));
    let mode = as_str(value, "mode");
    if !mode.is_empty() {
        let _ = writeln!(out, "  mode: {mode}");
    }
    let last_sync = as_str(value, "last_sync_at");
    if !last_sync.is_empty() {
        let _ = writeln!(out, "  last_sync: {last_sync}");
    }
    let _ = writeln!(
        out,
        "  refs: upstream={} kept={} hidden={}",
        as_i64(value, "upstream_ref_count"),
        as_i64(value, "kept_ref_count"),
        as_i64(value, "hidden_ref_count")
    );
    let _ = writeln!(
        out,
        "  prs: open={} clean={} conflict={}",
        as_i64(value, "open_pr_count"),
        as_i64(value, "clean_pr_count"),
        as_i64(value, "conflict_pr_count")
    );
    let _ = writeln!(
        out,
        "  radar: overlaps={} hotspots={} train_clean={} train_blocked={}",
        as_i64(value, "overlap_pair_count"),
        as_i64(value, "hotspot_contention"),
        as_i64(value, "train_clean_count"),
        as_i64(value, "train_blocked_count")
    );
    let last_error = as_str(value, "last_error");
    if !last_error.is_empty() {
        let _ = writeln!(out, "  last_error: {last_error}");
    }
    out
}

/// Extract the `kind` tag of an internally-tagged enum field (e.g. `state`).
fn tag_kind<'a>(value: &'a Value, field: &str) -> &'a str {
    match value.get(field) {
        Some(Value::Object(map)) => map.get("kind").and_then(Value::as_str).unwrap_or(""),
        Some(Value::String(s)) => s.as_str(),
        _ => "",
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
    let totals = value.get("totals").unwrap_or(&Value::Null);
    let t = |key: &str| as_i64(totals, key);

    let mut out = String::new();
    let _ = writeln!(
        out,
        "Graft metrics  v{} ({}) role={} uptime={}s",
        as_str(value, "version"),
        as_str(value, "commit"),
        as_str(value, "role"),
        as_i64(value, "uptime_secs")
    );
    let _ = writeln!(
        out,
        "Totals: fetches={} pushes={} queued={} lands={} (failed={}) train={} \
         peer_ok={} peer_fail={} peer_push={} ff={} diverged={} shadow_ok={} shadow_fail={}",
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
    );

    let repos = as_array(value, "repos");
    if repos.is_empty() {
        out.push_str("No repositories registered.\n");
    } else {
        out.push('\n');
        let _ = writeln!(
            out,
            "{:<20} {:<15} {:<12} {:<10} {:>5} {:>5} {:>5} {:>5} {:>6}",
            "REPO", "MODE", "PEER", "RELATION", "FAILS", "FETCH", "PUSH", "LAND", "PSYNC"
        );
        for repo in repos {
            let counters = repo.get("counters").unwrap_or(&Value::Null);
            let c = |key: &str| as_i64(counters, key);
            let peer_syncs = c("peer_reconcile_ok") + c("peer_reconcile_failed");
            let (peer_state, relation, failures) = match repo.get("peer") {
                Some(peer) if !peer.is_null() => (
                    tag_kind(peer, "state"),
                    tag_kind(peer, "relation"),
                    as_i64(peer, "consecutive_failures"),
                ),
                _ => ("-", "-", 0),
            };
            let _ = writeln!(
                out,
                "{:<20} {:<15} {:<12} {:<10} {:>5} {:>5} {:>5} {:>5} {:>6}",
                truncate(as_str(repo, "repo"), 20),
                as_str(repo, "mode"),
                if peer_state.is_empty() {
                    "-"
                } else {
                    peer_state
                },
                if relation.is_empty() { "-" } else { relation },
                failures,
                c("git_fetches"),
                c("git_pushes"),
                c("lands_ok"),
                peer_syncs,
            );
        }
    }

    let unhealthy = as_array(value, "unhealthy_peers");
    if unhealthy.is_empty() {
        out.push_str("\nUnhealthy peers: none\n");
    } else {
        let names: Vec<&str> = unhealthy.iter().filter_map(Value::as_str).collect();
        let _ = writeln!(out, "\nUnhealthy peers: {}", names.join(", "));
    }
    out
}

fn render_fleet_train(v: &Value) -> String {
    let (org, n) = (as_str(v, "org"), as_i64);
    let hdr = if org.is_empty() {
        "Fleet train".into()
    } else {
        format!("Fleet train (org={org})")
    };
    let mut out = format!(
        "{hdr}\nTotals: total_repos={} open={} clean={} blocked={} unhealthy={} diverged={}\n",
        n(v, "total_repos"),
        n(v, "total_open_changes"),
        n(v, "total_clean"),
        n(v, "total_blocked"),
        n(v, "unhealthy_peers"),
        n(v, "diverged_peers")
    );
    let repos = as_array(v, "repos");
    if repos.is_empty() {
        return format!("{out}No repositories.\n");
    }
    out.push_str("REPO                     MODE       BRANCH     BASE         OPEN CLEAN BLOCK LEASE PEER       FAILS\n");
    for r in repos {
        let (b, s) = (as_str(r, "base_oid"), |k| as_str(r, k));
        let base = if b.is_empty() {
            "-".into()
        } else {
            short_oid(b)
        };
        let (rp, md, br, pr) = (
            truncate(s("repo"), 24),
            truncate(s("mode"), 10),
            truncate(s("default_branch"), 10),
            truncate(s("peer_state"), 10),
        );
        let _ = writeln!(
            out,
            "{rp:<24} {md:<10} {br:<10} {base:<12} {:>4} {:>5} {:>5} {:>5} {pr:<10} {:>5}",
            n(r, "open_changes"),
            n(r, "clean_count"),
            n(r, "blocked_count"),
            n(r, "active_leases"),
            n(r, "peer_consecutive_failures")
        );
    }
    out
}

fn render_peer_heal(v: &Value) -> String {
    let (repo, num) = (as_str(v, "repo"), as_i64(v, "change_number"));
    let ps = v
        .get("peer_status")
        .map(|p| tag_kind(p, "state"))
        .filter(|s| !s.is_empty())
        .unwrap_or("-");
    let conflicts: Vec<&str> = v
        .get("conflict_paths")
        .or_else(|| v.pointer("/outcome/conflict_paths"))
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    if tag_kind(v, "outcome") == "conflict_manual_required" || !conflicts.is_empty() {
        let mut out = format!(
            "Peer heal conflict for {repo} (change #{num})\n  outcome: conflict_manual_required\n  peer_state: {ps}\n"
        );
        if !conflicts.is_empty() {
            let _ = writeln!(out, "  conflicts: {}", conflicts.join(", "));
        }
        if !as_str(v, "error").is_empty() {
            let _ = writeln!(out, "  error: {}", as_str(v, "error"));
        }
        return out;
    }
    let m = as_str(v, "merged_commit_oid");
    let merged = if m.is_empty() {
        "-".into()
    } else {
        short_oid(m)
    };
    format!(
        "Peer healed {repo} (change #{num})\n  merged_commit_oid: {merged}\n  peer_state: {ps}\n"
    )
}

/// Compact human table for a [`PeerStatus`](graft_core::model::PeerStatus).
fn render_peer_status(value: &Value) -> String {
    let state = tag_kind(value, "state");
    let relation = tag_kind(value, "relation");
    let branch = as_str(value, "branch");
    let fmt_oid = |key: &str| {
        let oid = as_str(value, key);
        if oid.is_empty() {
            "-".to_owned()
        } else {
            short_oid(oid)
        }
    };
    let mut out = String::new();
    let _ = writeln!(out, "Peer status for {}", as_str(value, "repo"));
    let _ = writeln!(
        out,
        "{:<14} {:<14} {:<10} {:>8}",
        "STATE", "RELATION", "BRANCH", "FAILS"
    );
    let _ = writeln!(
        out,
        "{:<14} {:<14} {:<10} {:>8}\n",
        if state.is_empty() { "idle" } else { state },
        if relation.is_empty() {
            "empty_both"
        } else {
            relation
        },
        if branch.is_empty() { "main" } else { branch },
        as_i64(value, "consecutive_failures")
    );
    let _ = writeln!(out, "  local : {}", fmt_oid("local_oid"));
    let _ = writeln!(out, "  peer  : {}", fmt_oid("peer_oid"));
    let _ = writeln!(out, "  synced: {}", fmt_oid("last_synced_oid"));
    let last_sync = as_str(value, "last_sync_at");
    if !last_sync.is_empty() {
        let _ = writeln!(out, "  at    : {last_sync}");
    }
    let staged = as_str(value, "staged_oid");
    if !staged.is_empty() {
        let staged_at = as_str(value, "staged_at");
        if staged_at.is_empty() {
            let _ = writeln!(out, "  staged: {}", short_oid(staged));
        } else {
            let _ = writeln!(out, "  staged: {} (since {staged_at})", short_oid(staged));
        }
    }
    let archive = as_str(value, "diverged_archive_ref");
    if !archive.is_empty() {
        let _ = writeln!(out, "  archive: {archive}");
        let _ = writeln!(
            out,
            "  diverged change: #{}",
            as_i64(value, "diverged_change_number")
        );
    }
    let error = as_str(value, "last_error");
    if !error.is_empty() {
        let _ = writeln!(out, "  error : {error}");
    }
    out
}

fn render_shadow_report(value: &Value) -> String {
    let mut out = String::new();
    let raw_basis = nested_str(value, "observation_basis", "kind");
    let basis = if raw_basis.is_empty() {
        "passive_shadow_correlation"
    } else {
        raw_basis
    };
    let is_passive = basis == "passive_shadow_correlation";
    let _ = writeln!(out, "Shadow report for {}", as_str(value, "repo"));
    if is_passive {
        out.push_str(
            "  observation basis: passive_shadow_correlation (read-only; no causal interception)\n",
        );
    } else {
        let _ = writeln!(out, "  observation basis: {basis}");
    }
    let _ = writeln!(out, "  samples: {}", as_i64(value, "samples_count"));
    let _ = writeln!(
        out,
        "  avg sync duration: {} ms",
        as_i64(value, "avg_sync_duration_ms")
    );
    let _ = writeln!(
        out,
        "  etag hits: {} (rate {:.2})",
        as_i64(value, "etag_hit_count"),
        as_f64(value, "etag_hit_rate")
    );
    let _ = writeln!(
        out,
        "  latest disk bytes: {}",
        as_i64(value, "latest_disk_bytes")
    );
    let confirmed = as_i64(value, "confirmed_followups");
    let _ = writeln!(
        out,
        "  alerted PRs: {} confirmed follow-ups: {confirmed}",
        as_i64(value, "total_alerted_prs")
    );
    let pred_hits = as_i64(value, "predicted_hits");
    let false_pos = as_i64(value, "false_positives");
    if value.get("prediction_hit_rate").is_some() || pred_hits > 0 || false_pos > 0 {
        let legacy = as_i64(value, "legacy_followup_count");
        let _ = writeln!(
            out,
            "  prediction hit rate (classified): {:.1}% (hits={pred_hits} false_positives={false_pos} classified={}/{confirmed} legacy={legacy} all_followups={:.1}%)",
            as_f64(value, "prediction_hit_rate") * 100.0,
            as_i64(value, "classified_followup_count"),
            as_f64(value, "prediction_hit_rate_all_followups") * 100.0
        );
        let _ = writeln!(
            out,
            "  observed pre-merge resolution: {:.1}% ({}/{confirmed})",
            as_f64(value, "observed_pre_merge_resolution_rate") * 100.0,
            as_i64(value, "observed_pre_merge_resolution_count")
        );
        let suffix = if is_passive { ", passive shadow" } else { "" };
        let _ = writeln!(
            out,
            "  causal early interception: {:.1}% ({}/{confirmed}{suffix})",
            as_f64(value, "early_interception_rate") * 100.0,
            as_i64(value, "early_interception_count")
        );
        let _ = writeln!(
            out,
            "  outcomes: resolved={} closed={} regression={} merged_fix={} merged_unchanged={} legacy={legacy}",
            as_i64(value, "resolved_before_merge_count"),
            as_i64(value, "closed_without_merge_count"),
            as_i64(value, "main_regression_confirmed_count"),
            as_i64(value, "merged_after_fix_count"),
            as_i64(value, "merged_unchanged_count")
        );
    }
    let ledger = as_array(value, "drift_ledger");
    if !ledger.is_empty() {
        let _ = writeln!(out, "  drift records: {}", ledger.len());
    }
    out
}

fn render_maintain(value: &Value) -> String {
    let mut out = String::from("Maintenance complete.\n");
    let _ = writeln!(
        out,
        "  disk: {} -> {} bytes",
        as_i64(value, "disk_bytes_before"),
        as_i64(value, "disk_bytes_after")
    );
    let _ = writeln!(
        out,
        "  packs: {} -> {}",
        as_i64(value, "packs_before"),
        as_i64(value, "packs_after")
    );
    let _ = writeln!(
        out,
        "  artifacts swept: {} ({} bytes)",
        as_i64(value, "artifacts_swept"),
        as_i64(value, "artifacts_bytes_swept")
    );
    let _ = writeln!(
        out,
        "  commit graph written: {}",
        as_bool(value, "commit_graph_written")
    );
    let bundle_bytes = as_i64(value, "bundle_bytes");
    if bundle_bytes != 0 {
        let _ = writeln!(out, "  bundle bytes: {bundle_bytes}");
    }
    let bundle_uri = as_str(value, "bundle_uri");
    if !bundle_uri.is_empty() {
        let _ = writeln!(out, "  bundle uri: {bundle_uri}");
    }
    let _ = writeln!(out, "  duration: {} ms", as_i64(value, "duration_ms"));
    out
}

fn render_doctor(value: &Value) -> String {
    let mut out = String::new();
    for check in as_array(value, "checks") {
        let label = if as_bool(check, "ok") { "PASS" } else { "FAIL" };
        let _ = write!(out, "  [{label}] {:<11}", as_str(check, "name"));
        let detail = as_str(check, "detail");
        if !detail.is_empty() {
            let _ = write!(out, " — {detail}");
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
        let body = br#"{"healthy":true,"checks":[{"name":"graftd","ok":true,"detail":"role=all_in_one"},{"name":"readyz","ok":true,"detail":"ready (repos=1 store=ok data_plane=ok)"},{"name":"fleet_peers","ok":false,"detail":"total_repos=1 unhealthy_peers=1 diverged_peers=1 total_open_changes=1"},{"name":"git","ok":true,"detail":"git version 2.43"}]}"#;
        let cmd = Command::Doctor(DoctorArgs {
            global: global(false),
        });
        let out = render(&cmd, body, false);
        assert!(out.contains("[PASS] graftd"));
        assert!(out.contains("[PASS] readyz"));
        assert!(out.contains("[FAIL] fleet_peers"));
        assert!(out.contains("[PASS] git"));
        let skipped = render(
            &cmd,
            br#"{"healthy":true,"checks":[{"name":"fleet_peers","ok":true,"detail":"skipped (insufficient fleet scope)"}]}"#,
            false,
        );
        assert!(skipped.contains("[PASS] fleet_peers") && skipped.contains("skipped"));
    }

    #[test]
    fn render_repo_get_shows_policy_table_and_json() {
        let body = br#"{"owner":"o","name":"r","mode":"primary","default_branch":"trunk","upstream_url":"https://example.invalid/up.git","bundle_access":{"kind":"public_read"},"lease_enforcement":"enforce_on_push","reject_ai_trailer":true,"closed_change_retention_seconds":3600,"required_checks":["ci/unit"],"hide_ref_prefixes":["refs/heads/tmp/"],"scan_exclude_globs":["fixtures/**","tests/**"],"hotspot_paths":["docs/api/**"]}"#;
        let cmd = Command::RepoGet(crate::args::RepoGetArgs {
            global: global(false),
            repo: crate::args::RepoRef {
                owner: "o".to_owned(),
                name: "r".to_owned(),
            },
        });
        let out = render(&cmd, body, false);
        for needle in [
            "repo: o/r",
            "mode: primary",
            "default_branch: trunk",
            "upstream_url: https://example.invalid/up.git",
            "bundle_access: public_read",
            "lease_enforcement: enforce_on_push",
            "reject_ai_trailer: true",
            "closed_change_retention_seconds: 3600",
            "required_checks: ci/unit",
            "hide_ref_prefixes: refs/heads/tmp/",
            "scan_exclude_globs: fixtures/**, tests/**",
            "hotspot_paths: docs/api/**",
        ] {
            assert!(out.contains(needle), "missing {needle:?} in:\n{out}");
        }
        let json_out = render(&cmd, body, true);
        let v: Value = serde_json::from_str(&json_out).unwrap();
        assert_eq!(
            v["scan_exclude_globs"],
            serde_json::json!(["fixtures/**", "tests/**"])
        );

        let minimal = render(&cmd, br#"{"owner":"o","name":"r","mode":"primary"}"#, false);
        assert!(minimal.contains("bundle_access: authenticated"));
        assert!(minimal.contains("lease_enforcement: warn_only"));
    }

    #[test]
    fn render_repo_mutation_includes_policy_fields_when_present() {
        let body: Value = serde_json::from_str(r#"{"owner":"o","name":"r","mode":"primary","default_branch":"main","bundle_access":{"kind":"public_read"},"required_checks":["ci/unit","ci/lint"],"hide_ref_prefixes":["refs/heads/artifacts/"],"closed_change_retention_seconds":86400}"#).unwrap();
        let out = render_repo_mutation(&body, "Updated");
        assert!(
            [
                "Updated repository o/r (primary) on main.",
                "bundle_access: public_read",
                "required_checks: ci/unit, ci/lint",
                "hide_ref_prefixes: refs/heads/artifacts/",
                "closed_retention_secs: 86400",
            ]
            .iter()
            .all(|n| out.contains(n)),
            "{out}"
        );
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
            limit: None,
            offset: 0,
            compact: false,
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

    #[test]
    fn renders_diff_json_and_note() {
        let diff = render_change_diff(
            &serde_json::json!({"base":"1111111111111111","head":"2222222222222222","files_changed":1,"truncated_at":512,"diff":"+ok"}),
        );
        assert!(diff.contains("truncated at 512 bytes") && diff.contains("+ok\n"));
        assert!(render_note(&serde_json::json!({"id":"c1","change_number":4,"path":"a.rs","line":7,"body":"nit","author":{"login":"bob"}}), true).contains("Comment c1 on #4 a.rs:7 by bob"));
        assert!(render_train_execute(&serde_json::json!({"repo":"o/r","base_branch":"main","old_base_oid":"1111111111111111","new_base_oid":"2222222222222222","landed_numbers":[1,2],"evicted_numbers":[]})).contains("landed: #1, #2  evicted: none"));
        assert!(pretty_json(br#"{"landed_numbers":[1]}"#).contains("\"landed_numbers\""));
    }

    #[test]
    fn as_i64_saturates_u64_overflow_and_handles_edge_values() {
        let obj = serde_json::json!({
            "neg": -42_i64,
            "normal": 123_u64,
            "above_max": (i64::MAX as u64) + 1,
            "max": u64::MAX,
            "text": "99",
        });
        assert_eq!(as_i64(&obj, "neg"), -42);
        assert_eq!(as_i64(&obj, "normal"), 123);
        assert_eq!(as_i64(&obj, "above_max"), i64::MAX);
        assert_eq!(as_i64(&obj, "max"), i64::MAX);
        assert_eq!(as_i64(&obj, "text"), 0);
        assert_eq!(as_i64(&obj, "missing"), 0);
    }

    #[test]
    fn pretty_json_handles_plain_text_newline_and_invalid_utf8() {
        assert_eq!(pretty_json(b"plain text\n"), "plain text\n");
        assert_eq!(pretty_json(b"plain text"), "plain text\n");
        assert_eq!(
            pretty_json(b"raw \xff\xfe bytes"),
            "raw \u{fffd}\u{fffd} bytes\n"
        );
        assert_eq!(pretty_json(b"raw \xff\n"), "raw \u{fffd}\n");
    }

    #[test]
    fn render_list_handles_empty_null_and_object_fallback() {
        let empty = render_list(&serde_json::json!([]), "empty\n", |_, _| {
            panic!("should not render items for empty array")
        });
        assert_eq!(empty, "empty\n");

        let null = render_list(&Value::Null, "empty\n", |_, _| {
            panic!("should not render items for null")
        });
        assert_eq!(null, "empty\n");

        let obj = render_list(
            &serde_json::json!({"error": "unexpected", "code": 500}),
            "empty\n",
            |_, _| panic!("should not render items for object"),
        );
        assert!(obj.contains("\"error\": \"unexpected\""));
        assert!(obj.contains("\"code\": 500"));
        assert!(obj.ends_with('\n'));
    }

    #[test]
    fn render_fleet_train_and_peer_heal_tables() {
        let v = |s: &str| serde_json::from_str::<Value>(s).unwrap();
        let out = render_fleet_train(&v(
            r#"{"org":"acme","total_repos":1,"total_open_changes":2,"total_clean":1,"total_blocked":1,"unhealthy_peers":1,"diverged_peers":1,"repos":[{"repo":"acme/web","mode":"primary","default_branch":"main","base_oid":"aaaaaaaaaaaaaaaaaaaa","open_changes":2,"clean_count":1,"blocked_count":1,"active_leases":3,"peer_state":"diverged","peer_consecutive_failures":2}]}"#,
        ));
        assert!(
            out.contains("org=acme")
                && out.contains("total_repos=1 open=2 clean=1 blocked=1 unhealthy=1 diverged=1")
                && out.contains("acme/web")
        );
        assert!(
            render_fleet_train(&v(r#"{"total_repos":0,"repos":[]}"#)).contains("No repositories.")
        );
        let h = render_peer_heal(&v(
            r#"{"repo":"a/b","change_number":5,"merged_commit_oid":"bbbbbbbbbbbbbbbb","outcome":{"kind":"healed_synced"},"peer_status":{"state":{"kind":"synced"}}}"#,
        ));
        assert!(h.contains("#5") && h.contains("bbbbbbbbbbbb") && h.contains("synced"));
        let c = render_peer_heal(&v(
            r#"{"repo":"a/b","change_number":6,"conflict_paths":["x","y"],"outcome":{"kind":"conflict_manual_required"},"peer_status":{"state":{"kind":"diverged"}}}"#,
        ));
        assert!(
            c.contains("conflict_manual_required") && c.contains("x, y") && c.contains("diverged")
        );
    }

    #[test]
    fn render_scan_baseline_and_write_modes() {
        let b = |o: &str, nf: &str| {
            serde_json::from_str::<Value>(&format!(r#"{{"outcome":{o},"repo":"o/r","rev_oid":"1111","baseline_path":"b.json","baselined_count":1,"new_findings":[{nf}],"findings":[{{"path":"old.txt","blob_oid":"3333","code":"p","rule_id":"r1"}}]}}"#)).unwrap()
        };
        let clean = render_scan(&b(r#"{"kind":"findings"}"#, ""));
        assert!(
            clean.contains("CLEAN")
                && clean.contains("baselined=1, new=0")
                && !clean.contains("old.txt")
        );
        let dirty = render_scan(&b(
            r#"{"kind":"findings"}"#,
            r#"{"path":"new.txt","blob_oid":"4444","code":"p","rule_id":"r2"}"#,
        ));
        assert!(
            dirty.contains("FINDINGS") && dirty.contains("new.txt") && !dirty.contains("old.txt")
        );
        assert!(
            render_scan(&b(r#"{"kind":"truncated","reason":"cap"}"#, ""))
                .contains("TRUNCATED (cap)")
        );
        let w = render_scan(&serde_json::from_str(r#"{"outcome":{"kind":"findings"},"repo":"o/r","rev_oid":"1111","baseline_written":"out.json","baseline_entries":3}"#).unwrap());
        assert!(w.contains("out.json (3 entries)"));
    }
}
