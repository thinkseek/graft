//! Pure deterministic conflict-resolution primitives for #26 (zero IO);
//! incompatible same-key edits fail closed so semantic conflicts still block.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

/// Strategy declared for a conflict path in trusted-base `.graft/policy.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MechanicalStrategy {
    /// Three-way line-set union, deduped and globally sorted.
    SortedLinesUnion,
    /// Keep the common-ancestor (merge stage 1) blob.
    TakeBase,
    /// Accept the incoming side's (stage 3) regenerated blob.
    Regenerate,
}

/// One conflict path paired with its declared strategy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathResolution {
    pub path: String,
    pub strategy: MechanicalStrategy,
}

fn line_set(text: &str) -> BTreeSet<String> {
    text.split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .filter(|l| !l.is_empty())
        .map(String::from)
        .collect()
}

/// Ambiguity key: first `=`/whitespace field, else the whole line.
fn entry_key(line: &str) -> &str {
    if let Some(eq) = line.find('=') {
        &line[..eq]
    } else if let Some(ws) = line.find(char::is_whitespace) {
        &line[..ws]
    } else {
        line
    }
}

fn group(lines: &BTreeSet<String>) -> BTreeMap<String, BTreeSet<String>> {
    let mut map: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for line in lines {
        map.entry(entry_key(line).to_string())
            .or_default()
            .insert(line.clone());
    }
    map
}

/// Merge one key; `Err` on incompatible same-key edits.
fn merge_key(
    key: &str,
    base: &BTreeSet<String>,
    ours: &BTreeSet<String>,
    theirs: &BTreeSet<String>,
) -> Result<BTreeSet<String>, String> {
    if ours == theirs {
        return Ok(ours.clone());
    }
    if ours == base {
        return Ok(theirs.clone());
    }
    if theirs == base {
        return Ok(ours.clone());
    }
    if ours.is_empty() || theirs.is_empty() {
        return Err(format!("delete/modify ambiguity for key {key}"));
    }
    // A base line removed by either side while the sides diverge is a
    // delete/modify conflict. This must precede the subset shortcut: when one
    // side deletes a same-key line and the other keeps it and adds more, the
    // subset branch would otherwise return the superset and resurrect the
    // deletion. Fail closed so the user's edit is never silently dropped.
    let base_removal =
        base.difference(ours).next().is_some() || base.difference(theirs).next().is_some();
    if base_removal {
        return Err(format!("divergent modification of key {key}"));
    }
    if ours.is_subset(theirs) || theirs.is_subset(ours) {
        return Ok(if ours.len() >= theirs.len() {
            ours.clone()
        } else {
            theirs.clone()
        });
    }
    // No base removal here: union the pure additions; subset cases returned above.
    let mut merged = ours.clone();
    merged.extend(theirs.iter().cloned());
    Ok(merged)
}

/// Sorted union of three manifest stages (missing blobs = empty sets).
#[must_use = "ambiguous manifests must not be silently merged"]
pub fn union_sorted_lines(base: &str, ours: &str, theirs: &str) -> Result<String, String> {
    let (b, o, t) = (line_set(base), line_set(ours), line_set(theirs));
    let (bk, ok, tk) = (group(&b), group(&o), group(&t));
    let keys: BTreeSet<String> = bk
        .keys()
        .chain(ok.keys())
        .chain(tk.keys())
        .cloned()
        .collect();
    let mut out = BTreeSet::new();
    for key in &keys {
        let empty = BTreeSet::new();
        let merged = merge_key(
            key,
            bk.get(key).unwrap_or(&empty),
            ok.get(key).unwrap_or(&empty),
            tk.get(key).unwrap_or(&empty),
        )?;
        out.extend(merged);
    }
    if out.is_empty() {
        return Ok(String::new());
    }
    let mut lines: Vec<String> = out.into_iter().collect();
    lines.sort();
    lines.push(String::new()); // trailing newline
    Ok(lines.join("\n"))
}
