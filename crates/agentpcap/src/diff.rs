// The diff: two report sets in, capability drift events out. Normative
// source: [Spec §9 — Operator CLI](https://github.com/shsingh/agentpcap/blob/main/docs/spec.md#9-operator-cli). The drift surfaces from ledger
// data only: new tools, changed tool descriptions, removed tools and
// re-scoped servers (the capability fingerprint change), never from
// decryption and never from a scan.

use crate::report::{sessions, stamp};
use serde_json::{json, Value};

/// The tool map: name -> description, per session.
fn tools(view: &Value) -> Vec<(String, String)> {
    view["tools"]
        .as_array()
        .map(|list| {
            list.iter()
                .map(|t| {
                    (
                        t["name"].as_str().unwrap_or_default().to_string(),
                        t["description"].as_str().unwrap_or_default().to_string(),
                    )
                })
                .collect()
        })
        .unwrap_or_default()
}

/// The capability drift between two report sets. The `before` set and
/// the `after` set name two ledgers; each renders through the sessions
/// view; the drift events stream to the caller in the emit order.
pub fn drift(before_path: &std::path::Path, after_path: &std::path::Path) -> Result<Vec<Value>, String> {
    let before = sessions(before_path, "agentpcap.diff")?;
    let after = sessions(after_path, "agentpcap.diff")?;
    // The sessions of the two sets key by the server face when present
    // (the operator's per-server drift — the same served server tracks
    // across time), else by the session id face.
    //
    // The served name identifies the SERVER SOFTWARE, not a unique
    // instance: when one set holds two sessions advertising the same
    // (host, server) face, a server key would fold them into one map
    // slot — only the last session in order survives, and an unchanged
    // sibling would hide its peer's changed tools or capabilities
    // (peer review 4662429079). A duplicated face rides the session-id
    // keys in BOTH sets, so every distinct peer keeps its own slot: an
    // unmatched peer surfaces as whole-scope drift, and a matched peer
    // keeps per-instance faces. The per-server key only fires when the
    // (host, server) face names exactly one session on each side.
    // The dup scan runs PER SET: a server appearing once in each set is
    // the between-captures shape (two fresh taps, new pipe faces per
    // capture) and pairs by the server face — the fallback keys never
    // pair across captures (peer review 4662904887). Only a duplicate
    // WITHIN one set marks the face shared.
    let mut duplicated = std::collections::BTreeSet::new();
    for set in [&before, &after] {
        let mut seen = std::collections::BTreeSet::new();
        for v in set {
            let server = v["server"].as_str().unwrap_or_default();
            if server.is_empty() {
                continue;
            }
            let host = v["host"].as_str().unwrap_or_default();
            if !seen.insert(format!("{host}@{server}")) {
                duplicated.insert(format!("{host}@{server}"));
            }
        }
    }
    // The per-instance identity face (issue #92, ADR-0009): when the
    // `peer_identity` face rides BOTH sets, the keys pair instances
    // `instance:{host}@{server}:{peer_identity}` — pids change between
    // captures, the identity does not. Sets without the face keep the
    // C121/C122 keys (per-server when unambiguous, else the session id).
    // The per-instance identity face (issue #92, ADR-0009): when pipe
    // rows carry a `peer_identity` face, same-named sibling instances
    // pair `instance:{host}@{server}:{peer_identity}` — pids change
    // between captures, the identity does not. Per the review faces:
    // the keying applies ONLY to a `(host, server)` group whose name
    // repeats (sibling groups) AND only when every row of that group
    // carries the face AND the identities are unique within each side
    // per group — `exe`+`argv` is not unique per process, so an
    // ambiguous group folds to session keys rather than silently
    // hiding a sibling's drift. Singleton groups keep the C121
    // per-server key; sets without the face keep the C121/C122 keys.
    // Per the review faces, the face qualifies per group only when the
    // name repeats (sibling group), every row of the group carries the
    // face, and identities are unique within each side — an ambiguous
    // group folds to session keys instead of hiding a sibling's drift.
    fn side_groups(rows: &[Value]) -> std::collections::BTreeMap<String, Vec<String>> {
        // Per the review faces the face qualifies per session, not per
        // row: every session of the group rides exactly one identity,
        // and the group's session identities stay distinct within the
        // side — `exe`+`argv` is not unique per process, so an
        // ambiguous session face folds the group to session keys
        // instead of hiding a sibling's drift. One pass per side; both
        // maps key by session id, so the work stays linear in the row
        // count with no per-row session search.
        let mut faces: std::collections::BTreeMap<String, std::collections::BTreeMap<String, String>> =
            std::collections::BTreeMap::new();
        let mut group_sessions: std::collections::BTreeMap<String, std::collections::BTreeSet<String>> =
            std::collections::BTreeMap::new();
        for v in rows {
            let host = v["host"].as_str().unwrap_or_default();
            let server = v["server"].as_str().unwrap_or_default();
            if server.is_empty() {
                continue;
            }
            let g = format!("{host}@{server}");
            let id = v["session_id"].as_str().unwrap_or_default();
            group_sessions.entry(g.clone()).or_default().insert(id.to_string());
            if let Some(identity) = v["peer_identity"].as_str() {
                let entry = faces.entry(g).or_default();
                entry
                    .entry(id.to_string())
                    .and_modify(|stored: &mut String| {
                        if stored != identity {
                            *stored = "\u{1}".to_string();
                        }
                    })
                    .or_insert_with(|| identity.to_string());
            }
        }
        let mut ids: std::collections::BTreeMap<String, Vec<String>> =
            std::collections::BTreeMap::new();
        for (g, entry) in faces {
            let session_count = group_sessions.get(&g).map_or(0, |s| s.len());
            let ambiguous = entry
                .iter()
                .any(|(_, i): (&String, &String)| {
                    i.is_empty() || i.contains(char::from(1))
                });
            let mut d: Vec<&str> = entry.values().map(|s: &String| s.as_str()).collect();
            d.sort_unstable();
            d.dedup();
            if entry.len() == session_count && d.len() == entry.len() && !ambiguous {
                ids.insert(g, entry.into_values().collect());
            }
        }
        ids
    }
    let before_groups = side_groups(&before);
    let after_groups = side_groups(&after);
    let instance_groups: std::collections::HashSet<String> = before_groups
        .keys()
        .filter(|g| {
            duplicated.contains(*g) && after_groups.contains_key(*g)
        })
        .map(|g| g.to_string())
        .collect();
    let key = |v: &Value| -> String {
        let host = v["host"].as_str().unwrap_or_default();
        let server = v["server"].as_str().unwrap_or_default();
        let group = format!("{host}@{server}");
        if !server.is_empty()
            && instance_groups.contains(&group)
        {
            if let Some(identity) = v["peer_identity"].as_str() {
                return format!("instance:{host}@{server}:{identity}");
            }
        }
        if !server.is_empty() && !duplicated.contains(&format!("{host}@{server}")) {
            // the per-server drift: the served name tracks across time
            format!("server:{host}@{server}")
        } else {
            format!(
                "session:{host}@{}",
                v["session_id"].as_str().unwrap_or_default()
            )
        }
    };
    let before_map: std::collections::BTreeMap<String, Value> = before
        .iter()
        .map(|v| (key(v), v.clone()))
        .collect();
    let after_map: std::collections::BTreeMap<String, Value> = after
        .iter()
        .map(|v| (key(v), v.clone()))
        .collect();
    let mut out = Vec::new();
    for (k, a) in &after_map {
        match before_map.get(k) {
            None => {
                // a server that appears after the before set is drift on
                // its whole scope
                let list = tools(a)
                    .into_iter()
                    .map(|(n, _)| n)
                    .collect::<Vec<_>>();
                if !list.is_empty() {
                    out.push(json!({
                        "ts": stamp(),
                        "kind": "tools-added",
                        "host": a["host"],
                        "server": a["server"],
                        "session_id": a["session_id"],
                        "tools": list,
                    }));
                }
            }
            Some(b) => {
                let added: Vec<String> = tools(a)
                    .iter()
                    .filter(|(n, _)| !tools(b).iter().any(|(bn, _)| bn == n))
                    .map(|(n, _)| n.clone())
                    .collect();
                let removed: Vec<String> = tools(b)
                    .iter()
                    .filter(|(n, _)| !tools(a).iter().any(|(an, _)| an == n))
                    .map(|(n, _)| n.clone())
                    .collect();
                if !added.is_empty() {
                    out.push(json!({
                        "ts": stamp(),
                        "kind": "tools-added",
                        "host": a["host"],
                        "server": a["server"],
                        "session_id": a["session_id"],
                        "tools": added,
                    }));
                }
                if !removed.is_empty() {
                    out.push(json!({
                        "ts": stamp(),
                        "kind": "tools-removed",
                        "host": a["host"],
                        "server": a["server"],
                        "session_id": a["session_id"],
                        "tools": removed,
                    }));
                }
                for (n, d) in tools(a) {
                    if let Some((_, before_desc)) = tools(b).iter().find(|(bn, _)| *bn == n) {
                        if *before_desc != d {
                            out.push(json!({
                                "ts": stamp(),
                                "kind": "tool-description-changed",
                                "host": a["host"],
                                "server": a["server"],
                                "session_id": a["session_id"],
                                "tool": n,
                                "before": before_desc,
                                "after": d,
                            }));
                        }
                    }
                }
                let fb = b["cap_fingerprint"].as_str().unwrap_or_default();
                let fa = a["cap_fingerprint"].as_str().unwrap_or_default();
                if !fb.is_empty() && !fa.is_empty() && fb != fa {
                    out.push(json!({
                        "ts": stamp(),
                        "kind": "server-rescoped",
                        "host": a["host"],
                        "server": a["server"],
                        "session_id": a["session_id"],
                        "before": fb,
                        "after": fa,
                    }));
                } else if fb.is_empty() && fa.is_empty() && !tools(b).is_empty() {
                    // a re-scope without plaintext fingerprints still
                    // surfaces from the tool set itself
                    let changed = tools(a).len() != tools(b).len()
                        || tools(a)
                            .iter()
                            .any(|(n, d)| tools(b).iter().any(|(bn, bd)| bn == n && bd != d));
                    if changed {
                        out.push(json!({
                            "ts": stamp(),
                            "kind": "server-rescoped",
                            "host": a["host"],
                            "server": a["server"],
                            "session_id": a["session_id"],
                            "before": null,
                            "after": null,
                        }));
                    }
                }
            }
        }
    }
    // servers that vanished between the sets: the scope left
    for (k, b) in &before_map {
        if !after_map.contains_key(k) {
            let list = tools(b)
                .into_iter()
                .map(|(n, _)| n)
                .collect::<Vec<_>>();
            if !list.is_empty() {
                out.push(json!({
                    "ts": stamp(),
                    "kind": "tools-removed",
                    "host": b["host"],
                    "server": b["server"],
                    "session_id": b["session_id"],
                    "tools": list,
                }));
            }
        }
    }
    Ok(out)
}
