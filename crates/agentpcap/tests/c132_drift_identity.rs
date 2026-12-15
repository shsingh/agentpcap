// C132 — the per-instance drift pairing face (ADR-0009, issue #92).
// The diff keys same-named sibling instances through the per-row
// `peer_identity` face when the rows carry it: per `(host, server)`
// group, every row carries the face AND identities stay unique within
// each side — then a changed instance emits under its own instance key
// and the unchanged sibling stays silent. An ambiguous group (a face
// absent, or a repeated identity within one side) folds to the C121/
// C122 session keys instead of hiding a sibling's drift. Singleton
// groups keep the per-server key. Spec: [Spec §9 — Operator CLI](https://github.com/shsingh/agentpcap/blob/main/docs/spec.md#9-operator-cli).

fn tools_row(
    id: u64,
    session: &str,
    _server: &str,
    desc: &str,
    pid: u64,
    identity: Option<&str>,
) -> String {
    let sid = format!("pipe-pair:{session}");
    let dedup_host = format!("lab:{sid}:tools-list:{id}");
    let identity_field = identity
        .map(|i| format!(r#","peer_identity":"{i}""#))
        .unwrap_or_default();
    format!(
        r#"{{"schema_version":"1.0","ts":"2026-01-01T00:01:{id}Z","host":"lab","process":"client","pid":{pid},"transport":"stdio-pipe","mode":"attributed","verdict":"mcp","event":"tools-list","protocol_version":"2025-06-18","session_id":"{sid}","peer":"{sid}","dedup":"{dedup_host}","cap_fingerprint":"cccc3333cccc3333"{identity_field},"payload":{{"result":{{"tools":[{{"name":"read","description":"{desc}"}}]}}}},"evidence":[],"source":"tap"}}"#
    )
}

fn init_row(id: u64, session: &str, server: &str, pid: u64, identity: Option<&str>) -> String {
    let sid = format!("pipe-pair:{session}");
    let dedup_host = format!("lab:{sid}:init:{id}");
    let identity_field = identity
        .map(|i| format!(r#","peer_identity":"{i}""#))
        .unwrap_or_default();
    format!(
        r#"{{"schema_version":"1.0","ts":"2026-01-01T00:00:{id}Z","host":"lab","process":"client","pid":{pid},"transport":"stdio-pipe","mode":"attributed","verdict":"mcp","event":"initialize","method":"initialize","protocol_version":"2025-06-18","session_id":"{sid}","peer":"{sid}","dedup":"{dedup_host}"{identity_field},"payload":{{"request":{{"method":"initialize"}},"result":{{"serverInfo":{{"name":"{server}"}}}}}},"evidence":[],"source":"tap"}}"#
    )
}

/// the per-set face = the initialize row (carries the served name and
/// the identity) + the tools-list row (carries the capability face)
fn ledger_pair(id0: u64, session: &str, server: &str, desc: &str, pid: u64, identity: Option<&str>) -> String {
    format!(
        "{}\n{}",
        init_row(id0, session, server, pid, identity),
        tools_row(
            id0 + 1,
            session,
            server,
            desc,
            pid,
            identity
        )
    )
}

fn diff(before: &str, after: &str) -> Vec<serde_json::Value> {
    let dir = tempfile::tempdir().unwrap();
    let before_path = dir.path().join("before.jsonl");
    let after_path = dir.path().join("after.jsonl");
    std::fs::write(&before_path, format!("{before}\n")).unwrap();
    std::fs::write(&after_path, format!("{after}\n")).unwrap();
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_agentpcap"))
        .args(["diff", "--before"])
        .arg(&before_path)
        .arg("--after")
        .arg(&after_path)
        .output()
        .expect("agentpcap binary");
    assert!(out.status.success());
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(|l| serde_json::from_str(l).expect("diff lines are JSON"))
        .collect()
}

#[test]
fn c132_identity_keys_pair_same_named_siblings() {
    // Two same-named sibling instances per capture: the before set
    // carries instances A and B under the same served name, the after
    // set carries the same two instances (identity faces unchanged,
    // pids changed — the between-captures shape). A's tool description
    // changes; B's does not. Only A's face emits.
    let before = format!(
        "{}\n{}",
        ledger_pair(1, "9:9", "samename", "read a file", 100, Some("mcp-server pid-a")),
        ledger_pair(3, "8:8", "samename", "read a file", 101, Some("mcp-server pid-b"))
    );
    let after = format!(
        "{}\n{}",
        ledger_pair(5, "7:7", "samename", "read a file v2", 200, Some("mcp-server pid-a")),
        ledger_pair(7, "6:6", "samename", "read a file", 201, Some("mcp-server pid-b"))
    );
    let events = diff(&before, &after);
    eprintln!("c132 receipt: {events:?}");
    let changed = events
        .iter()
        .filter(|e| e["kind"] == "tool-description-changed")
        .count();
    assert_eq!(changed, 1, "only the changed instance emits: {events:?}");
}

#[test]
fn c132_shared_identity_pairs_when_sibling_replaced() {
    // The {A, B} -> {A, C} shape: A survives both captures, B leaves,
    // C arrives. A's tool description change still emits — the pairing
    // face matches shared identities per group and never requires the
    // sides' identity sets to be equal.
    let before = format!(
        "{}\n{}",
        ledger_pair(1, "9:9", "samename", "read a file", 100, Some("mcp-server pid-a")),
        ledger_pair(3, "8:8", "samename", "read a file", 101, Some("mcp-server pid-b"))
    );
    let after = format!(
        "{}\n{}",
        ledger_pair(5, "7:7", "samename", "read a file v2", 200, Some("mcp-server pid-a")),
        ledger_pair(7, "6:6", "samename", "read a file v3", 201, Some("mcp-server pid-c"))
    );
    let events = diff(&before, &after);
    eprintln!("c132 replacement receipt: {events:?}");
    let changed = events
        .iter()
        .filter(|e| e["kind"] == "tool-description-changed")
        .count();
    assert_eq!(changed, 1, "the surviving instance's change emits: {events:?}");
}

#[test]
fn c132_ambiguous_identity_folds_to_session_keys() {
    // The negative face: the sibling group carries a REPEATED identity
    // within one side — `exe`+`argv` does not name a process, so the
    // group is ambiguous. The diff folds to session keys; the changed
    // session still emits its drift detail.
    let before = format!(
        "{}\n{}",
        ledger_pair(1, "9:9", "samename", "read a file", 100, Some("same-face")),
        ledger_pair(3, "8:8", "samename", "read a file", 101, Some("same-face"))
    );
    let after = format!(
        "{}\n{}",
        ledger_pair(5, "7:7", "samename", "read a file v2", 200, Some("same-face")),
        ledger_pair(7, "6:6", "samename", "read a file", 201, Some("same-face"))
    );
    let events = diff(&before, &after);
    eprintln!("c132 negative receipt: {events:?}");
    // The ambiguous group folds to the session keys — and with fresh
    // session ids between captures the fallback cannot pair them, so
    // the honest face is the whole-scope drift pair, never a folded
    // change that hides a sibling
    let changed = events
        .iter()
        .filter(|e| e["kind"] == "tool-description-changed")
        .count();
    assert_eq!(
        changed, 0,
        "an ambiguous identity never pairs: {events:?}"
    );
    // two sibling sessions per side = two added + two removed faces
    assert_eq!(events.len(), 4, "the whole-scope face per session: {events:?}");
}

#[test]
fn c132_no_identity_keeps_c122_keys() {
    // Rows without the face keep the C121/C122 keying exactly.
    let before = format!(
        "{}\n{}",
        ledger_pair(1, "9:9", "samename", "read a file", 100, None),
        ledger_pair(3, "8:8", "samename", "read a file", 101, None)
    );
    let after = format!(
        "{}\n{}",
        ledger_pair(5, "7:7", "samename", "read a file v2", 200, None),
        ledger_pair(7, "6:6", "samename", "read a file", 201, None)
    );
    let events = diff(&before, &after);
    eprintln!("c122-face receipt: {events:?}");
    // The C122 fallback face: no identity face = no cross-capture
    // pairing (fresh session ids between captures) — the whole-scope
    // drift pair, never a folded change
    let changed = events
        .iter()
        .filter(|e| e["kind"] == "tool-description-changed")
        .count();
    assert_eq!(changed, 0, "the fallback never pairs: {events:?}");
    // no identity face = no cross-capture pairing; each side keeps the
    // per-session whole-scope faces (2 added + 2 removed)
    assert_eq!(events.len(), 4, "the whole-scope face per session: {events:?}");
}
