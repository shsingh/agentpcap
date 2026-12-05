// L112 — the scope-bind regression cells (`tests/matrix/LEDGER.md`,
// the C020 lane).
// The access log's entries carry the ledger's canonical path, so the
// bind face survives working-directory changes and spelling
// differences: a stored entry written under one spelling stays
// healthy through a run from another cwd, and a log bound to another
// ledger's path refuses with the planted file byte-identical.
// Spec: docs/spec.md#7-the-flow-ledger.
// Cell ledger: tests/matrix/LEDGER.md.

use agentpcap_ledger::{log_access, LedgerWriter};
use serde_json::json;

struct CwdGuard(std::path::PathBuf);
impl CwdGuard {
    fn set(p: &std::path::Path) -> Self {
        let back = std::env::current_dir().unwrap();
        std::env::set_current_dir(p).unwrap();
        CwdGuard(back)
    }
}
impl Drop for CwdGuard {
    fn drop(&mut self) {
        std::env::set_current_dir(&self.0).unwrap();
    }
}

#[test]
fn l112_scope_bind_survives_a_cwd_change() {
    let dir = tempfile::tempdir().unwrap();
    let ledger = dir.path().join("ledger.jsonl");
    let mut w = LedgerWriter::create(&ledger).unwrap();
    w.append(&json!({"event": "init"})).unwrap();
    drop(w);

    // the first run stores its entry from the ledger's own directory
    // (the stored scope = the canonical path)
    log_access(&ledger, "agentpcap.first").unwrap();
    let log = dir.path().join("ledger.jsonl.access.log");
    let first = std::fs::read_to_string(&log).unwrap();
    assert!(
        first.contains("\"agentpcap.first\""),
        "the first entry lands: {first}"
    );

    // a later run chdirs elsewhere and spells the ledger through its
    // parent: the canonical bind ties both sides and the read rides
    let guard = CwdGuard::set(std::path::Path::new("/"));
    log_access(&ledger, "agentpcap.verify")
        .expect("the cwd-changed run appends through the canonical bind");
    drop(guard);

    let text = std::fs::read_to_string(&log).unwrap();
    assert!(
        text.contains("\"agentpcap.verify\""),
        "the cwd-changed run's entry rides the same log: {text}"
    );

    // the ledger still chains
    assert!(matches!(agentpcap_ledger::verify_chain(&ledger), Ok(1)));
}

#[test]
fn l112_foreign_scope_stays_refused() {
    let dir = tempfile::tempdir().unwrap();
    let ledger = dir.path().join("ledger.jsonl");
    let mut w = LedgerWriter::create(&ledger).unwrap();
    w.append(&json!({"event": "init"})).unwrap();
    drop(w);

    // a foreign log binds another ledger's canonical path: refuse
    // with the planted file byte-identical
    let log = dir.path().join("ledger.jsonl.access.log");
    std::fs::write(
        &log,
        "{\"actor\":\"agentpcap.report\",\"scope\":\"/elsewhere/ledger.jsonl\",\"ts\":\"2026-12-01T00:00:00Z\"}\n",
    )
    .unwrap();
    let before = std::fs::read(&log).unwrap();
    match log_access(&ledger, "agentpcap.verify") {
        Err(agentpcap_ledger::LedgerError::Io(e)) => {
            assert!(
                format!("{e}").contains("another ledger's scope"),
                "the foreign-scope face names itself: {e}"
            );
        }
        other => panic!("a foreign-scope log refuses the append: {other:?}"),
    }
    assert_eq!(before, std::fs::read(&log).unwrap());
}

#[test]
fn l112_stored_relative_scope_survives_a_cwd_change() {
    use agentpcap_ledger::{verify_chain, LedgerReader};
    use std::io::Write as _;

    // the compatibility face: a log entry an OLDER build stored with a
    // relative scope ("ledger.jsonl") still binds the same file when a
    // later run walks in from another cwd
    let dir = tempfile::tempdir().unwrap();
    let ledger = dir.path().join("ledger.jsonl");
    let mut w = LedgerWriter::create(&ledger).unwrap();
    w.append(&json!({"event": "init"})).unwrap();
    drop(w);

    let log = dir.path().join("ledger.jsonl.access.log");
    let mut f = std::fs::File::create(&log).unwrap();
    writeln!(f, "{{\"actor\":\"agentpcap.report\",\"scope\":\"ledger.jsonl\",\"ts\":\"2026-12-01T00:00:00Z\"}}").unwrap();
    drop(f);

    // the later run rides from another cwd with the absolute spelling
    let guard = CwdGuard::set(std::path::Path::new("/"));
    log_access(&ledger, "agentpcap.verify").expect("the stored relative scope binds");
    drop(guard);

    let text = std::fs::read_to_string(&log).unwrap();
    assert!(text.contains("\"agentpcap.verify\""), "the entry rides: {text}");
    // the ledger still chains and the reader answers its rows
    assert!(matches!(verify_chain(&ledger), Ok(1)));
    let reader = LedgerReader::open(&ledger, "l112.reader").unwrap();
    assert_eq!(reader.len(), 1);
}

#[test]
fn l112_spliced_giant_line_refuses_at_every_gate() {
    use agentpcap_ledger::LedgerError;

    // the spliced segment's reachable face: a hand-spliced giant line
    // routes through the chain check at every gated face - verify, the
    // writer's check-gated reopen, and the reader - and each answers
    // the same parse face. The dedupe key walk carries the ceiling
    // behind those gates as defense in depth
    let dir = tempfile::tempdir().unwrap();
    let ledger = dir.path().join("ledger.jsonl");
    let mut w = LedgerWriter::create(&ledger).unwrap();
    w.append(&json!({"event": "init", "dedup": "one", "blob": "k"})).unwrap();
    w.append(&json!({"event": "init", "dedup": "two", "blob": "k"})).unwrap();
    drop(w);

    let text = std::fs::read_to_string(&ledger).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    let giant = "x".repeat(agentpcap_ledger::MAX_RECORD_BYTES + 10);
    let spliced = format!(
        "{}\n{{\"event\":\"giant\",\"dedup\":\"giant-dedupe\",\"blob\":\"{}\"}}\n{}\n",
        lines[0], giant, lines[1]
    );
    std::fs::write(&ledger, &spliced).unwrap();

    assert!(
        matches!(
            agentpcap_ledger::verify_chain(&ledger),
            Err(LedgerError::Format(1))
        ),
        "verify answers the parse face on the giant line"
    );
    assert!(
        matches!(
            LedgerWriter::create(&ledger),
            Err(LedgerError::Format(1))
        ),
        "the reopen refuses the giant line at the check gate"
    );
    assert!(
        matches!(
            agentpcap_ledger::LedgerReader::open(&ledger, "l112.reader"),
            Err(LedgerError::Format(1))
        ),
        "the reader refuses the giant line at the parse gate"
    );
}
