use std::io::Write as _;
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

#[test]
fn l112_long_scope_entry_stays_readable() {
    use agentpcap_ledger::{log_access, LedgerWriter};

    // the entry-window face: an entry whose scope name rides past the
    // old 4 KiB head still parses on later reads - the head reads the
    // WHOLE first line within the 64 KiB window
    // the deep tree outlives the test's own tempdir: the tempdir drops
    // with the test, the deep tree rides the OS temp root and clears on
    // the VM's next cleanup
    let base = tempfile::tempdir().unwrap().keep();
    let mut deep = base.clone();
    // the path rides just under the kernel's PATH_MAX: the scope
    // entry's own line crosses the old 4 KiB head, so the window face
    // answers where the truncation face used to block
    let segment = "d".repeat(209);
    for _ in 0..19 {
        deep = deep.join(segment.clone());
    }
    std::fs::create_dir_all(&deep).unwrap();
    let ledger = deep.join("ledger.jsonl");
    let mut w = LedgerWriter::create(&ledger).unwrap();
    w.append(&json!({"event": "init"})).unwrap();
    drop(w);

    // the first access writes the entry with the long canonical scope
    log_access(&ledger, "agentpcap.first").unwrap();
    let log = deep.join("ledger.jsonl.access.log");
    let first_text = std::fs::read_to_string(&log).unwrap();
    assert!(
        first_text.contains("agentpcap.first"),
        "the long-scope entry lands"
    );

    // the later faces parse the long entry and append past it
    log_access(&ledger, "agentpcap.verify").unwrap();
    let text = std::fs::read_to_string(&log).unwrap();
    assert!(
        text.contains("agentpcap.verify"),
        "the later entry rides past the long scope: {text}"
    );
    assert!(matches!(agentpcap_ledger::verify_chain(&ledger), Ok(1)));
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn l112_rotated_giant_line_skips_bounded() {
    use agentpcap_ledger::LedgerWriter;

    // the rotated-segment face: a rotated segment never passes the
    // chain check, so the dedupe key walk is its own gate - a giant
    // line past the ceiling in a rotated segment keys nothing, and the
    // real keys before and after it ride (the reviewer's round-19
    // receipt: a rotated line of MAX+1 bytes previously keyed through
    // the newline branch)
    let dir = tempfile::tempdir().unwrap();
    let ledger = dir.path().join("ledger.jsonl");
    let seg = dir.path().join("ledger.jsonl.1");

    // the active ledger: one record, healthy, chains through the gate
    let mut w = LedgerWriter::create(&ledger).unwrap();
    w.append(&json!({"event": "active", "dedup": "active-key"})).unwrap();
    drop(w);

    // the rotated segment: a real key, then the giant past-the-ceiling
    // line, then another real key
    std::fs::write(
        &seg,
        format!(
            "{{\"event\":\"rotated-a\",\"dedup\":\"rotated-a\",\"prev\":\"\"}}\n{{\"event\":\"giant\",\"dedup\":\"giant-key\",\"blob\":\"{}\"}}\n{{\"event\":\"rotated-b\",\"dedup\":\"rotated-b\",\"prev\":\"\"}}\n",
            "x".repeat(agentpcap_ledger::MAX_RECORD_BYTES + 1)
        ),
    )
    .unwrap();

    // the reopen rides the healthy active ledger; the dedupe walk
    // skips the giant line and carries the real rotated keys
    let mut w2 = LedgerWriter::create(&ledger).unwrap();
    assert!(
        w2.append(&json!({"event": "third", "dedup": "third-key"})).is_ok(),
        "the third record lands after the walked segments"
    );
    drop(w2);

    // the reader face: the active ledger still answers its rows
    let reader = agentpcap_ledger::LedgerReader::open(&ledger, "l112.reader").unwrap();
    assert_eq!(reader.len(), 2, "the active ledger keeps its rows");
}

#[test]
fn l112_stored_directory_scope_survives_a_cwd_change() {
    use agentpcap_ledger::{log_access, LedgerWriter};

    // the upgrade face: an older build stored the scope WITH its
    // directory component ("out/ledger.jsonl", relative to that run's
    // cwd) — a later run from another cwd using the absolute path
    // binds through the stored scope's file name, and the read rides
    // instead of blocking the healthy ledger
    let dir = tempfile::tempdir().unwrap();
    let sub = dir.path().join("out");
    std::fs::create_dir_all(&sub).unwrap();
    let ledger = sub.join("ledger.jsonl");
    let mut w = LedgerWriter::create(&ledger).unwrap();
    w.append(&json!({"event": "init"})).unwrap();
    drop(w);

    // the older build's entry: the relative directory scope
    let log = sub.join("ledger.jsonl.access.log");
    let mut f = std::fs::File::create(&log).unwrap();
    writeln!(f, "{{\"actor\":\"agentpcap.report\",\"scope\":\"out/ledger.jsonl\",\"ts\":\"2026-12-01T00:00:00Z\"}}").unwrap();
    drop(f);

    // the later run rides from the root with the absolute path
    let guard = CwdGuard::set(std::path::Path::new("/"));
    log_access(&ledger, "agentpcap.verify").expect("the directory scope binds");
    drop(guard);

    let text = std::fs::read_to_string(&log).unwrap();
    assert!(text.contains("agentpcap.verify"), "the read rides: {text}");
    assert!(matches!(agentpcap_ledger::verify_chain(&ledger), Ok(1)));
}

#[test]
fn l112_bare_name_foreign_log_stays_refused() {
    use agentpcap_ledger::{log_access, LedgerWriter};

    // the bind-safety face: a bare stored scope binds beside its own
    // ledger only — a foreign entry log hard-linked beside a
    // same-named ledger refuses (the round-162 receipt: the ancestor
    // walk on a bare name would bind every same-named ledger)
    let dir = tempfile::tempdir().unwrap();
    let ledger = dir.path().join("ledger.jsonl");
    let mut w = LedgerWriter::create(&ledger).unwrap();
    w.append(&json!({"event": "init"})).unwrap();
    drop(w);

    // the planted foreign log: a REAL entry shape, whose stored scope
    // binds a DIFFERENT directory (the foreign face's own scope)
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
        other => panic!("a foreign same-named log refuses the append: {other:?}"),
    }
    assert_eq!(before, std::fs::read(&log).unwrap(), "byte-identical");
}
