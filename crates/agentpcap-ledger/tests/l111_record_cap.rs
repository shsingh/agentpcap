// L111 — the record ceiling face (`tests/matrix/LEDGER.md`, C020 lane).
// The writer refuses an oversized record at append: the write face and
// the chain check share MAX_RECORD_BYTES, so a record the write face
// accepts can never be a record the reopen or the verify face refuses.
// Spec: [Spec §7 — The flow ledger](https://github.com/shsingh/agentpcap/blob/main/docs/spec.md#7-the-flow-ledger).
// Cell ledger: tests/matrix/LEDGER.md.

use agentpcap_ledger::{LedgerWriter, MAX_RECORD_BYTES};
use serde_json::json;

fn oversized_payload(n: usize) -> String {
    "x".repeat(n)
}

#[test]
fn l111_writer_refuses_an_oversized_record() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ledger.jsonl");
    let mut w = LedgerWriter::create(&path).unwrap();

    // 1 record over the ceiling: the append answers the Format face
    let big = json!({"event": "init", "blob": oversized_payload(MAX_RECORD_BYTES)});
    match w.append(&big) {
        Err(agentpcap_ledger::LedgerError::Format(_)) => {}
        other => panic!("the oversized append refuses with the Format face: {other:?}"),
    }

    // the ledger kept its state: the refused record never lands, and
    // both read faces answer the clean empty ledger
    drop(w);
    use agentpcap_ledger::LedgerReader;
    assert!(
        matches!(agentpcap_ledger::verify_chain(&path), Ok(0)),
        "the refused ledger still chains empty"
    );
    let reader = LedgerReader::open(&path, "l111.reopen").unwrap();
    assert_eq!(reader.len(), 0, "the refused record never lands");
}

#[test]
fn l111_borderline_record_still_lands() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ledger.jsonl");
    let mut w = LedgerWriter::create(&path).unwrap();

    // a record riding under the ceiling still appends: the slack rides
    // the prev face and the envelope, and the final line stays inside
    let blob = oversized_payload(MAX_RECORD_BYTES - 96);
    let inside = json!({"event": "init", "blob": blob});
    assert!(
        w.append(&inside).is_ok(),
        "a record inside the ceiling lands"
    );
    drop(w);
    use agentpcap_ledger::LedgerReader;
    // the accepted record stays verifiable AND reopenable: the chain
    // check, the writer's check-gated reopen and the reader all answer
    assert!(
        matches!(agentpcap_ledger::verify_chain(&path), Ok(1)),
        "the borderline ledger chains"
    );
    let reader = LedgerReader::open(&path, "l111.reopen").unwrap();
    assert_eq!(reader.len(), 1, "the borderline ledger reopens");
    let mut w2 = LedgerWriter::create(&path).unwrap();
    assert!(
        w2.append(&json!({"event": "post-cap"})).is_ok(),
        "the ledger keeps recording after the borderline record"
    );
}

#[test]
fn l111_check_refuses_an_oversized_newline_record() {
    use agentpcap_ledger::LedgerError;
    use std::io::Write as _;

    // the two faces agree: the append above refuses a record past the
    // ceiling, and the chain check answers the same face on a
    // hand-made file whose oversized line rides the newline
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ledger.jsonl");
    let blob = "x".repeat(MAX_RECORD_BYTES + 1);
    let line = format!("{{\"event\": \"init\", \"blob\": \"{blob}\"}}\n");
    let mut f = std::fs::File::create(&path).unwrap();
    f.write_all(line.as_bytes()).unwrap();
    drop(f);

    match agentpcap_ledger::verify_chain(&path) {
        Err(LedgerError::Format(0)) => {}
        other => panic!(
            "an oversized newline-terminated record answers the parse face: {other:?}"
        ),
    }
}

#[test]
fn l111_planted_foreign_log_refuses_the_append() {
    use agentpcap_ledger::{log_access, verify_chain};
    use std::io::Write as _;

    // the steering face: a planted hard-linked or copied foreign file
    // as the access log answers the content face - the entry and the
    // mode change never reach it, and the ledger stays untouched
    let dir = tempfile::tempdir().unwrap();
    let ledger = dir.path().join("ledger.jsonl");
    let mut w = LedgerWriter::create(&ledger).unwrap();
    w.append(&json!({"event": "init"})).unwrap();
    drop(w);

    // the planted copy of /etc/shadow-shaped content rides the log path
    let log = dir.path().join("ledger.jsonl.access.log");
    let mut planted = std::fs::File::create(&log).unwrap();
    writeln!(planted, "root:$6$salt$hash:20000:0:99999:7:::").unwrap();
    drop(planted);

    let before = std::fs::read(&log).unwrap();
    match log_access(&ledger, "agentpcap.verify") {
        Err(agentpcap_ledger::LedgerError::Io(e)) => {
            assert!(
                format!("{e}").contains("agentpcap entry face"),
                "the content face names itself: {e}"
            );
        }
        other => panic!("a planted foreign log refuses the append: {other:?}"),
    }
    // the planted file's bytes never change: no entry, no chmod steer
    let after = std::fs::read(&log).unwrap();
    assert_eq!(before, after, "the planted file stays byte-identical");
    // the ledger still chains and the operator answers normally
    assert!(matches!(verify_chain(&ledger), Ok(1)));
}

#[test]
fn l111_foreign_entry_log_refuses_the_scope_bind() {
    use agentpcap_ledger::{log_access, verify_chain};
    use std::io::Write as _;

    // the scope-bind face: a foreign copy of a REAL entry log parses
    // cleanly but names another ledger's path - the append and the
    // mode change refuse there, and the planted file stays untouched
    let dir = tempfile::tempdir().unwrap();
    let ledger = dir.path().join("ledger.jsonl");
    let mut w = LedgerWriter::create(&ledger).unwrap();
    w.append(&json!({"event": "init"})).unwrap();
    drop(w);

    let log = dir.path().join("ledger.jsonl.access.log");
    let mut planted = std::fs::File::create(&log).unwrap();
    writeln!(
        planted,
        "{{\"actor\":\"agentpcap.verify\",\"scope\":\"/elsewhere/ledger.jsonl\",\"ts\":\"2026-12-01T00:00:00Z\"}}"
    )
    .unwrap();
    drop(planted);

    let before = std::fs::read(&log).unwrap();
    match log_access(&ledger, "agentpcap.verify") {
        Err(agentpcap_ledger::LedgerError::Io(e)) => {
            assert!(
                format!("{e}").contains("another ledger's scope"),
                "the scope-bind face names itself: {e}"
            );
        }
        other => panic!("a foreign entry log refuses the append: {other:?}"),
    }
    let after = std::fs::read(&log).unwrap();
    assert_eq!(before, after, "the foreign log stays byte-identical");
    assert!(matches!(verify_chain(&ledger), Ok(1)));
}

#[test]
fn l111_foreign_owned_log_refuses_the_append() {
    use agentpcap_ledger::{log_access, LedgerWriter};

    // the ownership face: a planted log the running user does not own
    // refuses before any mode change or append can touch it. The face
    // gates through the runner's uid: the planted file chowns to
    // nobody only where the runner is root (the battery walks as root;
    // the unprivileged walk skips the chown face and rides the faces
    // it can carry)
    let dir = tempfile::tempdir().unwrap();
    let ledger = dir.path().join("ledger.jsonl");
    let mut w = LedgerWriter::create(&ledger).unwrap();
    w.append(&json!({"event": "init"})).unwrap();
    drop(w);

    let log = dir.path().join("ledger.jsonl.access.log");
    std::fs::write(&log, b"planted bytes\n").unwrap();
    let before = std::fs::read(&log).unwrap();

    let euid = unsafe { libc::geteuid() };
    if euid == 0 {
        let status = std::process::Command::new("chown")
            .args(["65534:65534"])
            .arg(&log)
            .status()
            .expect("chown spawns");
        assert!(status.success(), "the planted file chowns to nobody");

        match log_access(&ledger, "agentpcap.verify") {
            Err(agentpcap_ledger::LedgerError::Io(e)) => {
                assert!(
                    format!("{e}").contains("foreign file"),
                    "the ownership face names itself: {e}"
                );
            }
            other => panic!("a foreign-owned log refuses the append: {other:?}"),
        }
        assert_eq!(
            before,
            std::fs::read(&log).unwrap(),
            "the planted file stays byte-identical"
        );
    } else {
        // the unprivileged walk: the same runner owns the file, so the
        // ownership face passes and the remaining faces answer (the
        // content face refuses the planted bytes)
        match log_access(&ledger, "agentpcap.verify") {
            Err(agentpcap_ledger::LedgerError::Io(e)) => {
                assert!(
                    format!("{e}").contains("agentpcap entry face"),
                    "the content face names itself: {e}"
                );
            }
            other => panic!("the planted bytes refuse the append: {other:?}"),
        }
    }
}
