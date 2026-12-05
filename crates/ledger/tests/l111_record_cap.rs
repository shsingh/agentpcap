// L111 — the record ceiling face (`tests/matrix/LEDGER.md`, C020 lane).
// The writer refuses an oversized record at append: the write face and
// the chain check share MAX_RECORD_BYTES, so a record the write face
// accepts can never be a record the reopen or the verify face refuses.
// Spec: docs/spec.md#7-the-flow-ledger.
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
