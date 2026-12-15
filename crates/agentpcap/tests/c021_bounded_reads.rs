// C021 — the bounded-read cells ([Spec §9 — Operator CLI](https://github.com/shsingh/agentpcap/blob/main/docs/spec.md#9-operator-cli),
// [Spec §7 — The flow ledger](https://github.com/shsingh/agentpcap/blob/main/docs/spec.md#7-the-flow-ledger)).
// Every face that reads a ledger or an ingest line carries the record
// ceiling: the record ingest answers the misuse face on an oversized
// stdin line before anything over the window allocates; the operator
// read faces answer the parse face on a handed-over oversized line,
// the same face the chain check answers. Invalid UTF-8 on stdin fails
// honestly - the bytes never ride lossy. The receipts ride the C020
// row in tests/matrix/LEDGER.md.
// Cell ledger: tests/matrix/LEDGER.md.

use serde_json::json;
use std::io::Write as _;
use std::process::{Command, Stdio};

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_agentpcap"))
}


fn big(n: usize) -> String {
    "x".repeat(n)
}

#[test]
fn c021_record_refuses_an_oversized_stdin_line() {
    let dir = tempfile::tempdir().unwrap();
    let ledger = dir.path().join("ledger.jsonl");
    let cap = agentpcap_ledger::MAX_RECORD_BYTES;

    // the ingest face: the over-ceiling line answers its own failure
    // face before the ledger sees it (walked: a 17 MiB blob)
    let mut child = bin()
        .args(["record", "--ledger"])
        .arg(&ledger)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .expect("agentpcap binary");
    {
        let mut stdin = child.stdin.take().expect("stdin piped");
        writeln!(
            stdin,
            "{{\"event\": \"init\", \"blob\": \"{}\"}}",
            big(cap)
        )
        .unwrap();
        drop(stdin);
    }
    let st = child.wait().unwrap();
    assert_eq!(
        st.code(),
        Some(1),
        "the ingest face refuses over-ceiling input"
    );

    // the ledger keeps its clean empty state: the refused line landed
    use agentpcap_ledger::verify_chain;
    assert!(
        matches!(verify_chain(&ledger), Ok(0)),
        "the refused run leaves nothing in the ledger"
    );
}

#[test]
fn c021_record_refuses_invalid_utf8() {
    let dir = tempfile::tempdir().unwrap();
    let ledger = dir.path().join("ledger.jsonl");

    let mut child = bin()
        .args(["record", "--ledger"])
        .arg(&ledger)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .expect("agentpcap binary");
    {
        // the distinguishing shape: the invalid bytes sit INSIDE an
        // otherwise valid quoted value - the lossy swap would produce
        // valid JSON (\u{FFFD} replacement characters), record the
        // row, and answer exit 0; the strict face refuses instead
        let mut stdin = child.stdin.take().expect("stdin piped");
        stdin
            .write_all(b"{\"event\": \"init")
            .and_then(|_| stdin.write_all(&[0xff, 0xfe]))
            .and_then(|_| stdin.write_all(b"\"}"))
            .unwrap();
        drop(stdin);
    }
    let st = child.wait().unwrap();
    assert_eq!(
        st.code(),
        Some(1),
        "invalid UTF-8 inside a valid shape rides the failure face - the lossy swap would answer 0"
    );
    use agentpcap_ledger::verify_chain;
    assert!(
        matches!(verify_chain(&ledger), Ok(0)),
        "the invalid-UTF-8 run leaves nothing in the ledger"
    );
}

#[test]
fn c021_report_refuses_an_oversized_line() {
    use std::io::Write as _;

    // the read face carries the same ceiling the writer and the check
    // carry: a handed-over ledger whose line rides past it answers the
    // parse face through the report surface, never a whole-file read
    let dir = tempfile::tempdir().unwrap();
    let ledger = dir.path().join("ledger.jsonl");
    let cap = agentpcap_ledger::MAX_RECORD_BYTES;
    let mut f = std::fs::File::create(&ledger).unwrap();
    writeln!(f, "{{\"event\": \"init\", \"blob\": \"{}\"}}", big(cap)).unwrap();
    drop(f);

    let out = bin()
        .args(["report", "--ledger"])
        .arg(&ledger)
        .output()
        .expect("agentpcap binary");
    assert_eq!(st_code(&out), Some(1), "an oversized line exits failure");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("not a valid JSON object"),
        "the parse face names itself: {err}"
    );
}

fn st_code(out: &std::process::Output) -> Option<i32> {
    out.status.code()
}

#[test]
fn c021_reader_rejects_oversized_lines() {
    use agentpcap_ledger::{LedgerError, LedgerWriter, MAX_RECORD_BYTES};

    // the reader's own rejection faces, both branches: the newline
    // branch (an oversized line mid-file) and the no-newline branch (a
    // tail that never terminates after the record face rode)
    let dir = tempfile::tempdir().unwrap();
    let ledger = dir.path().join("ledger.jsonl");
    let mut w = LedgerWriter::create(&ledger).unwrap();
    w.append(&json!({"event": "init", "dedup": "one", "blob": "k"})).unwrap();
    w.append(&json!({"event": "init", "dedup": "two", "blob": "k"})).unwrap();
    drop(w);

    let text = std::fs::read_to_string(&ledger).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    let giant_body = "x".repeat(MAX_RECORD_BYTES + 10);

    // (a) the newline branch: the giant line rides its newline mid-file
    let spliced = format!(
        "{}\n{{\"event\":\"giant\",\"blob\":\"{}\"}}\n{}\n",
        lines[0], giant_body, lines[1]
    );
    std::fs::write(&ledger, &spliced).unwrap();
    assert!(
        matches!(
            agentpcap_ledger::LedgerReader::open(&ledger, "c021.reader"),
            Err(LedgerError::Format(1))
        ),
        "the newline-branch face answers the parse face"
    );

    // (b) the no-newline branch: the giant tail never terminates — the
    // ceiling answers on BOTH branches, the same face the check carries
    let tail = format!(
        "{}\n{{\"event\":\"giant\",\"blob\":\"{}\"}}",
        lines[0], giant_body
    );
    std::fs::write(&ledger, &tail).unwrap();
    assert!(
        matches!(
            agentpcap_ledger::LedgerReader::open(&ledger, "c021.reader"),
            Err(LedgerError::Format(1))
        ),
        "the no-newline branch answers the same parse face"
    );

    // (c) the torn face rides a SHORT tail: the entry never completes
    let torn = format!("{}\n{{\"event\": \"t", lines[0]);
    std::fs::write(&ledger, &torn).unwrap();
    assert!(
        matches!(
            agentpcap_ledger::LedgerReader::open(&ledger, "c021.reader"),
            Err(LedgerError::TornTail)
        ),
        "the short tail answers the torn face"
    );

    // (d) the healthy face rides the same reader: no rejection on the
    // original two-record ledger
    std::fs::write(&ledger, &text).unwrap();
    let reader = agentpcap_ledger::LedgerReader::open(&ledger, "c021.reader").unwrap();
    assert_eq!(reader.len(), 2, "the healthy face answers its rows");
}

#[test]
fn c021_exact_limit_body_imports_round_trip() {
    // the boundary face: a record whose serialized body rides exactly
    // the ceiling imports through record, chains through verify, and
    // reads back through report - the envelope never eats it
    let cap = agentpcap_ledger::MAX_RECORD_BYTES;
    let dir = tempfile::tempdir().unwrap();
    let ledger = dir.path().join("ledger.jsonl");

    // the blob shrinks until the serialized body rides exactly the
    // ingest boundary: the ceiling minus the reserved chain envelope
    let boundary = cap - agentpcap_ledger::RESERVED_CHAIN_BYTES;
    let record = |b: &str| format!("{{\"event\": \"exact\", \"blob\": \"{}\"}}", b);
    let mut blob = big(boundary);
    let mut body = record(&blob);
    while body.len() > boundary {
        blob.pop();
        body = record(&blob);
    }
    while body.len() < boundary {
        blob.push('x');
        body = record(&blob);
    }
    assert_eq!(
        body.len(),
        boundary,
        "the boundary record rides the ingest face exactly"
    );

    let mut child = bin()
        .args(["record", "--ledger"])
        .arg(&ledger)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .expect("agentpcap binary");
    {
        let mut stdin = child.stdin.take().expect("stdin piped");
        writeln!(stdin, "{}", body).unwrap();
        stdin.flush().unwrap();
        drop(stdin);
    }
    let st = child.wait().unwrap();
    assert_eq!(
        st.code(),
        Some(0),
        "the exact-limit body imports: the envelope never steals a byte"
    );

    // the round trip: the chain holds and the row reads back through report
    use agentpcap_ledger::verify_chain;
    assert!(matches!(verify_chain(&ledger), Ok(1)));
    // the read-back rides export: the raw rows face carries the event
    let out = bin()
        .args(["export", "--ledger"])
        .arg(&ledger)
        .output()
        .expect("agentpcap binary");
    assert!(out.status.success(), "export streams the boundary row");
    let said = String::from_utf8_lossy(&out.stdout);
    assert!(
        said.contains("\"event\":\"exact\"") || said.contains("\"event\": \"exact\""),
        "the boundary row reads back whole: {said}"
    );

    // the re-import face: the exported line already carries its chain
    // fields, and the writer's insertion replaces the same width - the
    // boundary row re-imports, chains, and exports again
    assert!(said.trim().lines().count() == 1, "one row rides export");
    let mut child = bin()
        .args(["record", "--ledger"])
        .arg(&ledger)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .expect("agentpcap binary");
    {
        let mut stdin = child.stdin.take().expect("stdin piped");
        stdin.write_all(said.trim().as_bytes()).unwrap();
        writeln!(stdin).unwrap();
        stdin.flush().unwrap();
        drop(stdin);
    }
    let st = child.wait().unwrap();
    assert_eq!(
        st.code(),
        Some(0),
        "the exported boundary row re-imports whole"
    );
    assert!(
        matches!(agentpcap_ledger::verify_chain(&ledger), Ok(2)),
        "the re-imported row chains"
    );
}

#[test]
fn c021_blank_lines_never_drop_the_ingest() {
    // the threat-model face: `printf 'e1\n\ne2\n' | record` must ride
    // BOTH events (the blank line skips, the ingest continues), never
    // a silent success that drops the tail
    let dir = tempfile::tempdir().unwrap();
    let ledger = dir.path().join("ledger.jsonl");

    let mut child = bin()
        .args(["record", "--ledger"])
        .arg(&ledger)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .expect("agentpcap binary");
    {
        let mut stdin = child.stdin.take().expect("stdin piped");
        // two valid events riding a blank line between them
        writeln!(stdin, "{{\"event\": \"one\"}}").unwrap();
        writeln!(stdin).unwrap();
        writeln!(stdin, "{{\"event\": \"two\"}}").unwrap();
        stdin.flush().unwrap();
        drop(stdin);
    }
    let st = child.wait().unwrap();
    assert_eq!(st.code(), Some(0), "both events land through the blank line");
    assert!(
        matches!(agentpcap_ledger::verify_chain(&ledger), Ok(2)),
        "both events ride the ledger"
    );
}
