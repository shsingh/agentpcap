// C021 — the bounded-read cells (`docs/spec.md#9-operator-cli`,
// `docs/spec.md#7-the-flow-ledger`).
// Every face that reads a ledger or an ingest line carries the record
// ceiling: the record ingest answers the misuse face on an oversized
// stdin line before anything over the window allocates; the operator
// read faces answer the parse face on a handed-over oversized line,
// the same face the chain check answers. Invalid UTF-8 on stdin fails
// honestly - the bytes never ride lossy. The receipts ride the C020
// row in tests/matrix/LEDGER.md.
// Cell ledger: tests/matrix/LEDGER.md.

use std::io::Write;
use std::process::{Command, Stdio};

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_agentpcap"))
}

fn feed(ledger: &std::path::Path, events: &[&str]) -> Result<(), String> {
    let mut child = bin()
        .args(["record", "--ledger"])
        .arg(ledger)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .map_err(|e| format!("agentpcap binary: {e}"))?;
    child
        .stdin
        .take()
        .expect("stdin piped")
        .write_all(events.join("\n").as_bytes())
        .and_then(|_| {
            child
                .stdin
                .take()
                .map(|mut s| s.write_all(b"\n"))
                .unwrap_or(Ok(()))
        })
        .map_err(|e| e.to_string())?;
    let st = child.wait().unwrap();
    if st.success() {
        Ok(())
    } else {
        Err(format!("record exited {st}"))
    }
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
        write!(stdin, "{{\"event\": \"init\", \"blob\": \"{}\"}}", big(cap)).unwrap();
        write!(stdin, "\n").unwrap();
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
        let mut stdin = child.stdin.take().expect("stdin piped");
        stdin
            .write_all(b"{\"event\": ")
            .and_then(|_| stdin.write_all(&[0xff, 0xfe]))
            .unwrap();
        drop(stdin);
    }
    let st = child.wait().unwrap();
    assert_eq!(st.code(), Some(1), "invalid UTF-8 rides the failure face");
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
    write!(f, "{{\"event\": \"init\", \"blob\": \"{}\"}}\n", big(cap)).unwrap();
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
