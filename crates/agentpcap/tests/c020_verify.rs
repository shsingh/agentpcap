// C020 — the verify CLI cell ([Spec §9 — Operator CLI](https://github.com/shsingh/agentpcap/blob/main/docs/spec.md#9-operator-cli)).
// verify answers the operator's tamper question: exit 0 with the
// record count on a clean chain; exit 1 with the failure face on a
// broken or torn ledger; the ledger never changes under verify, and
// the read leaves its `agentpcap.verify` entry in the adjacent access
// log (spec section 7 — the same logged-read face report and export
// ride). The parse face (Format) is reachable CLI-level: the check
// parses line i before any chain compare, so a malformed
// newline-terminated file answers `record i is not a valid JSON
// object` without chaining. The SchemaMismatch face stays at the
// library layer (L005): a CLI-level forgery needs a full hand-computed
// chain and the writer always stamps the schema — not a battery face.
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

#[test]
fn c020_verify_answers_the_count_on_a_clean_chain() {
    let dir = tempfile::tempdir().unwrap();
    let ledger = dir.path().join("ledger.jsonl");
    feed(
        &ledger,
        ["{\"event\": \"init\"}", "{\"event\": \"second-call\"}"].as_slice(),
    )
    .expect("record");
    let before = std::fs::read(&ledger).unwrap();

    let out = bin()
        .args(["verify", "--ledger"])
        .arg(&ledger)
        .output()
        .expect("agentpcap binary");
    assert!(out.status.success(), "a clean chain exits 0");
    let said = String::from_utf8_lossy(&out.stdout);
    assert_eq!(
        said.trim(),
        "2 record(s)",
        "the count face states the record count"
    );
    assert!(out.stderr.is_empty(), "a clean chain stays quiet on stderr");

    let after = std::fs::read(&ledger).unwrap();
    assert_eq!(before, after, "verify writes nothing");

    // the logged-read face: the adjacent access log names the actor
    let log = std::fs::read(dir.path().join("ledger.jsonl.access.log")).unwrap();
    let said = String::from_utf8_lossy(&log);
    assert!(
        said.contains("\"agentpcap.verify\""),
        "the access log names the verify actor: {said}"
    );
    assert!(said.contains("\"ts\""), "the entry carries its time");
    assert!(said.contains("\"scope\""), "the entry carries its scope");
}

#[test]
fn c020_verify_refuses_a_malformed_line() {
    let dir = tempfile::tempdir().unwrap();
    let ledger = dir.path().join("ledger.jsonl");
    feed(
        &ledger,
        ["{\"event\": \"init\"}", "{\"event\": \"second-call\"}"].as_slice(),
    )
    .expect("record");

    // a newline-terminated junk line: the parse rides before any
    // chain compare, so the Format face answers CLI-level
    let body = std::fs::read_to_string(&ledger).unwrap();
    let tampered = format!("{body}{{\"event\"\n");
    std::fs::write(&ledger, tampered).unwrap();

    let out = bin()
        .args(["verify", "--ledger"])
        .arg(&ledger)
        .output()
        .expect("agentpcap binary");
    assert!(!out.status.success(), "a malformed line exits 1");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("not a valid JSON object"),
        "the parse face names itself: {err}"
    );
}

#[test]
fn c020_verify_refuses_a_broken_chain() {
    let dir = tempfile::tempdir().unwrap();
    let ledger = dir.path().join("ledger.jsonl");
    feed(
        &ledger,
        ["{\"event\": \"init\"}", "{\"event\": \"second-call\"}"].as_slice(),
    )
    .expect("record");

    // a same-length valid-JSON edit inside record 0 changes the line
    // the second record's `prev` points at: the chain face fires.
    let body = std::fs::read_to_string(&ledger).unwrap();
    let tampered = body.replacen("\"init\"", "\"INIT\"", 1);
    std::fs::write(&ledger, tampered).unwrap();

    let out = bin()
        .args(["verify", "--ledger"])
        .arg(&ledger)
        .output()
        .expect("agentpcap binary");
    assert!(!out.status.success(), "a broken chain exits 1");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("chain break at record"),
        "the chain face names itself: {err}"
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).trim().is_empty(),
        "a broken chain produces no count"
    );
}

#[test]
fn c020_verify_refuses_a_torn_tail() {
    let dir = tempfile::tempdir().unwrap();
    let ledger = dir.path().join("ledger.jsonl");
    feed(&ledger, ["{\"event\": \"init\"}"].as_slice()).expect("record");

    // simulate a crash mid-append
    let existing = std::fs::read_to_string(&ledger).unwrap();
    std::fs::write(&ledger, format!("{existing}{{\"event\": \"t")).unwrap();

    let out = bin()
        .args(["verify", "--ledger"])
        .arg(&ledger)
        .output()
        .expect("agentpcap binary");
    assert!(!out.status.success(), "a torn tail exits 1");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("torn tail"),
        "the torn face names itself: {err}"
    );

    // the audit face rides even the failed read: the access entry
    // lands before any verification parse, so the tampered-ledger
    // run names its actor in the access log
    let log = std::fs::read(dir.path().join("ledger.jsonl.access.log")).unwrap();
    let said = String::from_utf8_lossy(&log);
    assert!(
        said.contains("\"agentpcap.verify\""),
        "the torn run's read stays in the access log: {said}"
    );
}

#[test]
fn c020_verify_refuses_an_absent_ledger() {
    let dir = tempfile::tempdir().unwrap();
    let out = bin()
        .args(["verify", "--ledger"])
        .arg(dir.path().join("nope.jsonl"))
        .output()
        .expect("agentpcap binary");
    assert!(!out.status.success(), "an absent ledger exits 1");
    assert!(
        !out.stderr.is_empty(),
        "the absence states itself on stderr"
    );
}

#[test]
fn c020_verify_takes_a_ledger_face() {
    let out = bin()
        .arg("verify")
        .output()
        .expect("agentpcap binary");
    assert_eq!(
        out.status.code(),
        Some(2),
        "verify without a ledger face is misuse: exit 2"
    );
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("verify"), "the usage line names the subcommand");
}

#[test]
fn c020_verify_rejects_a_misspelled_option() {
    let dir = tempfile::tempdir().unwrap();
    let ledger = dir.path().join("clean.jsonl");
    feed(&ledger, ["{\"event\": \"init\"}"].as_slice()).expect("record");

    // the option face: a misspelled flag answers the usage before the
    // file opens — a script cannot hide an argument mistake
    let out = bin()
        .args(["verify", "--ledgre"])
        .arg(&ledger)
        .output()
        .expect("agentpcap binary");
    assert_eq!(
        out.status.code(),
        Some(2),
        "a misspelled option is misuse: exit 2"
    );

    let out = bin()
        .args(["verify", "--bogus"])
        .arg(&ledger)
        .output()
        .expect("agentpcap binary");
    assert_eq!(out.status.code(), Some(2), "a foreign option is misuse");
}
