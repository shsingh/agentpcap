// C020 — the verify CLI cell (`docs/spec.md#9-operator-cli`).
// verify answers the operator's tamper question: exit 0 with the
// record count on a clean chain; exit 1 with the failure face on a
// broken or torn ledger; the ledger never changes under verify.
// The Format, SchemaMismatch, and Duplicate faces stay at the library
// layer (L005, L105): a forged line must still chain, so those faces
// are not reachable through a hand-crafted CLI input.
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
