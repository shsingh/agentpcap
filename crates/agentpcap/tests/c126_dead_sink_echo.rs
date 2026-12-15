// C126 — the dead-sink echo face (issue #88's cost face; the
// doubled-sample face rides the C116b row): the dying WRITER re-writes
// its own frame and dies inside the pop window, so the tap rides TWO
// observations of one write body — the writer's park copy and its echo
// copy, both carrying the writer's own pid, both fd-unresolved at pop
// (the fixture's fd never resolves: the writer's own fd table names
// nothing there). The reassembler's park face absorbs the
// dying-writer echo copy against the NARROW face (issue #161, the #169
// reviewer round): the copy carries fd-unresolved-at-pop, and a
// pending exists with the SAME writer pid, the SAME transport class,
// the SAME body hash and the SAME one-second observation bucket — a
// distinct client's unresolved copy answers a different pid and rides
// its own row. The absorbed copy parks no second record; the pending
// row's evidence carries `echo-copy-absorbed` so the ledger keeps the
// second observation's receipt — capture loss degrades the ledger, it
// never silently narrows.
// Spec: [Spec §11 — Coexistence and flow deduplication](https://github.com/shsingh/agentpcap/blob/main/docs/spec.md#11-coexistence-and-flow-deduplication).

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_agentpcap")
}

#[test]
fn c126_the_dead_sink_echo_never_lands_a_second_row() {
    let dir = tempfile::tempdir().unwrap();
    let ledger = dir.path().join("c126.jsonl");
    let ledger_s = ledger.to_str().expect("the ledger path stays utf8");

    let mut tap = std::process::Command::new(bin())
        .args(["tap", "--ledger", ledger_s, "--duration", "4"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("the tap spawns");

    // the frame carries THIS RUN's marker: the count face never
    // satisfies on unrelated traffic. The writer re-writes its OWN
    // frame twice onto a closed fd (9): every syscall attempt rides
    // the write tracepoint, and the pop's fd resolve fails for both
    // copies — the dying-writer pair the narrow absorb face ties by
    // pid, transport, body hash and second.
    let marker = format!("c126-marker-{}", std::process::id());
    let frame = format!(
        r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"read","arguments":{{"path":"{marker}"}}}}}}"#
    );
    let writer_body = r#"
import os, sys
frame = sys.argv[1].encode()
for _ in range(2):
    try:
        os.write(9, frame)          # a closed fd: the write refuses,
    except OSError:
        pass                        #   the tap's pop resolves it honestly
"#;
    // the calibration rides outside the capture face (the same face
    // the m002 harness rides): the writes land after the probe attaches
    std::thread::sleep(std::time::Duration::from_millis(1300));
    let mut writer = std::process::Command::new("python3")
        .arg("-c")
        .arg(writer_body)
        .arg(&frame)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("the dying writer spawns");
    let status_writer = writer.wait().expect("the dying writer runs");
    assert!(status_writer.success(), "the dying writer rides exit 0");

    let status = tap.wait().expect("the tap runs to completion");
    assert!(status.success(), "the tap face rides exit 0");

    let text = std::fs::read_to_string(ledger_s).expect("the ledger rides");
    let rows: Vec<serde_json::Value> = text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str::<serde_json::Value>(l).expect("the ledger rows parse"))
        .collect();
    // the marker face selects THIS run's frame only; both copies of a
    // marked frame stay in the selection (the dedupe check rides)
    let marked: Vec<&serde_json::Value> = rows
        .iter()
        .filter(|r| {
            serde_json::to_string(r)
                .map(|s| s.contains(&marker))
                .unwrap_or(false)
        })
        .collect();
    let marked_len = marked.len();
    let calls: Vec<&serde_json::Value> = marked
        .into_iter()
        .filter(|r| r.get("method").and_then(|m| m.as_str()) == Some("tools/call"))
        .collect();
    eprintln!(
        "c126 ledger receipt: records={} marked={} call_rows={} evidence={:?}",
        rows.len(),
        marked_len,
        calls.len(),
        calls.iter().map(|r| r["evidence"].clone()).collect::<Vec<_>>()
    );
    assert_eq!(
        calls.len(),
        1,
        "one logical frame leaves one record: the echo copy absorbs, never a direction pair"
    );
    assert!(
        calls[0]["evidence"]
            .as_array()
            .map(|e| e.iter().any(|v| v.as_str() == Some("probe-face:send")))
            .unwrap_or(false),
        "the pipe class stamps its write face"
    );
    assert!(
        calls[0]["evidence"]
            .as_array()
            .map(|e| e.iter().any(|v| v.as_str() == Some("no-response")))
            .unwrap_or(false),
        "the parked request keeps its no-response face (capture loss degrades, never drops)"
    );
    assert!(
        calls[0]["evidence"]
            .as_array()
            .map(|e| e.iter().any(|v| v.as_str() == Some("echo-copy-absorbed")))
            .unwrap_or(false),
        "the absorbed face rides the pending row's evidence (the absorb never narrows silently)"
    );
}
