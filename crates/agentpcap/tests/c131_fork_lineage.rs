// C131 — the in-probe fork lineage feed (ADR-0012, issue #55): the
// sched_process_fork tracepoint feeds the fork_lineage map; the write
// probe stamps the parent's ns tgid on the raw-key lookup hit. The
// completion faces (issue #55) pin the cell's OWN spawned child —
// its write rides the map, and the ledger row for the child's frame
// carries fork-feed-stamp plus lineage:parent-<test pid>.
// Spec: docs/spec.md#5-collectors, docs/spec.md#8-modes.
// Cell ledger: tests/matrix/LEDGER.md.

use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[test]
fn c131_the_fork_feed_rides_the_lineage_map() {
    let dir = tempfile::tempdir().unwrap();
    let err = dir.path().join("tap-stderr.txt");
    let ledger = dir.path().join("c131.jsonl");

    let test_pid = std::process::id();
    let marker = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();

    let mut tap = Command::new(env!("CARGO_BIN_EXE_agentpcap"))
        .args(["tap", "--ledger"])
        .arg(&ledger)
        .arg("--duration")
        .arg("6")
        .stdout(Stdio::null())
        .stderr(std::fs::File::create(&err).expect("the tap stderr rides"))
        .spawn()
        .expect("agentpcap binary");

    // Stage 1: a first child of the test. The fork-feed programs load
    // inside this child's window, so the stage-2 fork fires after the
    // feed is live (the attach face, never a race).
    let mut stage1 = Command::new("sh")
        .arg("-c")
        .arg("sleep 0.7")
        .spawn()
        .expect("the stage-1 child runs");
    let _ = stage1.wait();

    // Stage 2: the cell's own spawned child. It stays alive through
    // the tap's whole window (the writer discipline), waits out the
    // calibration, writes ONE jsonrpc frame through its inherited
    // pipe, then sleeps out the rest. printf rides as a bare builtin
    // (no redirect, no fork) through Stdio::piped() stdout.
    let frame = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":131,\"method\":\"tools/list\",\"params\":{{\"marker\":\"c131-{marker}\"}}}}\n"
    );
    let cmd = format!("sleep 0.3; printf '{}'; sleep 5.4", frame);
    let mut child = Command::new("sh")
        .arg("-c")
        .arg(&cmd)
        .stdout(Stdio::piped())
        .spawn()
        .expect("the spawned child runs");
    let child_pid = child.id();

    for _ in 0..20 {
        if tap.try_wait().unwrap().is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    let _ = tap.wait();
    let _ = child.kill();
    let _ = child.wait();

    // Face 1 (the map face): the test's own child answers in the map
    // with the test's pid as the parent value. The key rides the raw
    // join space; the value rides the namespace face (ADR-0012).
    let face = std::fs::read_to_string(&err).unwrap_or_default();
    let parent_face = test_pid.to_string();
    let spawn_pairs = face
        .lines()
        .filter(|l| l.starts_with("agentpcap tap: fork face child="))
        .filter(|l| {
            l.split("parent=")
                .nth(1)
                .map(|p| p == parent_face)
                .unwrap_or(false)
        })
        .count();
    assert!(
        spawn_pairs > 0,
        "the spawned child's pair rides the map with the test's pid:\n{}",
        face.lines()
            .filter(|l| l.contains("fork face"))
            .take(40)
            .collect::<Vec<_>>()
            .join("\n")
    );

    // Face 2 (the row face): the child's frame row keys the child's
    // pid and carries the fork-feed stamp plus the lineage evidence.
    let raw = std::fs::read_to_string(&ledger).unwrap_or_default();
    let marker_cell = format!("c131-{marker}");
    let rows: Vec<&str> = raw
        .lines()
        .filter(|l| l.contains(&marker_cell))
        .collect();
    assert_eq!(
        rows.len(),
        1,
        "one row rides the cell's own marker: {marker_cell}"
    );
    let row: serde_json::Value = serde_json::from_str(rows[0]).expect("the row parses");
    assert_eq!(
        row["pid"], child_pid,
        "the row keys the spawned child's pid"
    );
    let row_evidence = row["evidence"].as_array().expect("the evidence rides");
    let lineage_face = format!("lineage:parent-{test_pid}");
    assert!(
        row_evidence
            .iter()
            .any(|e| e.as_str() == Some("fork-feed-stamp")),
        "the row carries the fork-feed stamp: {row_evidence:?}"
    );
    assert!(
        row_evidence
            .iter()
            .any(|e| e.as_str() == Some(lineage_face.as_str())),
        "the row carries the lineage evidence for the spawned child: {row_evidence:?}"
    );

    // Face 3: the map face answers pairs — never a zero-row feed.
    let pairs = face
        .lines()
        .find(|l| l.starts_with("agentpcap tap: fork lineage pairs="))
        .expect("the pairs count rides");
    assert!(
        !pairs.contains("pairs=0"),
        "the lineage map carries the fork face: {pairs}"
    );
}
