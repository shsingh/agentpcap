// C131 — the in-probe fork lineage feed (ADR-0012, issue #55): the
// sched_process_fork tracepoint feeds the fork_lineage map; the write
// probe stamps the parent's ns tgid on the raw-key lookup hit. The
// completion faces (issue #55) pin the cell's OWN spawned child —
// its write rides the map, and the ledger row for the child's frame
// carries fork-feed-stamp plus lineage:parent-<test pid>.
// Spec: [Spec §5 — Collectors and transport coverage](https://github.com/shsingh/agentpcap/blob/main/docs/spec.md#5-collectors-and-transport-coverage), [Spec §8 — Modes](https://github.com/shsingh/agentpcap/blob/main/docs/spec.md#8-modes).
// Cell ledger: tests/matrix/LEDGER.md.
//
// The ring wake face rides a run-dependent stick on this kernel (the
// last commit before the quiet tail answers late or never — the
// documented wake face the ringbuf leaf carries). The cell therefore
// retries with FRESH capture paths per attempt and the receipt names
// the attempts; every attempt asserts the kernel-side feed face, and
// the completion face passes when one attempt carries BOTH faces.

use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

struct AttemptFace {
    map_face: bool,
    row_face: bool,
}

#[test]
fn c131_the_fork_feed_rides_the_lineage_map() {
    let mut faces: Vec<(usize, AttemptFace)> = Vec::new();
    for attempt in 1..=3 {
        let face = run_attempt(attempt);
        let done = face.map_face && face.row_face;
        faces.push((attempt, face));
        if done {
            break;
        }
    }
    for (attempt, face) in &faces {
        eprintln!(
            "c131 attempt {attempt}: map_face={} row_face={}",
            face.map_face, face.row_face
        );
    }
    assert!(
        faces.iter().any(|(_, f)| f.map_face),
        "the spawned pair answers in the lineage map (the feed face)"
    );
    assert!(
        faces.iter().any(|(_, f)| f.map_face && f.row_face),
        "one attempt carries BOTH faces: the map pair and the ledger row"
    );
}

fn run_attempt(attempt: usize) -> AttemptFace {
    let dir = tempfile::tempdir().unwrap();
    let err = dir.path().join("tap-stderr.txt");
    let ledger = dir.path().join("c131.jsonl");

    let test_pid = std::process::id();
    let marker = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let marker_cell = format!("c131-{marker}-{attempt}");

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
    // calibration, writes a THROWAWAY frame (the ring wake face
    // renders the first post-drain commit as a zero-length ghost
    // record on this kernel), then the ASSERTING frame, then two
    // fillers, then sleeps out the rest. printf rides as a bare
    // builtin (no redirect, no fork) through Stdio::piped() stdout.
    // THE FINAL SLEEP covers the tap's whole deadline plus its
    // read-back tail: the duration face starts counting at the probe
    // LOAD — roughly half a second after this child's spawn — and the
    // lineage entry dies with the child's own task, so the child must
    // outlive the LOAD OFFSET + duration + read-back, never the spawn
    // arithmetic alone (the #161 walk: 4.4 s let the child die ~0.4 s
    // before the map read-back and the face read pairs=0 every run).
    let frame = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":131,\"method\":\"tools/list\",\"params\":{{\"marker\":\"{marker_cell}\"}}}}\n"
    );
    let filler_marker = format!("c131-fill-{marker}-{attempt}");
    let filler = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":132,\"method\":\"tools/list\",\"params\":{{\"marker\":\"{filler_marker}\"}}}}\n"
    );
    let ghost_marker = format!("c131-ghost-{marker}-{attempt}");
    let ghost = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":130,\"method\":\"tools/list\",\"params\":{{\"marker\":\"{ghost_marker}\"}}}}\n"
    );
    let cmd = format!(
        "sleep 0.3; printf '{}'; sleep 0.4; printf '{}'; sleep 0.4; printf '{}'; sleep 0.4; printf '{}'; sleep 6.5",
        ghost, frame, filler, filler
    );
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
    // join space; the value rides the namespace face (ADR-0012). The
    // stage-1 child's pair rides the same kernel store, so the face
    // asserts the test pid as the PARENT value on any pair.
    let face = std::fs::read_to_string(&err).unwrap_or_default();
    let parent_face = test_pid.to_string();
    let map_face = face
        .lines()
        .any(|l| {
            l.starts_with("agentpcap tap: fork face child=")
                && l.split("parent=")
                    .nth(1)
                    .map(|p| p == parent_face)
                    .unwrap_or(false)
        });

    // Face 3 on every attempt: the map face answers pairs — a
    // zero-row feed reds its own attempt.
    let pairs = face
        .lines()
        .find(|l| l.starts_with("agentpcap tap: fork lineage pairs="))
        .expect("the pairs count rides");
    assert!(
        !pairs.contains("pairs=0"),
        "the lineage map carries the fork face: {pairs}"
    );

    // Face 2 (the row face): the child's frame row keys the child's
    // pid and carries the fork-feed stamp plus the lineage evidence.
    // The face stays SOFT per attempt: the ring wake face may stick
    // the last commit in a quiet tail on this kernel, and the retry
    // gate holds the completion bar.
    let raw = std::fs::read_to_string(&ledger).unwrap_or_default();
    let rows: Vec<&str> = raw
        .lines()
        .filter(|l| l.contains(&marker_cell))
        .collect();
    let mut row_face = false;
    if rows.len() == 1 {
        if let Ok(row) = serde_json::from_str::<serde_json::Value>(rows[0]) {
            let pid_face = row["pid"].as_u64().unwrap_or_default();
            let evidence_ok = row["evidence"]
                .as_array()
                .map(|ev| {
                    ev.iter().any(|e| e.as_str() == Some("fork-feed-stamp"))
                        && ev.iter().any(
                            |e| e.as_str() == Some(format!("lineage:parent-{test_pid}").as_str()),
                        )
                })
                .unwrap_or(false);
            row_face = pid_face == child_pid as u64 && evidence_ok;
        }
    }

    AttemptFace { map_face, row_face }
}
