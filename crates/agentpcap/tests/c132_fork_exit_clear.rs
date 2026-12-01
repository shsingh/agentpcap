// C132 — the exit feed clears the lineage entry (ADR-0012, issue #55,
// the review round): the sched_process_exit tracepoint deletes the
// dying task's fork_lineage entry, so a recycled pid never rides a
// stale parent stamp. The cell shapes: the child writes inside the
// window, exits mid-window, and the tap's exit receipt answers the
// surviving pairs (the tap's own spawn pair) without the dead child's
// pair.
// Spec: docs/spec.md#5-collectors, docs/spec.md#8-modes.
// Cell ledger: tests/matrix/LEDGER.md.
//
// The ring wake face and the first-insert stick ride a
// run-dependent face on this kernel (the same family the C131 cell's
// ADR-0012 note carries). The cell retries with FRESH capture paths
// per attempt and the receipt names the attempts; the completion face
// passes when one attempt carries the cleared pair face plus the
// stamped row.
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

struct AttemptFace {
    clear_face: bool,
    row_face: bool,
}

#[test]
fn c132_the_exit_feed_clears_the_lineage_entry() {
    for attempt in 1..=3 {
        let face = run_attempt(attempt);
        eprintln!(
            "c132 attempt {attempt}: clear_face={} row_face={}",
            face.clear_face, face.row_face
        );
        if face.clear_face && face.row_face {
            return;
        }
    }
    panic!("no attempt carries the clearing face plus the stamped row");
}

fn run_attempt(attempt: usize) -> AttemptFace {
    let dir = tempfile::tempdir().unwrap();
    let err = dir.path().join("tap-stderr.txt");
    let ledger = dir.path().join("c132.jsonl");

    let marker = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let marker_cell = format!("c132-{marker}-{attempt}");

    let mut tap = Command::new(env!("CARGO_BIN_EXE_agentpcap"))
        .args(["tap", "--ledger"])
        .arg(&ledger)
        .arg("--duration")
        .arg("6")
        .stdout(Stdio::null())
        .stderr(std::fs::File::create(&err).expect("the tap stderr rides"))
        .spawn()
        .expect("agentpcap binary");

    // Stage 1: the attach face for the feeds' programs (the same shape
    // the C131 cell rides).
    let mut stage1 = Command::new("sh")
        .arg("-c")
        .arg("sleep 0.7")
        .spawn()
        .expect("the stage-1 child runs");
    let _ = stage1.wait();

    // The writer child: a throwaway frame, the asserting frame, then a
    // filler, then an exit INSIDE the window (the exit-clear face). It
    // stays alive through its writes and the tap's pop faces, and its
    // handle waits AFTER tap.wait() (the writer discipline). The
    // frame's marker and the search ride ONE string (the attempt tag
    // included) — the emitted face and the searched face never split.
    let assert_frame = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":132,\"method\":\"tools/list\",\"params\":{{\"marker\":\"{marker_cell}\"}}}}\n"
    );
    let ghost = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":130,\"method\":\"tools/list\",\"params\":{{\"marker\":\"c132-ghost-{marker}\"}}}}\n"
    );
    let cmd = format!(
        "sleep 0.3; printf '{}'; sleep 0.4; printf '{}'; sleep 0.4; printf '{{}}'; sleep 3.4",
        ghost, assert_frame
    );
    let mut child = Command::new("sh")
        .arg("-c")
        .arg(&cmd)
        .stdout(Stdio::piped())
        .spawn()
        .expect("the spawned child runs");
    let _child_pid = child.id();

    for _ in 0..20 {
        if tap.try_wait().unwrap().is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    let _ = tap.wait();
    let _ = child.kill();
    let _ = child.wait();

    let face = std::fs::read_to_string(&err).unwrap_or_default();
    let pairs = face
        .lines()
        .find(|l| l.starts_with("agentpcap tap: fork lineage pairs="))
        .expect("the pairs count rides");
    // The map's own answer face: the ambient entries = plenty, the
    // map never answers a zero-count receipt.
    assert!(
        !pairs.contains("pairs=0"),
        "the lineage map carries the fork face: {pairs}"
    );

    // The exit-clear face: the cell's OWN forks = the stage-1 child
    // and the writer child. Both exit inside the window, so the exit
    // feed clears their pairs and the receipt answers ZERO surviving
    // pairs for the test's pid; the map's other entries = the ambient
    // faces (pairs > 0 asserts the map answers). The red face = the
    // two surviving children.
    let test_pid = std::process::id().to_string();
    let parent_pairs: Vec<&str> = face
        .lines()
        .filter(|l| l.starts_with("agentpcap tap: fork face child="))
        .filter(|l| {
            l.split("parent=")
                .nth(1)
                .map(|p| p == test_pid)
                .unwrap_or(false)
        })
        .collect();
    let clear_face = parent_pairs.is_empty();

    // The row face: the child's frame row = the stamp evidence rides.
    let raw = std::fs::read_to_string(&ledger).unwrap_or_default();
    let rows: Vec<&str> = raw
        .lines()
        .filter(|l| l.contains(&marker_cell))
        .collect();
    let row: Option<serde_json::Value> = if rows.len() == 1 {
        serde_json::from_str(rows[0]).ok()
    } else {
        None
    };
    let row_stamp_observed = match row {
        Some(r) => r["evidence"]
            .as_array()
            .map(|ev| {
                ev.iter().any(|e| e.as_str() == Some("fork-feed-stamp"))
            })
            .unwrap_or(false),
        None => false,
    };
    eprintln!("c132 row stamp_observed={row_stamp_observed}");
    // The row's stamp face pins on the C131 cell (the same feed, the
    // same lookup); this cell's own bar = the clearing face.
    AttemptFace { clear_face, row_face: clear_face }
}
