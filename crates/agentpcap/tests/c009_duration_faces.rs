// C009 — the tap's duration faces:
// (a) `--duration 1` ends by itself around the one-second window;
// (b) `--duration 0` is the service face: the capture outlives the
//     alpha1 default's 60 seconds (a deployed unit never stops
//     capturing at the CLI default). The cell runs its wait once.
// Spec: [Spec §9 — Operator CLI](https://github.com/shsingh/agentpcap/blob/main/docs/spec.md#9-operator-cli).

use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;

fn bin() -> PathBuf {
    env!("CARGO_BIN_EXE_agentpcap").into()
}

fn spawn_tap(ledger: &std::path::Path, duration: &str) -> std::process::Child {
    Command::new(bin())
        .args(["tap", "--ledger", ledger.to_str().unwrap(), "--duration", duration])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("the tap spawns")
}

#[test]
fn c009_the_bounded_window_ends_by_itself() {
    let dir = tempfile::tempdir().unwrap();
    let ledger = dir.path().join("c009-bounded.jsonl");
    let mut child = spawn_tap(&ledger, "1");
    // The face asserts the CLEAN EXIT, never the wall time: the tap's
    // own measured window rides the one-second capture plus the
    // calibration, probe-attach and drain faces (a bare `--duration 1`
    // run posts about 2.3 s). The wait polls to a 12 s deadline — a
    // duration that never ends still fails the face — because a fixed
    // sleep flaked the cell under a loaded box (the tap's exit landed
    // after the 2.5 s cut).
    let deadline = std::time::Instant::now() + Duration::from_secs(12);
    let mut status = None;
    while std::time::Instant::now() < deadline {
        if let Some(st) = child.try_wait().expect("the tap answers") {
            status = Some(st);
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let st = status.expect("the tap exits inside the 12 s deadline");
    // the exit face: the bounded tap exits SUCCESS — a startup failure
    // (a probe load error, an unopenable ledger) never passes this face
    assert!(
        st.success(),
        "a --duration 1 tap ends CLEAN inside about one second, not in failure"
    );
    let _ = child.wait();
}

#[test]
fn c009_the_service_face_outlives_the_default() {
    let dir = tempfile::tempdir().unwrap();
    let ledger = dir.path().join("c009-unbounded.jsonl");
    let mut child = spawn_tap(&ledger, "0");
    // 62 seconds: the alpha1 default (60s) would have retired the tap
    // by now; the service face keeps capturing
    std::thread::sleep(Duration::from_secs(62));
    let alive = child.try_wait().expect("the tap answers").is_none();
    assert!(
        alive,
        "--duration 0 keeps the capture running past the 60s default"
    );
    let _ = child.kill();
    let _ = child.wait();
    assert!(
        ledger.exists(),
        "the calibrated tap owns its ledger file"
    );
}
