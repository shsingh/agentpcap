// R126 — the sweep keeps the running second's echo slots (the #169
// reviewer round, the sweep face): a sweep between a request and its
// fd-unresolved copy must not erase the park's slot — the copy still
// finds its own park and absorbs exactly once. A wholesale sweep clear
// makes the copy park again, and the ledger records one call twice.
// Spec: [Spec §11 — Coexistence and flow deduplication](https://github.com/shsingh/agentpcap/blob/main/docs/spec.md#11-coexistence-and-flow-deduplication).

use agentpcap_events::Mode;
use agentpcap_ledger::now_rfc3339;
use agentpcap_reassemble::{Frame, Reassembler};
use serde_json::json;

fn frame(peer: &str, pid: u32, ppid: u32, payload: serde_json::Value) -> Frame {
    Frame {
        transport: "stdio-pipe".into(),
        peer: peer.into(),
        pid,
        ppid,
        comm: "client".into(),
        payload,
        tap_evidence: vec!["stdio-pipe".into()],
    }
}

fn dying(mut frame: Frame) -> Frame {
    frame.tap_evidence.push("fd-unresolved-at-pop".into());
    frame
}

/// The one-second bucket face: the 19-char wall-second prefix the
/// park, the sweep and the absorb read independently.
fn same_second(a: &str, b: &str) -> bool {
    a.get(..19) == b.get(..19)
}

#[test]
fn r126_a_sweep_between_the_park_and_its_copy_keeps_the_slot() {
    // the clock-gate face (peer review finding 4816045251): the sweep
    // keeps the RUNNING second's slots, and the park, the sweep and
    // the copy each read the wall clock — now_rfc3339 is not
    // injectable (a test-visible clock rides an API change across the
    // ledger and the reassembler — a wire change), so the capture
    // carries the c131 attempt face: the whole capture is bracketed
    // between two wall reads, and an attempt that crossed a second
    // boundary at any step (the copy's own slot would expire at the
    // sweep on a straddled capture) is discarded whole and retried on
    // a fresh reassembler — the asserts never run on a straddled
    // capture
    for attempt in 1..=3 {
        let mut r = Reassembler::new("lab-host".into(), Mode::Attributed, "tap".into());
        let req = json!({
            "jsonrpc": "2.0", "id": 9, "method": "tools/call",
            "params": {"name": "read", "arguments": {"path": "r126"}}
        });
        let start = now_rfc3339();
        assert!(r.feed(frame("pipe:90", 1010, 100, req.clone())).is_empty());
        // the sweep fires on its first call (the cadence gate opens at the
        // constructor's instant) and expires nothing here — the running
        // second's echo slots must survive it, for the copy's own park
        // lookup stays live across a sweep boundary
        let swept = r.sweep();
        assert!(
            swept.is_empty(),
            "nothing parked long enough to expire: {swept:?}"
        );
        assert!(
            r.feed(dying(frame("unresolved", 1010, 0, req.clone())))
                .is_empty(),
            "the copy still finds its park across the sweep boundary"
        );
        let end = now_rfc3339();
        if !same_second(&start, &end) {
            eprintln!("r126 attempt {attempt}: discarded — the capture crossed a second boundary");
            continue;
        }
        let loss = r.flush();
        eprintln!(
            "r126 attempt {attempt}: rows={} faces={:?}",
            loss.len(),
            loss.iter()
                .map(|e| (e.peer.clone(), e.evidence.clone()))
                .collect::<Vec<_>>()
        );
        assert_eq!(
            loss.len(),
            1,
            "one call rides one row: the copy absorbed, never parked again: {loss:?}"
        );
        let own = loss
            .iter()
            .find(|e| e.peer == "pipe:90")
            .expect("the writer's own row rides");
        let ev = own.evidence.as_deref().unwrap_or(&[]);
        assert!(
            ev.iter().any(|e| e == "echo-copy-absorbed"),
            "the absorbed face rides the row's evidence: {ev:?}"
        );
        assert!(
            !loss.iter().any(|e| e.peer == "unresolved"),
            "the copy parks no duplicate row: {loss:?}"
        );
        return;
    }
    panic!("r126: no attempt stayed inside its observation second");
}
