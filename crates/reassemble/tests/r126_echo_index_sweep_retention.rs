// R126 — the sweep keeps the running second's echo slots (the #169
// reviewer round, the sweep face): a sweep between a request and its
// fd-unresolved copy must not erase the park's slot — the copy still
// finds its own park and absorbs exactly once. A wholesale sweep clear
// makes the copy park again, and the ledger records one call twice.
// Spec: docs/spec.md#11-coexistence-and-flow-deduplication.

use agentpcap_events::Mode;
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

#[test]
fn r126_a_sweep_between_the_park_and_its_copy_keeps_the_slot() {
    let mut r = Reassembler::new("lab-host".into(), Mode::Attributed, "tap".into());
    let req = json!({
        "jsonrpc": "2.0", "id": 9, "method": "tools/call",
        "params": {"name": "read", "arguments": {"path": "r126"}}
    });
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
    let loss = r.flush();
    eprintln!(
        "r126 receipt: rows={} faces={:?}",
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
}
