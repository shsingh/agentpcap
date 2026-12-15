// R125 — the echo index keeps the running second's slots (the #169
// reviewer round, the index-retention face): two writers parking the
// identical request inside ONE observation second both leave their own
// slot — the second park never removes the first's slot. Each writer's
// own later fd-unresolved echo copy then finds its own park and
// absorbs. A wiped slot makes the first writer's copy park again, and
// the ledger records one call twice — capture loss degrades the
// ledger, it never silently narrows.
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
fn r125_two_pids_parking_the_same_second_keep_both_slots() {
    // the clock-gate face (peer review finding 4816045251): the
    // one-second bucket reads the wall clock and the reassembler's
    // now_rfc3339 face is not injectable (a test-visible clock rides
    // an API change across the ledger and the reassembler — a wire
    // change), so the capture carries the c131 attempt face: the whole
    // feed sequence is bracketed between two wall reads, and an
    // attempt that crossed a second boundary at any step is discarded
    // whole and retried on a fresh reassembler — the asserts never run
    // on a straddled capture
    for attempt in 1..=3 {
        let mut r = Reassembler::new("lab-host".into(), Mode::Attributed, "tap".into());
        let req = json!({
            "jsonrpc": "2.0", "id": 9, "method": "tools/call",
            "params": {"name": "read", "arguments": {"path": "r125"}}
        });
        let start = now_rfc3339();
        // two writers park the identical body inside one observation
        // second: both parks leave their own echo-index slot
        assert!(r.feed(frame("pipe:90", 1010, 100, req.clone())).is_empty());
        assert!(r.feed(frame("pipe:91", 2020, 100, req.clone())).is_empty());
        // each writer's own echo copy absorbs into its own park: the
        // second park never removed the first writer's slot
        assert!(
            r.feed(dying(frame("unresolved", 1010, 0, req.clone())))
                .is_empty(),
            "the first writer's echo absorbs into its own park"
        );
        assert!(
            r.feed(dying(frame("unresolved", 2020, 0, req.clone())))
                .is_empty(),
            "the second writer's echo absorbs into its own park"
        );
        let end = now_rfc3339();
        if !same_second(&start, &end) {
            eprintln!("r125 attempt {attempt}: discarded — the capture crossed a second boundary");
            continue;
        }
        // the flush face carries both calls, each with its own absorb
        // face; no copy parks a duplicate row
        let loss = r.flush();
        eprintln!(
            "r125 attempt {attempt}: rows={} faces={:?}",
            loss.len(),
            loss.iter()
                .map(|e| (e.peer.clone(), e.evidence.clone()))
                .collect::<Vec<_>>()
        );
        assert_eq!(
            loss.len(),
            2,
            "both calls ride their own row, the copies never park again: {loss:?}"
        );
        let first = loss
            .iter()
            .find(|e| e.peer == "pipe:90")
            .expect("the first writer's row rides");
        let second = loss
            .iter()
            .find(|e| e.peer == "pipe:91")
            .expect("the second writer's row rides");
        for row in [first, second] {
            let ev = row.evidence.as_deref().unwrap_or(&[]);
            assert!(
                ev.iter().any(|e| e == "echo-copy-absorbed"),
                "each park keeps its own absorb face: {ev:?}"
            );
        }
        assert!(
            !loss.iter().any(|e| e.peer == "unresolved"),
            "no copy parks a duplicate row: {loss:?}"
        );
        return;
    }
    panic!("r125: no attempt stayed inside its observation second");
}
