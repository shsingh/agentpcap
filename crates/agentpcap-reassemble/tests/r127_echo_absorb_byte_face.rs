// R127 — the absorb gate rides the parked body itself (the #169
// reviewer round): the hash stays the INDEX face — the slot lookup —
// and the final gate compares the parked `req` value with the copy's
// own body. A payload whose fnv64 collides never absorbs, so a same-
// pid call never vanishes behind another call's park. The absorbed
// row's evidence also records the copy's OWN peer, so the ledger
// carries the absorbed observation's channel face.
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
fn r127_the_absorb_gate_compares_the_parked_body_and_names_the_copy_peer() {
    // the clock-gate face (peer review finding 4816045251): the
    // one-second bucket reads the wall clock and now_rfc3339 is not
    // injectable (a test-visible clock rides an API change across the
    // ledger and the reassembler — a wire change), so the capture
    // carries the c131 attempt face: the whole feed sequence is
    // bracketed between two wall reads, and an attempt that crossed a
    // second boundary at any step is discarded whole and retried on a
    // fresh reassembler — the asserts never run on a straddled capture
    for attempt in 1..=3 {
        let mut r = Reassembler::new("lab-host".into(), Mode::Attributed, "tap".into());
        let parked = json!({
            "jsonrpc": "2.0", "id": 9, "method": "tools/call",
            "params": {"name": "read", "arguments": {"path": "r127-first"}}
        });
        let second = json!({
            "jsonrpc": "2.0", "id": 9, "method": "tools/call",
            "params": {"name": "read", "arguments": {"path": "r127-second"}}
        });
        let start = now_rfc3339();
        assert!(r
            .feed(frame("pipe:90", 1010, 100, parked.clone()))
            .is_empty());
        // the writer's own echo copy of the parked call absorbs, and the
        // row names the copy's own channel face
        assert!(
            r.feed(dying(frame("unresolved", 1010, 0, parked.clone())))
                .is_empty(),
            "the writer's own echo absorbs into its park"
        );
        // a second call rides fd-unresolved-at-pop with a DIFFERENT body:
        // the final gate must never absorb it — it parks its own loss row
        // (capture loss degrades the ledger, it never silently narrows)
        assert!(
            r.feed(dying(frame("unresolved", 1010, 0, second.clone())))
                .is_empty(),
            "the different-body copy parks its own row"
        );
        let end = now_rfc3339();
        if !same_second(&start, &end) {
            eprintln!("r127 attempt {attempt}: discarded — the capture crossed a second boundary");
            continue;
        }
        let loss = r.flush();
        eprintln!(
            "r127 attempt {attempt}: rows={} faces={:?}",
            loss.len(),
            loss.iter()
                .map(|e| (e.peer.clone(), e.evidence.clone()))
                .collect::<Vec<_>>()
        );
        let own: Vec<_> = loss.iter().filter(|e| e.peer == "pipe:90").collect();
        let copies: Vec<_> = loss.iter().filter(|e| e.peer == "unresolved").collect();
        assert_eq!(
            copies.len(),
            1,
            "the different-body copy parks its own row, never absorbs: {loss:?}"
        );
        assert_eq!(own.len(), 1, "the parked call keeps its own row: {loss:?}");
        let ev = own[0].evidence.as_deref().unwrap_or(&[]);
        assert!(
            ev.iter().any(|e| e == "echo-copy-absorbed"),
            "the absorb face rides the row's evidence: {ev:?}"
        );
        assert!(
            ev.iter().any(|e| e == "echo-copy-peer:unresolved"),
            "the absorbed copy's own peer rides the row's evidence: {ev:?}"
        );
        assert!(
            !copies.iter().any(|e| e
                .evidence
                .as_deref()
                .unwrap_or(&[])
                .iter()
                .any(|f| f == "echo-copy-absorbed")),
            "the unabsorbed copy never borrows the absorb face"
        );
        return;
    }
    panic!("r127: no attempt stayed inside its observation second");
}
