// R124 — the echo-absorb narrow face (the #169 reviewer round): a
// dying-writer copy absorbs into a pending ONLY against the dying
// writer's OWN pid, same transport class, same body hash and the same
// one-second observation bucket. A distinct client's fd-unresolved copy
// with a matching body never absorbs — it parks and rides its own loss
// row (capture loss degrades the ledger, it never silently narrows).
// The absorbed row's evidence carries `echo-copy-absorbed` so the
// ledger keeps the third observation's receipt, and a same-pid copy
// past the bucket keys its own row. The lookup rides a short-lived
// index keyed (transport, body hash): the parked request's hash
// computed once at its park, never re-serialized in the walk.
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
fn r124_the_echo_absorb_ties_to_the_dying_writers_own_pid() {
    // the clock-gate face (the r126 finding's same shape, peer review
    // finding 4816045251): the first three feeds compare the SAME
    // one-second bucket and read the wall clock — now_rfc3339 is not
    // injectable (a test-visible clock rides an API change across the
    // ledger and the reassembler — a wire change), so the capture
    // carries the c131 attempt face: those feeds are bracketed between
    // two wall reads, and an attempt that crossed a second boundary at
    // any step is discarded whole and retried on a fresh reassembler.
    // The past-bucket copy stays the DELIBERATE 1100 ms crossing after
    // the gate, so it never sees the gate.
    for attempt in 1..=3 {
        let mut r = Reassembler::new("lab-host".into(), Mode::Attributed, "tap".into());
        let req = json!({
            "jsonrpc": "2.0", "id": 9, "method": "tools/call",
            "params": {"name": "read", "arguments": {"path": "r124"}}
        });
        let start = now_rfc3339();
        // the writer's own pending (pid 1010, its resolved pipe face)
        assert!(r.feed(frame("pipe:90", 1010, 100, req.clone())).is_empty());
        // the dying writer's OWN echo copy: same pid, fd-unresolved at
        // pop — absorbs into its own pending row, never a second record
        assert!(
            r.feed(dying(frame("unresolved", 1010, 0, req.clone())))
                .is_empty(),
            "the dying writer's own echo absorbs into its pending"
        );
        // a DISTINCT client's copy (pid 2020) whose fd lookup failed at
        // pop: the pid tie refuses — the copy parks and rides its own row
        assert!(
            r.feed(dying(frame("unresolved", 2020, 0, req.clone())))
                .is_empty(),
            "a distinct client's copy parks, never absorbed"
        );
        let gated = now_rfc3339();
        if !same_second(&start, &gated) {
            eprintln!(
                "r124 attempt {attempt}: discarded — the same-second feeds crossed a second boundary"
            );
            continue;
        }
        // the same-pid copy past the bucket rides too: equal content alone
        // never proves the same call across seconds
        std::thread::sleep(std::time::Duration::from_millis(1100));
        assert!(
            r.feed(dying(frame("unresolved", 1010, 0, req.clone())))
                .is_empty(),
            "the past-bucket copy keys its own bucket"
        );
        // the flush face carries all three rows: the writer's own (with
        // the absorb evidence) and both distinct copies' own rows
        let loss = r.flush();
        let own: Vec<_> = loss.iter().filter(|e| e.peer == "pipe:90").collect();
        let copies: Vec<_> = loss
            .iter()
            .filter(|e| e.peer == "unresolved")
            .collect();
        assert_eq!(
            own.len(),
            1,
            "the writer's call keeps its own row: {loss:?}"
        );
        assert_eq!(
            copies.len(),
            2,
            "both distinct copies ride their own loss rows: {loss:?}"
        );
        let own_ev = own[0].evidence.as_deref().unwrap_or(&[]);
        assert!(
            own_ev.iter().any(|e| e == "echo-copy-absorbed"),
            "the absorbed face rides the pending row's evidence: {own_ev:?}"
        );
        assert!(
            !copies
                .iter()
                .any(|e| e
                    .evidence
                    .as_deref()
                    .unwrap_or(&[])
                    .iter()
                    .any(|f| f == "echo-copy-absorbed")),
            "the unabsorbed copies never borrow the absorb face"
        );
        assert!(
            own[0].dedup != copies.iter().map(|e| e.dedup.clone()).next().unwrap_or_default(),
            "the row keys stay distinct faces",
        );
        eprintln!(
            "r124 attempt {attempt}: rows={} own_ev={:?}",
            loss.len(),
            own_ev
        );
        return;
    }
    panic!("r124: no attempt stayed inside its observation second");
}
