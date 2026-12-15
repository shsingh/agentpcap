// R128 — the multi-channel face (the security-round finding, the
// #169 round): a tapped writer sends byte-identical same-id requests
// on TWO channels inside one second. The second copy — fd-unresolved
// — carries a LIVE channel face on a different connector, so the echo
// absorb's channel face refuses it: it parks its own unresolved row
// beside the first's pending. The same-pid face is not fool proof; the
// channel face is.
// Spec: [Spec §7 — The flow ledger](https://github.com/shsingh/agentpcap/blob/main/docs/spec.md#7-the-flow-ledger) (the never-narrows face).
// Cell ledger: tests/matrix/LEDGER.md.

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
fn r128_multichannel_copy_parks_its_own_row() {
    // the clock-gate face (the r125/r126/r127 rides): the whole feed
    // sequence brackets between two wall reads; a straddled attempt is
    // discarded whole and retried on a fresh reassembler
    for attempt in 1..=3 {
        let mut r = Reassembler::new("lab-host".into(), Mode::Attributed, "tap".into());
        let req = json!({
            "jsonrpc": "2.0", "id": 9, "method": "tools/call",
            "params": {"name": "read", "arguments": {"path": "r128"}}
        });
        let start = now_rfc3339();
        // the first call rides channel A and parks; its own echo copy
        // absorbs into it
        assert!(r
            .feed(frame("pipe:90", 4001, 400, req.clone()))
            .is_empty());
        assert!(r
            .feed(dying(frame("unresolved", 4001, 0, req.clone())))
            .is_empty());
        // the second call: the SAME pid, the SAME bytes, a DIFFERENT
        // live channel face — the dying face rides (the fd-unresolved
        // shape enters the absorb branch) AND the copy names another
        // connector: the echo absorb's channel face refuses it, so the
        // copy parks its own unresolved row behind the writer's pending
        let multichannel = {
            let mut f = frame("unresolved", 4001, 0, req.clone());
            f.tap_evidence.push("chan:secondary".into());
            dying(f)
        };
        let _outcome = r.feed(multichannel);
        let end = now_rfc3339();
        if !same_second(&start, &end) {
            eprintln!(
                "r128 attempt {attempt}: discarded — the capture crossed a second boundary"
            );
            continue;
        }
        // the feed face: the copy parks (never absorbs) — the row rides
        // the flush face, so the empty feed face is the anti-narrow face
        // itself: the absorb refused and the copy survives to the loss row
        //
        // the flush face: both calls ride their own loss rows — the
        // writer's row carries the echo absorb's faces, the
        // multichannel copy's row stands alone with its own channel face
        let loss = r.flush();
        assert_eq!(
            loss.len(),
            2,
            "both calls ride the flush face, the copy never absorbs: {loss:?}"
        );
        let writer = loss
            .iter()
            .find(|e| e.peer == "pipe:90")
            .expect("the writer's row rides the flush face");
        let ev = writer.evidence.as_deref().unwrap_or(&[]);
        assert!(
            ev.iter().any(|e| e == "echo-copy-absorbed"),
            "the writer's park keeps its absorb face: {ev:?}"
        );
        assert!(
            ev.iter()
                .any(|e| e == "echo-copy-peer:unresolved"),
            "the absorbed copy's own peer rides: {ev:?}"
        );
        // the multichannel copy's own row: peer unresolved, and its own
        // channel face rides the evidence — the ledger names the call it
        // kept
        let second = loss
            .iter()
            .find(|e| e.pid == 4001 && e.peer == "unresolved")
            .expect("the multichannel copy rides its own loss row");
        let ev2 = second.evidence.as_deref().unwrap_or(&[]);
        assert!(
            ev2.iter().any(|e| e == "chan:secondary"),
            "the multichannel copy's channel face rides its own row: {ev2:?}"
        );
        assert!(
            !ev2.iter().any(|e| e == "echo-copy-absorbed"),
            "the multichannel copy never absorbed: {ev2:?}"
        );
        return;
    }
    panic!("r128: no attempt stayed inside its observation second");
}
