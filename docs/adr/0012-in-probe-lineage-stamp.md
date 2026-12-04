# 0012 — The in-probe lineage stamp: the fork feed answers the parent in-wire

Status: accepted (fulfils the purpose of the parked fork feed tracked in
[issue #55](https://github.com/shsingh/agentpcap/issues/55); the
[0009](0009-wire-sample-layout-v4-comm.md) comm face stays untouched)

## Context

The `fork_lineage` map fed the exit receipt only. The ledger's lineage
rode `resolve_parent` — a `/proc` `PPid` read at the pop (the P003
face). A writer whose `/proc` row vanished inside the pop window lost
its lineage face, and no ledger row ever proved the map answered its
own writer. The completion faces (issue #55) pin the cell's own
spawned child at two faces: the map resolution and the ledger row.

## Decision

1. **The fork feed answers the namespace parent as the map's value.**
   `sched_process_fork` keys the map by the child's raw pid. The value
   is the forking task's group leader through the ns helper
   (`bpf_get_ns_current_pid_tgid`). The parent is `current` at the
   fork, so same-namespace groups translate true, and foreign forks
   ride the raw face. The raw key is the in-kernel join: the write
   probe reads the map back at its own syscall under the same raw
   space. No namespace arithmetic jumps the join.
2. **The write probe stamps `ppid` on the lookup hit.** The 304-byte
   wire keeps its size and its field order — the `ppid` field rides
   P003's reserved ask. A hit fills `ppid` with the parent's ns tgid.
   A miss keeps `0`. The calibration sentinel and foreign-cgroup
   writers ride no stamp by the same gates the feeds already carry.
3. **The drain prefers the wire stamp** for the pipe class. The row
   carries `fork-feed-stamp` beside the standing
   `lineage:parent-<ppid>` evidence. The `/proc` `PPid` resolve stays
   the fallback: a stamp-less sample never bends a row. Socket and TLS
   samples keep their `ppid` faces unchanged (the receive face rides
   `1`).
4. **The exit receipt answers every pair** the feed rode this window,
   to the 4096-entry cap. The print carries both faces verbatim: the
   key rides the raw join space, the value rides the namespace space.

## Consequences

- The ledger row for a fork-feed writer carries its lineage evidence
  from the kernel face. The C131 cell pins both faces on the cell's
  own spawned child: the map pair with the test's pid as the parent
  value, and the row's `fork-feed-stamp` plus
  `lineage:parent-<test pid>`.
- The pop-window race loses its lineage face: the `/proc` `PPid` read
  leaves the hot path for stamped writers. The fallback fires only on
  a miss — one face narrower on the per-sample cost (issue #88).
- The multithreaded-parent face answers the process: the group
  leader's ns tgid matches the `/proc` `PPid` contract. No wire change
  rides — the size assert and the field order stay — so no schema
  migration lands.
- The `fork_readback` map never served a face and leaves the probe
  binary (the dead-map face rides this record's cleanup).
- The ring wake face rides a stick on this kernel: the first commit
  after the calibration's full drain renders as a zero-length ghost
  record, and the consumer's slot boundary mis-reads behind it (the
  raw-mmap receipts name it: the frozen producer_pos beside a zero
  header). The cells ride a throwaway first commit and fresh-path
  retries; the receipts name the attempts. The wake face stays a
  kernel face of this host, never a product defect face. The
  consumer's boundary defense against this face rides
  [0013](0013-ring-consumer-boundary.md) (the tap owns the ring
  consumer's boundary, PR #128).
- The fork feed and the write-probe lookup ride the forking task's
  group leader as the parent. A `CLONE_PARENT` fork shares the
  caller's parent, so the tracepoint's own parent face answers the
  caller and differs from the child's `/proc` PPid. The stamp's
  contract = the forking group leader; the `/proc` fallback answers
  where the stamp misses. The documented face rides the review
  round; no BTF walk rides it in this record.
- The exit feed (`sched_process_exit`, pid@24 on this kernel's
  format) deletes the dying task's entry, gated by the same cgroup
  face: a recycled pid never rides a stale parent stamp, and the
  C132 cell pins the cleared face on the cell's own child.
- The stamp names the parent as of the fork; the drain cross-checks
  the live face at the pop. The `/proc` PPid's non-zero answer is the
  row's value, and the kernel-backed `fork-feed-stamp` face rides
  only on agreement — an orphaned writer (a double fork, a parent's
  crash) rides the live answer with no stamp face.
