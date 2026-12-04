# ADR-0011: in-probe fd resolution rides the wire v5 sample

- Status: Accepted
- Date: 2026-11-29
- Supersedes: [0009](0009-wire-sample-layout-v4-comm.md)'s 288-byte wire face in part (extends it to 304; issue #95's rule carries)
- Issues: #76 (in-probe fd resolution), #32 (the 2026.01-rc1 gate)

## Context

The pipe-class channel resolve rides the userspace `/proc` walk
(`pidfd_open` + `pidfd_getfd` + `fstat`, ADR-0004): a writer that dies
inside the tap's pop window keys its rows `peer=unresolved`, and the
OrbStack pid-space faces (the raw-namespace pids vs the machine
`/proc` faces) keep the cross-process resolve on its fallback lane.

The collector now walks the live `/sys/kernel/btf/vmlinux` once at boot
(P114) and answers the seven field offsets that name the fd chain:

```
task_struct.files (+1848) -> files_struct.fdt (+32)
 -> fdtable.fd (+8) -> file.f_inode (+32)
    -> inode.i_ino (+64), inode.i_sb (+40)
    -> super_block.s_magic (+96)
```

## Decision

1. **Wire v5**: `PipeSample` gains two fields at the tail,
   `chan_inode: u64` and `fs_magic: u32` (+ a 4-byte alignment pad),
   const-locking **304 bytes** on both sides (the probe and the
   collector structs ride one field order; the same-order face keeps
   the offsets identical — ADR-0009's rule carries).
2. **Boot publish**: the tap walks the live BTF once and writes the
   seven offsets into the `fd_walk` array map before the programs
   attach. The walk aborts on a truncated header, a bad magic, an
   unknown kind, or a `name_off` that does not start a string — the
   fail-closed face rides P114.
3. **In-probe read**: the write-face probe walks
   `task_struct -> files -> fdt -> fd -> file -> f_inode -> i_sb ->
   s_magic` with kernel reads. A `s_magic & 0xffffffff == 0x50495045`
   (pipefs) stamps `fs_magic` and `chan_inode` = `f_inode.i_ino`;
   every failed hop degrades to `(0, 0)`.
4. **Drain consumption**: a sample with `fs_magic == 0x50495045` and a
   non-zero `chan_inode` keys its channel from the wire — the
   `/proc` walk (and its writer-death race) never runs for that
   sample. A degraded sample (zeros) rides the ADR-0004 faces
   unchanged.
5. **Degrade is not a bent row**: the boot-time BTF failure posts the
   stderr receipt and the tap keeps capturing under the ADR-0004
   fallback face.

## Consequences

- The pipe channel's inode moves wire-true; a writer that dies inside
  the pop window keys its rows with the channel the syscall named.
- The eBPF helper reads ride `bpf_probe_read_kernel` on the task
  obtained with `bpf_get_current_task_btf`; the same-namespace
  translation face (the pid-ns identity face, issue #106 / PR #107)
  does not gate these reads — the fields
  ride the writer's own data.
- The offsets ride the live kernel: a kernel upgrade that moves any
  of the seven fields makes the cell re-verify (P114's live-cell face)
  and the walk fails closed on any stride drift.
- Wire consumers (the collector's `ring_sample` reads, the reassembler
  channel keys, the eval harness fixture faces) ride the same struct;
  the `chan_inode`/`fs_magic` faces stay additive and 304 bytes.
