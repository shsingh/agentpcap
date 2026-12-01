# 0013 — The tap owns the ring consumer boundary

Status: accepted (the wake face's defensive consumer; the kernel and aya
faces carry the receipts on [issue #127](https://github.com/shsingh/agentpcap/issues/127))

## Context

The build-VM kernel renders the first commit after a consumer
catch-up as a zero-length ghost record. The raw-mmap receipts name it:
producer_pos frozen at the calibration's consume end while the commit
counters ride, the ghost's slot header answering zero beside a
committed-but-unpopped record. The aya consumer's empty-data face
trusted that header, advanced the slot boundary 8 bytes, and left the
boundary permanently mis-read behind it — every later slot read landed
mid-record through garbage headers, and one asserted record per window
either landed late or never popped.

## Decision

1. **The tap owns the consumer boundary.** `crates/agentpcap/src/ring.rs`
   maps the ring through its map fd directly: the consumer page
   read-write (ours), the producer page and the data read-only (the
   kernel's face). The consumer position is the tap's own `usize`,
   stored through the mapped page.
2. **A ghost header never advances the boundary.** A committed record
   with a zero-length header (or a header still carrying the busy bit)
   answers nothing and leaves the position unchanged; the drain re-reads
   the slot on its next cycle until the record's own length surfaces.
   The record's advance is `HDR_SZ + round_up(len, 8)` exactly once per
   copied record.
3. **A discarded record rides the loop's interior.** The discard bit
   advances the consumer and re-reads the next slot; the caller's
   buffer keeps its prior content and `true` always means a fresh copy
   rode.
4. **Every ring rides its own size face.** The three drain maps (pipe,
   socket, TLS) read `info().max_entries()` each; no shared byte-size
   literal crosses them.
5. **The drain's carrier face is 8-byte aligned.** The sample buffers
   are `#[repr(C, align(8))]` carriers (`SampleBuf`), so the wire's
   `chan_inode: u64` reads aligned by construction.

## Consequences

- The wake face's dice no longer poison a tap beyond its catch-up: a
  later commit's boundary lands clean whether or not an earlier commit
  ghosted. The deep face (the kernel store's visibility from the
  tracepoint context) stays a host face on the issue's lane.
- The three rings ride one consumer; the probes and the wire stay
  untouched (the size assert stays).
- The cells' wake-face shape (the throwaway first commit, the fresh
  retries) stays as the receipts' lane until a kernel/aya lift.
