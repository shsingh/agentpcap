# 0014 — Wire sample layout v5: the original length face

Status: accepted

## Context

The QUIC relabel (the [Spec §5 — Collectors and transport coverage](https://github.com/shsingh/agentpcap/blob/main/docs/spec.md#5-collectors-and-transport-coverage) SHOULD face) checks a long header's bounds against the datagram's
own size: a truncated capture must not fail a complete header, and a
coalesced datagram can ride more packets behind its first. The kernel
sample's `len` field carried the CAPTURED bytes only — the probe copies a
bounded prefix of the buffer, so the drain had no face for the syscall's own
size and could not run those bounds honestly (issue #156, the review round).

A wire-layout change lands with cells, never silently: this record carries
the reasoning beside the layout face, per the house rule.

## Decision

`PipeSample` gains `orig_len: u32`, riding the alignment pad's slot: the
sample's wire size stays 304 bytes on both sides, and the wire const's
assert stays exact.

- The four probe construction faces fill `orig_len` with the syscall's
  own size — the value the syscall returned or requested, uncapped by
  the capture cap.
- The userspace drain passes `s.orig_len` to the QUIC relabel's bounds
  faces (`classify_udp_quic`, `classify_udp_quic_versioned`), never the
  captured prefix's length.
- The relabel's header walk (the dcid, scid, token, and length varint
  chain) checks its bounds inside the capture, and the length varint
  against `orig_len`: `end <= orig_len`. A capture that equals the
  datagram's own size pins the walk tighter — the length must cover the
  datagram's end exactly, so a forged five-byte prefix plus a plaintext
  body refuses unless the writer builds a fully self-consistent header,
  at which point the process is speaking QUIC and the spec section 5
  opaque face is that record.
- Version negotiation rides no relabel at all: a VN datagram is a
  connection-negotiation control face, not a flow, and its arm carried
  the one shape a tapped writer could pass with five bytes plus its
  plaintext body.

## Consequences

- A wire-face change that adds a field with no padding shift: the
  layout-locked size and every existing cell keep their shape, and the
  scenario cells ride green after the change.
- The original length face stays honest under truncation and coalescing
  when the capture equals the datagram's size, and degrades to bounds
  checking when it does not — the capture cap's own cost, documented here
  rather than hidden in the drain.
- The relabel never claims a content face it cannot see through: the row
  carries the version face, `mode: opaque`, and no payload key, and the
  ledger's integrity lives in its chain and access log, not in content
  policing — a process that actively forges a complete, self-consistent
  QUIC header is speaking QUIC to the wire, whatever its user-space says.
