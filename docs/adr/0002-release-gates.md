# 0002 — Release gates and evaluation scenarios

Status: accepted

## Context

The project releases in slices. Each merge must land with evidence, and
each named release carries one gate the evaluation fleet measures.
Without a written gate, a release is a date; with one, it is a set of
scenarios with numbers. The companion research note defines six
measurements (M001 to M006); this record binds them to release gates.

## Decision

Three gates, each with its scenario set and its measurement. Each gate
releases under the project's release convention: the release identifier
(`YYYY.NN`, where `NN` is the release sequence of the year — the first
release of 2026 is `2026.01`, the second is `2026.02`, and so on) with
`alpha` and `rc` qualifiers, then general availability —
the same sequence the maintainer's other projects shipped (rc suffixes
while the gate scenarios run, GA once they pass). The MVP gate
releases as `2026.01-alpha1`, the wire-class gate as `2026.01-alpha2`,
the evaluation gate as `2026.01-rc1`; the general-availability tag is
`2026.01`.

### 2026.01-alpha1 — MVP: the stdio class, end to end

Scenario: one lab host, one MCP client, one local MCP server launched
over stdio. The pipe collector captures the JSON-RPC frames; the ledger
appends; `report` answers "who called what with which capabilities".

- Coverage: the pipe class, attributed capture with tool messages
  recorded (method, arguments, results), one event schema, four CLI
  subcommands' `record` and `report` paths.
- Measures: the ledger chains and verifies after rotation (M004
  partial); no path writes (the read-only invariant test); tool
  messages present in the ledger.
- Evidence: the ledger excerpt, the report output, the conformance
  fixtures, posted in the release.

### 2026.01-alpha2 — the wire class and both modes

Scenario: the same fleet plus remote MCP servers over Streamable HTTP
with TLS, attributed mode active by default on every host.

- Coverage: socket collector, TLS-boundary collector, session
  reassembly, unidentified-flow events, `diff` and `export`, the
  systemd unit and the DaemonSet manifest.
- Measures: transport-coverage matrix over stdio, Streamable HTTP,
  legacy SSE and A2A (M003 run); capability-drift detection before and
  after a tool-set change (M004 full).
- Evidence: the coverage matrix, the drift diff, the deployment
  manifests, in the release.

### 2026.01-rc1 — the evaluation gate

Scenario: the full lab fleet with seeded shadow deployments, measured
against the published baselines of the survey.

- Coverage: everything above, plus the unidentified-flow pass and the
  criteria-gate handoff.
- Measures: all six — M001 shadow-discovery recall against the
  header-heuristic class and active probing; M002 tap overhead, tap-on
  versus tap-off delta with the identical harness, against the sub-3%
  published figure; M003 the coverage matrix at full pass; M004 ledger
  fidelity on capability drift; M005 unidentified-triage precision; M006
  gate-handoff latency against the 2-second criteria budget.
- Gate rule: M001 passing with M003's full matrix, at M002's cost, is the
  result that decides the project's public claims.

### 2026.01 — the general-availability gate

Scenario: the six-measurement gate re-runs on the `2026.01` tag. The
harness and budgets match `2026.01-rc1`. The binary rides the release
publishes.

- Coverage: everything `2026.01-rc1` gates. The gate's own lane rides
  too. Its faces: the verify subcommand with its chain-verification
  face. The QUIC opaque-flow face — the spec section 5 SHOULD row. The
  ledger lanes' scope-bind hardening.
- Measures: every budget stays inside its rc1 band. The walked receipts
  re-run on this tag's release binary. Every spec MUST face ships. Each
  SHOULD face carries or names its state: the QUIC row carried —
  [ADR-0014](0014-wire-sample-layout-v5-orig-len.md) carries the wire
  face. The A2A full session semantics name their trailing state behind
  the MCP path, with no schema change. Each placement receipt walks, or
  its caveat names verbatim — the tap-lane receipts on
  [#161](https://github.com/shsingh/agentpcap/issues/161) ride the
  caveat face.
- Gate rule: all six measurements sit inside their bands. Every spec
  MUST face ships. The review-bot sweep resolves. These three close the
  `2026.01` tag.

## The documentation sweep inside every gate

A named release never ships with stale documentation. Before the gate
tag, one sweep updates the operator-facing set and its render gates:

- README: the status line, the perf table, the companion-artifact table
  and the spec anchors.
- The docs ledger: ADRs touched by the slice; the specification version
  line.
- The roadmap page: regenerated from the live board item list; the gate
  table re-checked against the open issues.
- The website: `quarto render site` with the `site-check` gate; the
  paper render refreshed on the site.
- The render gates: the paper census rc=0; the specification's mmark and
  xml2rfc renders rc=0.
- The mirrors: the paper and notes copies the maintainer publishes
  outside this repository are refreshed to the released revision.

The sweep rides the gate's release pull request: one pull request, the
evidence in its body. A gate closes on code evidence and on the updated
operator-facing set — both or neither.

## Consequences

- No release before its gate: a slice may ship behind a pre-release
  tag without a gate, but no gate carries a version claim until its
  scenarios pass and their evidence posts.
- The evaluation harness owns the measurement surfaces; the binary
  exposes counters (spec, Section 13) and nothing else.
- The gates map to the project milestones `2026.01-alpha1`,
`2026.01-alpha2` and `2026.01-rc1`; the
  roadmap page carries the live issue mapping.
