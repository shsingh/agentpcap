# agentpcap

[![License: MIT](https://img.shields.io/badge/licence-MIT-blue.svg)](https://github.com/shsingh/agentpcap/blob/main/LICENSE) [![agentpcap site](https://img.shields.io/website?down_message=offline&up_message=live&url=https%3A%2F%2Fagentpcap.kalatopi.sh%2F&label=site)](https://agentpcap.kalatopi.sh/) [![GitHub commit activity](https://img.shields.io/github/commit-activity/m/shsingh/agentpcap.svg)](https://github.com/shsingh/agentpcap/graphs/commit-activity) [![GitHub Release](https://img.shields.io/github/v/release/shsingh/agentpcap.svg?include_prereleases)](https://github.com/shsingh/agentpcap/releases)

[![agentpcap pre-commit.ci status](https://results.pre-commit.ci/badge/github/shsingh/agentpcap/main.svg)](https://results.pre-commit.ci/latest/github/shsingh/agentpcap/main) [![OpenSSF Scorecard](https://img.shields.io/ossf-scorecard/github.com/shsingh/agentpcap.svg?label=OpenSSF%20Scorecard&style=flat)](https://scorecard.dev/viewer/?uri=github.com/shsingh/agentpcap) [![OpenSSF Best Practices](https://www.bestpractices.dev/projects/16971/badge.svg)](https://www.bestpractices.dev/projects/16971) [![SLSA Build Level 2](https://img.shields.io/badge/SLSA-Build%20Level%202-3D577A.svg)](https://github.com/shsingh/agentpcap/attestations)

A read-only, protocol-aware tap for agent tool calls. It observes the
socket and pipe boundaries of the Model Context Protocol (MCP) and
agent-to-agent (A2A) traffic on a host, reassembles sessions, and
appends every flow to a lossless, per-host ledger. One static Rust
binary. No agent-side library, no routing change, no gateway in the
path.

## Status

The `2026.01` general-availability gate ships.
All six measurements ran against the published figures.
M001 recall `1.0`. M002 overhead `2.391%` CPU sits against the 3%
figure. M003's matrix answers four covered transports with zero gaps.
The QUIC opaque-flow face rides
[PR #164](https://github.com/shsingh/agentpcap/pull/164).
M006 handoff reads `≈0.02–0.04 s` against the 2-second budget.
[The gate report](releases/2026.01.md) carries the receipts.
Early development,
specification-first. The specification
([agentpcap — Product Specification](https://github.com/shsingh/agentpcap/blob/main/docs/spec.md#agentpcap--product-specification)) is in force and renders in CI. The
reference implementation builds to it in Rust (eBPF via
[aya](https://github.com/aya-rs/aya)).

## Measured budgets

The six [Spec §13 — Evaluation hooks](https://github.com/shsingh/agentpcap/blob/main/docs/spec.md#13-evaluation-hooks)
measurements post as the budgets [ADR-0002](docs/adr/0002-release-gates.md)
binds. Every number links its receipt from the
[`2026.01` gate](releases/2026.01.md).

| Measurement | Budget | Observed | Receipt |
|---|---|---|---|
| M001 shadow-discovery recall | recall `1.0` | `1.0` — known 3/3, shadow 2/2; the header baseline answers `0` | [PR #110](https://github.com/shsingh/agentpcap/pull/110) merged `8fa8f71`, transcripts on [issue #26](https://github.com/shsingh/agentpcap/issues/26) |
| M002 tap overhead | CPU `≤ 3.0%` | CPU `2.391%`, wall `−0.31%` | the GA walk at `98b1db7` in [the gate report](releases/2026.01.md); transcripts on [issue #25](https://github.com/shsingh/agentpcap/issues/25) |
| M003 transport coverage | 4 transports · `0` gaps | stdio · TLS · SSE · a2a, four real exchanges | [PR #90](https://github.com/shsingh/agentpcap/pull/90) merged `7c3abc9`; [PR #114](https://github.com/shsingh/agentpcap/pull/114) merged `e87fec7`; [PR #117](https://github.com/shsingh/agentpcap/pull/117) |
| M004 ledger fidelity | exact match | kind-, name- and fingerprint-exact | [PR #91](https://github.com/shsingh/agentpcap/pull/91) merged `044cc2c`; [PR #87](https://github.com/shsingh/agentpcap/pull/87) merged `ba7e2e8` |
| M005 triage precision | precision `1.0` · FP `0.0` | `1.0` / `0.0` | [PR #94](https://github.com/shsingh/agentpcap/pull/94) |
| M006 gate-handoff latency | latency `≤ 2.0 s` | `0.02–0.04 s` | [PR #97](https://github.com/shsingh/agentpcap/pull/97) |

All six hold at the `2026.01` (GA) cut. Every number measures the release
binary per
[ADR-0002](docs/adr/0002-release-gates.md). Each release cut re-runs the gate and the
release notes carry the fresh table. A release holds every budget, or the notes name
the one that missed.

## Contents

- [Why agentpcap exists](#why-agentpcap-exists)
- [How it differs](#how-it-differs)
- [What it does](#what-it-does)
- [Quick examples](#quick-examples)
- [Specification](#specification)
- [Companion artifacts](#companion-artifacts)
- [Deployment](#deployment)
- [Evaluation and roadmap](#evaluation-and-roadmap)
- [Contributing](#contributing)
- [Licence](#licence)

## Why agentpcap exists

Agent fleets reach their tools through MCP, and each tool call is a
network event: a JSON-RPC message carrying a tool name and arguments to
an endpoint the change process did not ticket. The enterprise has
decades of instrumentation for the wire — taps, flow collectors, IDS —
and none of it names this traffic class. Three structural blind spots
stay open in every survey lane:

1. **The path problem.** In-path gateways govern what routes through
   them. The fleet that most needs governing is the one that bypasses
   them — local tools, off-network traffic, unsupported clients.
2. **The decryption problem.** Network detection wants the encrypted
   payload; without TLS termination on the inspection path, a tool call
   is unattributable metadata.
3. **The stdio problem.** The largest MCP transport never touches a
   network: the client launches the server as a subprocess and speaks
   JSON-RPC over pipes. No network-side product can see it, ever.

agentpcap closes all three with one out-of-path instrument and a per-host
append-only ledger built for capability-drift review.

## How it differs

The project sits beside established tooling; it does not replace any of
it. Each row names a real system, what it covers today, its structural
limit, and the answer agentpcap gives for that limit.

| Solution | What it covers | Structural limit | agentpcap's answer |
|---|---|---|---|
| [agentgateway](https://agentgateway.dev) (Linux Foundation) — Rust proxy for MCP and A2A | protocol-aware routing and policy for routed traffic; `tools/list` and `tools/call` tracing | in-path by configuration: traffic that does not traverse it is invisible | the tap sees the bypass flows; agentgateway's exports feed the same ledger ([Spec §11 — Coexistence and flow deduplication](https://github.com/shsingh/agentpcap/blob/main/docs/spec.md#11-coexistence-and-flow-deduplication)) |
| In-path enterprise gateways (Netskope Agentic Broker, Palo Alto AI Gateway class) | MCP visibility, catalogs, enforcement at the Zero Trust exchange | same in-path boundary; coverage ends where routing ends | out-of-path capture on the host; the bypass class is the named target |
| [Microsoft Global Secure Access MCP logging](https://learn.microsoft.com/en-us/entra/global-secure-access/how-to-view-model-context-protocol-logging) | deep-packet-inspection MCP identification with session records | requires TLS inspection on the network path; local stdio servers invisible (no network footprint) | plaintext captured at the host TLS boundary (attributed by default); the pipe collector observes stdio directly |
| [Cloudflare Gateway MCP detection](https://blog.cloudflare.com/mcp-security-updates) (`is_mcp` selector) | header-heuristic classification (`MCP-Protocol-Version` positive signal); requires decryption on the path | absence of the header proves nothing; legacy and early-session traffic escape; decryption required | classification from protocol semantics in the reassembler; the header is recorded evidence, never the gate |
| [AgentSight](https://github.com/eunomia-bpf/agentsight) — eBPF observability at the system boundary | uprobes on TLS libraries, process lineage, under-3% overhead | scoped to known agent processes and the single host; no MCP/A2A session semantics; no ledger | cgroup-filtered capture plus full session reassembly; the ledger is the product, not a dashboard |
| [Pixie](https://docs.px.dev/about-pixie/pixie-ebpf) / [Cilium Hubble](https://github.com/cilium/hubble) | generic eBPF L7 visibility: HTTP, DNS, databases, Kafka | fixed protocol table with no MCP row; a tool call is another HTTP transaction | protocol semantics as a first-class layer over the same proven capture mechanics |
| [AgentSniff](https://docs.agentsniff.org/detectors) — active prober | active MCP probing by protocol version; TLS fingerprint hints | point-in-time probing, not continuous observation | the passive ledger carries the unidentified stream; probing joins as triage follow-up |
| [MCP Scanner](https://mcpscanner.cloud) / [Microsoft MCP Scan CLI](https://microsoft.github.io/agent-governance-toolkit/tutorials/27-mcp-scan-cli) | scan-time checks: tool poisoning, rug-pull fingerprints, schema abuse | answers "what did we know at scan time", never "what crossed the wire at 14:02" | capability fingerprints in the ledger give the drift question at drift time |
| Metadata-research tooling (classification from packet timing and graph shape) | workflow inference from encrypted traffic | academic prototypes; no operator instrument | the unidentified-flow pass is a CLI surface and a policy stream, not a paper |

The one-line difference: every system above answers the question it was
built for. agentpcap is the instrument for the flows all of them leave
open, and it produces the one artefact none of them produce — the
append-only, per-host record of who called what, with which
capabilities, when.

## What it does

- **tap points** — three collectors, one event model, all read-only: an
  eBPF socket collector filtered by cgroup and process lineage, a
  TLS-boundary collector (uprobes; attributed mode only), and a pipe
  collector for the stdio transport; the layers and the transports
  ride [Spec §3 — Architecture](https://github.com/shsingh/agentpcap/blob/main/docs/spec.md#3-architecture) and [Spec §5 — Collectors and transport coverage](https://github.com/shsingh/agentpcap/blob/main/docs/spec.md#5-collectors-and-transport-coverage).
- **protocol reassembly** — MCP initialization, tool discovery, tool
  invocation and server-initiated messages as session events; A2A task
  handoffs; anything agent-shaped but unattributed becomes a
  first-class unidentified-flow event with probing leads; the verdict
  decision rides [Spec §6 — Classification](https://github.com/shsingh/agentpcap/blob/main/docs/spec.md#6-classification).
- **the flow ledger** — JSON Lines, append-only, hash-chained (`prev`
  field), access-logged. Tool messages ride the record: method,
  arguments and result. Retention and redaction are operator settings;
  rotation preserves the prefix; no index is built; the chain, the
  rotation and the access-log faces ride [Spec §7 — The flow ledger](https://github.com/shsingh/agentpcap/blob/main/docs/spec.md#7-the-flow-ledger)
  and the record face rides [Spec §4 — Event record schema](https://github.com/shsingh/agentpcap/blob/main/docs/spec.md#4-event-record-schema).
- **gate handoff** — the event stream feeds a criteria gate; policy is
  the operator's own declared criteria, verified on the stream; the
  criteria surface rides [Spec §12 — Gate handoff](https://github.com/shsingh/agentpcap/blob/main/docs/spec.md#12-gate-handoff).

## Quick examples

The commands below are the specified interface; the binary builds to
them ([Spec §4 — Event record schema](https://github.com/shsingh/agentpcap/blob/main/docs/spec.md#4-event-record-schema) to [Spec §10 — Deployment](https://github.com/shsingh/agentpcap/blob/main/docs/spec.md#10-deployment)).

```bash
# the ingest face: append JSON Lines events from stdin
agentpcap record --ledger /var/lib/agentpcap/ledger.jsonl

# the default service face: collectors running, ledger appending
agentpcap tap --ledger /var/lib/agentpcap/ledger.jsonl --duration 0

# who called what, with which capabilities, when
agentpcap report --ledger /var/lib/agentpcap/ledger.jsonl | jq 'select(.verdict=="mcp")'

# capability drift between two review points: new, changed, removed tools
agentpcap diff --before monday.jsonl --after friday.jsonl

# the event stream to the policy gate or the estate collector
agentpcap export --ledger /var/lib/agentpcap/ledger.jsonl --follow

# does the ledger's hash chain still hold? the count, or the failure face
agentpcap verify --ledger /var/lib/agentpcap/ledger.jsonl
```

## Specification

The canonical specification is [agentpcap — Product Specification](https://github.com/shsingh/agentpcap/blob/main/docs/spec.md#agentpcap--product-specification). Every
issue links the sections it implements through the heading anchors. It
renders to text, HTML and PDF artifacts in CI.


## Companion artifacts

| Artifact | Source |
|---|---|
| Research note (the survey behind the design) | [`docs/agentpcap-paper.md`](docs/agentpcap-paper.md) — rendered PDF on [the site](https://agentpcap.kalatopi.sh/) |
| Source ledger (every citation, grouped) | [`docs/references.md`](docs/references.md) |
| Foundational decisions | [`docs/adr/0001-foundational-decisions.md`](docs/adr/0001-foundational-decisions.md) — index at [`docs/adr/0000-architecture-decision-records.md`](docs/adr/0000-architecture-decision-records.md) |
| Release gates | [`docs/adr/0002-release-gates.md`](docs/adr/0002-release-gates.md) |
| Build board | [agentpcap — Roadmap & Build Board](https://github.com/users/shsingh/projects/7) — one card per build item, grouped by gate |
| Roadmap (the gates as issues) | [`/roadmap.html`](https://agentpcap.kalatopi.sh/roadmap.html) on the site |

## Deployment

Two placement modes, one binary, one event schema; capture is
Linux-only, review runs anywhere. The mode and placement faces ride
[Spec §8 — Modes](https://github.com/shsingh/agentpcap/blob/main/docs/spec.md#8-modes) and [Spec §10 — Deployment](https://github.com/shsingh/agentpcap/blob/main/docs/spec.md#10-deployment).

- **Host-native:** the binary as a service under systemd or launchd,
  BPF and performance-monitoring capabilities plus ledger write access,
  documented per build. Non-root with ambient capabilities where the
  platform allows.
- **Cluster-native:** the same binary per node as a Kubernetes
  DaemonSet; node-scoped visibility of the node's agent pods; node
  ledger in the same format; cluster review aggregates node ledgers.

The instrument never intercepts, terminates or modifies traffic:
capture loss degrades the ledger, the path is never affected.

## Architectural decision records

The decisions live in `docs/adr/`, numbered and immutable:
[ADR-0003](docs/adr/0003-wire-sample-layout.md) fixes the 272-byte wire
sample, [ADR-0005](docs/adr/0005-wire-sample-layout-v3-socket-class.md)
splits the socket class onto its own ring,
[ADR-0009](docs/adr/0009-wire-sample-layout-v4-comm.md) moves the
writer's comm onto the wire,
[ADR-0011](docs/adr/0011-in-probe-fd-resolution.md) resolves the fd in
the kernel walk, [ADR-0012](docs/adr/0012-in-probe-lineage-stamp.md)
stamps the parent lineage in-wire, and
[ADR-0013](docs/adr/0013-ring-consumer-boundary.md) makes the tap own
the ring consumer's boundary. The index carries the full list.

## Evaluation and roadmap

The evaluation plan defines six measurements that gate the build:
shadow-discovery recall, tap overhead (against the sub-3% published
figure), transport-coverage matrix, ledger fidelity on capability
drift, unidentified-flow triage precision, and gate-handoff latency.
The harness runs in Python under `eval/` and consumes only the CLI and
export surfaces. Current phase: the `2026.01` general-availability gate
shipped ([the gate report](releases/2026.01.md)).
The named riders stay on their issues.
- The darwin/launchd build gate and the `--cgroup` bare-metal face ride
  [#157](https://github.com/shsingh/agentpcap/issues/157).
- The server-socket-mapping family rides
  [#161](https://github.com/shsingh/agentpcap/issues/161).
The next release train is `2026.02`.

## Contributing

- [`CONTRIBUTING.md`](CONTRIBUTING.md) — the working agreement
  (Conventional Commits, signed commits, one logical change per PR).
- [`SECURITY.md`](SECURITY.md) — vulnerability reporting
  ([private advisory](https://github.com/shsingh/agentpcap/security/advisories/new)).
- [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md).
- Architecture decisions live in [`docs/adr/`](docs/adr/0000-architecture-decision-records.md);
  ADR-0001 records the read-only invariant, the attributed default, the
  Rust choice and the licence posture.

**Engineering standard — harness before capability:** every behavioural
change goes in as a RED→GREEN pair. The failing test exists and runs
first. The PR records the RED output verbatim. See
[CONTRIBUTING.md](CONTRIBUTING.md).

Tap only estates you own or are authorised to observe.

## Licence

[MIT](LICENSE). Third-party sources keep their own terms and are
inventoried in [NOTICE.md](NOTICE.md).
