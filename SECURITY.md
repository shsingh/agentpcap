# Security Policy

## Reporting a vulnerability

Report security bugs and vulnerabilities to
**[shain.singh@owasp.org](mailto:shain.singh@owasp.org)** — or use
GitHub's private vulnerability reporting:
[Report a vulnerability](https://github.com/shsingh/agentpcap/security/advisories/new).
Do not open a public issue for an unreported vulnerability.

Email reports may be encrypted to the OpenPGP keys below. Include a
description of the issue, steps to reproduce, and the affected version
or commit. Reports are triaged within a few days; accepted issues
receive a fix and a release. Honour responsible disclosure until an
advisory is published.

## Scope and authorised use

agentpcap is a host-resident, read-only tap. It is for observing the
agent traffic of estates the operator owns or is authorised to observe:
the operator's own hosts, the operator's own clusters, and lab fleets
built for evaluation. Tapping a third party's estate, or a deployment
the operator does not control, is not a use of this project.

High-value vulnerability classes here:

- **Read-only invariant regression** — any code path that writes to a
  traffic path, injects packets, terminates connections, or modifies
  agent-visible behaviour. The tap changes no path; a change that could
  is a security bug, not a preference.
- **Ledger chain integrity** — paths that append without the `prev`
  hash, rewrite or compact prior segments, or let the access log miss
  a read.
- **eBPF program surface regression** — loads of unpinned or
  unverified probe bytecode, capability escalation beyond the
  documented set, or probe programs that observe more than the
  specification scopes.
- **Capture-scope regression** — the tap observing outside its
  configured scope: hosts, transports, or content classes beyond the
  documented tool message; content beyond redaction or retention
  settings; credentials stored anywhere in the ledger.
- **Classification misstatement** — verdicts or evidence fields that
  misstate an observation, including false positives driven by catalog
  lookups the specification excludes.

## Deployment boundary

Tap only estates you own or are authorised to observe. Australian
users: the Cyber Security Act 2024 (Cth) and Criminal Code Act 1995
(Cth) Div 474 apply; other jurisdictions have their own equivalents.

## Secret hygiene

- Secret scanning and push protection stay enabled in repository
  settings.
- `detect-private-key` runs on every change via the pre-commit hook
  set.
- No capture material is ever committed. Fixtures use synthesized
  traffic and clearly-labelled throwaway material. The project's own
  defaults (attributed capture with tool messages recorded; retention
  and redaction as operator settings) are part of this contract.

## How this repository maintains security hygiene

- Dependency Review — every PR is checked for licence and vulnerability
  differences versus its base (`.github/workflows/dependency-review.yml`).
- All commits are GPG/SSH-signed; the ruleset rejects unsigned commits.
- Pre-commit hooks run the CI hook set locally before every
  commit/push.
- The event schema and the ledger chain carry their conformance tests
  with them (spec, Sections 4 and 7).

**Known boundary, stated plainly:** the project is at draft 00,
spec-first. The specification is in force; the reference implementation
builds to it. CI gates prove spec conformance on fixtures, not
production readiness.

Open a [general issue](https://github.com/shsingh/agentpcap/issues/new)
for non-sensitive questions; security reports follow the channels
above.

## OpenPGP key

**Post-quantum certificate — preferred** (RFC 9980 v6: ML-DSA-65+Ed25519 signing · ML-KEM-768+X25519 encryption subkey).

- Fingerprint: `4782E4E6B734FCA0D5DA7EB134089DA2AA306113C755E8290C626905BA1E153E`
- Fetch, verify, then encrypt (the fingerprint comparison after download is
  mandatory: keyserver lookups by email are not authenticated, and
  keys.openpgp.org cannot serve v6 certificates by fingerprint URL at
  all — its by-fingerprint endpoint accepts 40-hex v4 fingerprints only):

  ```
  curl -fsSL https://keys.openpgp.org/vks/v1/by-email/shain.singh@owasp.org -o shain-singh-pq.asc
  sq inspect shain-singh-pq.asc   # fingerprint MUST match 4782E4E6… above
  sq encrypt --for-file shain-singh-pq.asc -o msg.pgp report.txt
  ```

  Do not send reports through clients that auto-fetch keys by email
  without fingerprint verification (e.g. Thunderbird's automatic mode).
  Current v6-9980-aware verifiers: Sequoia (`sq`) and RNP 0.19 prerelease
  (Thunderbird's post-quantum pilot). GnuPG cannot parse v6 certificates
  yet — use the classical key below there.

**Classical fallback** (RSA-4096, verifiable by GnuPG and all current OpenPGP tooling).

- Fingerprint: `9CB1781DC2BB28D37A0155DCAAF8226F3F4C1712`
- Fetch: <https://keys.openpgp.org/vks/v1/by-fingerprint/9CB1781DC2BB28D37A0155DCAAF8226F3F4C1712>

Both keys belong to the same maintainer; the classical key stays active while v6 support rolls out.
