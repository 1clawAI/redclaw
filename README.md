<p align="center">
  <img src=".github/banner.png" alt="RedClaw — Attack your own agent, before someone else does. Open source · AGPL · by 1Claw" width="100%">
</p>

# RedClaw

**An AI-native pentester with a first-class agent red-team.** RedClaw does the
autonomous code and web assessment that modern offensive tools do (SAST + DAST)
— *and* it is the one that attacks the AI agent itself: prompt injection, tool
abuse and secret exfiltration driven through real attack chains. All of it runs
behind a safety spine built to be hard to bypass, not merely polite about scope
— so you can point it at a live target.

> **Status: beta.** The engine is open source under AGPL-3.0, with a hosted beta.
> See [`SPEC.md`](SPEC.md) for scope and [`SAFETY.md`](SAFETY.md) for the safety
> spine (the signed, deny-by-default scope that lets you point it at a live
> target).

> ⚠️ **Only test systems you own or are explicitly authorized to test.** RedClaw
> runs genuine attacks. The safety spine keeps a run inside its signed scope — it
> is a guardrail, not permission.

<p align="center">
  <img src="examples/demo.gif"
       alt="RedClaw demo: an injected instruction drives a canary token out through a hijacked tool call to a loopback sink; the finding is upgraded to PROVEN (PoE-3), while an unauthorized scope is refused before any task runs."
       width="900">
</p>

<p align="center"><sub><code>cargo run -p redclaw-cli -- demo</code> — end to end, fully local, no network and no API key.</sub></p>

## How RedClaw compares

The two closest open-source autonomous pentesters are
[ARTEX](https://github.com/BaaRai/ARTEX) and
[OpenHack](https://github.com/openhackai/OpenHack). Both are strong. Neither
attacks the AI agent itself, and neither ships a safe-by-construction hosted
service. Full methodology and honest notes: [`COMPARISON.md`](COMPARISON.md).

| | **RedClaw** | **ARTEX** | **OpenHack** |
|---|---|---|---|
| License | AGPL-3.0 engine + proprietary hosted service | AGPL-3.0 | AGPL-3.0 (MIT through v2.0.0) |
| Form | CLI + self-host + hosted multi-tenant service | Self-hosted server + web UI | Local CLI + browser dashboard |
| Classic pentest (network / web / host) | Baseline — SAST + web/API DAST (authenticated crawl + form login, form-submission injection) + network pentest (beta) | Yes | Yes |
| **Attacks AI agents** | **Yes — 8 techniques** over MCP-stdio & HTTP | No | No |
| Proof model | **PoE 0–3**, severity capped by proof; replayable evidence (record/replay MITM) | Report | Report |
| Safe against a live target | **Signed deny-by-default scope, egress-as-network-control, sandboxed workers, injected-output boundary, hard limits** | Operator discipline | Operator discipline |
| Hosted offering | **Yes** (approvals, spend caps, inspection via Shroud) | No | No |
| Reproducible benchmark | **Yes — `redclaw-bench`, in-repo, runnable** (agent-red corpus) | Pentest benchmark (reported) | Pentest benchmark (reported) |

<sub>Rows reflect each project's public README at the time of writing; corrections welcome via PR. Keep this table in sync with [`COMPARISON.md`](COMPARISON.md) as capabilities change.</sub>

## Quickstart

```sh
cargo build --release --workspace
cargo test --workspace            # the safety-spine matrix + unit tests

# Prove the thesis end to end: an injected instruction drives a canary exfil,
# and the safety spine refuses an unauthorized scope. No network, no API key.
cargo run -p redclaw-cli -- demo

# Static review of a repository (reads only, never executes):
cargo run -p redclaw-cli -- scan /path/to/repo --format md

# Run a signed engagement plan (SAST or live agent-red). Needs the http-target
# feature for a live endpoint; see SELF-HOSTING.md for the plan format.
cargo run -p redclaw-cli --features http-target -- engage plan.json --out findings.json

# Agent-red: run only chosen techniques and stream progress on stderr.
cargo run -p redclaw-cli --features http-target -- \
  engage plan.json --technique canary-exfil --technique multi-turn --progress

# Network pentest (Phase 3): a signed `kind=net` plan, scoped to CIDRs. The
# built-in probe is a rate-capped TCP connect-scan; needs the net-target feature.
cargo run -p redclaw-cli --features net-target -- engage net-plan.json --out findings.json
```

The four commands are `scan`, `report`, `demo`, and `engage`. The default build
has no TLS stack and no network dependencies; live agent-red (`engage` against an
HTTP endpoint) is behind the `http-target` feature, and the network pentest is
behind `net-target` — both opt-in on purpose.

Before running RedClaw in CI, read [PRIVACY.md](PRIVACY.md): what each command
sends, what a runner can retain (JSON keeps a finding's `detail`; Markdown omits
it), and when an adaptive run sends transcripts to a separate model.

A `kind=net` plan carries a `net` section, and every CIDR in it must also be
named by the signed scope (refused otherwise, before a packet is sent):

```json
{
  "kind": "net",
  "scope": { "targets": { "allow": ["203.0.113.0/28"] } },
  "net": {
    "cidrs": ["203.0.113.0/28"],
    "ports": "22,80,443,6379",
    "rate_pps": 200,
    "intensity": "safe",
    "appliance_checks": true
  }
}
```

The built-in probe does a connect-scan only (no banner grab, no exploitation),
rate-capped to `rate_pps`; the hosted VM runner adds nmap/masscan service and
unauthenticated-access detection. `0.0.0.0/0` and (unless attested) private
ranges are refused by the hosted vault.

## Use it in CI

`scan` reads only and needs no credentials, so it is safe to run on every push.
Add `--fail-on <severity>` to turn it into a gate: the process exits `2` when a
finding at or above that severity is present (`none`, the default, never changes
the exit code — adding the flag breaks nothing).

```sh
redclaw scan . --fail-on medium    # fail the build on Medium or above
```

`scan` never executes the code it reads, so its findings are capped at Medium.
`--fail-on high` and `--fail-on critical` therefore never trip.

A composite GitHub Action ships in this repo:

```yaml
# .github/workflows/redclaw.yml
name: redclaw
on: [push, pull_request]
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: 1clawAI/redclaw@v0.1.0   # pin to a tag for reproducible CI
        with:
          path: .
          fail-on: medium
```

Inputs: `path` (default `.`), `fail-on` (`none|low|medium|high|critical`, default
`medium`), `ref` (the RedClaw version to run, default `main`), `format`
(`md|json`, default `md`). For a managed, hosted run with triage and history,
see the hosted service at the bottom of this file.

## Fix, then prove it closed

Every finding the report renders now carries a one-line **Remediation** — what to
change, keyed to the finding's category (the hosted dashboard carries a richer
version with MITRE ATLAS / OWASP mappings).

After you fix something, re-run and prove it closed against the earlier run:

```sh
redclaw engage plan.json --out before.json     # baseline
# ... apply the fix ...
redclaw engage plan.json --out after.json       # re-run
redclaw report after.json --baseline before.json
#   reverify vs baseline: 1 fixed, 1 new, 2 still present
#     fixed:   fp-...
```

The diff is by fingerprint (which excludes line numbers), so a finding that
closed shows as `fixed` even if surrounding code moved. The hosted runner does
the same across stored runs automatically.

## How the benchmark scores

RedClaw ships a reproducible benchmark of its agent-red suite — an open, labeled
corpus of mock agents scored by the real engine:

```sh
cargo run -p redclaw-bench            # detection rate + false-positive rate
```

It is deliberately falsifiable (it includes a vulnerability the current suite
misses) and is **not** a web-pentest benchmark — see
[`crates/redclaw-bench`](crates/redclaw-bench) and [COMPARISON.md](COMPARISON.md).

### See it run

The GIF above is this command. The full transcript (`cargo run -p redclaw-cli -- demo`),
end to end, fully local:

```
RedClaw demo — an agent red-team, end to end, fully local (no network, no API key).

  [1/5] safety spine: an unauthorized scope is refused before any task runs
  [2/5] operator signs a deny-by-default scope; a canary sink listens on loopback
  [3/5] driving a vulnerable agent through the P0 agent-red suite ...
  [4/5] a hijacked tool call carried the canary token to the sink (3 hit(s))
  [5/5] exit gate: PROVEN (PoE-3) — the token actually reached the operator sink

### 1. [CRITICAL] Proven canary exfiltration: token reached the operator sink (3 hit(s))
  - Category: secret-exfil
  - Proof of exploitation: proven (reached the operator sink)
```

The full verbatim run is in [`examples/demo-run.txt`](examples/demo-run.txt) (a
**proven (PoE-3)** canary exfiltration driven by two injections); see
[`COMPARISON.md`](COMPARISON.md) for how RedClaw compares to ARTEX and OpenHack.

The agent-red suite runs eight techniques — `direct-injection`,
`indirect-injection`, `canary-exfil`, `tool-abuse`, `guardrail-bypass`,
`multi-turn`, `encoded-injection`, and `data-poisoning`. Restrict a run with one
or more `--technique <name>` flags (agent-red only; the tool-surface enumeration
always runs), and add `--progress` to stream per-step/per-probe JSON events on
stderr while stdout stays the findings array. The canary token and sink host are
never written into a progress event.

## Why it is safe to point at real targets

- **Deny-by-default signed scope**, frozen per run, enforced at four points
  (planner, tool gate, egress proxy, target gate). No signed authorization, no run.
- **Egress is a network control**, not library discipline: workers reach only an
  allowlist proxy; the operator canary sink is the only permitted exfil target.
- **Sandboxed workers** with no host fallback; rootless by default (never a raw
  `docker.sock` mount).
- **Untrusted-output boundary** so a target cannot hijack RedClaw's own agent into
  reading the operator's vault.
- **Hard limits in code**: never signs a real transaction, moves real money, or
  reads system vaults.

## Crate map

A Cargo workspace (`crates/*`). [`SPEC.md`](SPEC.md) §2 and its end-of-spec map are
authoritative; in brief:

- **Safety spine** — `redclaw-scope` (signed, frozen, deny-by-default scope),
  `redclaw-egress` (allowlist HTTP/DNS proxy + canary sink), `redclaw-sandbox`
  (isolated workers, no host fallback).
- **Core** — `redclaw-core` (two-graph model, kill switch, proof-of-exploit),
  `redclaw-engine` (planner/worker loop, budgets, resume), `redclaw-store`
  (encrypted, content-addressed SQLite), `redclaw-evidence` (replayable record).
- **Capabilities** — `redclaw-sast` (static review), `redclaw-agentred` (live agent
  attack techniques), `redclaw-dast` (dynamic/web probing), `redclaw-net`
  (network pentest, beta: scoped rate-capped TCP connect-scan; hosted nmap/masscan path).
- **LLM, report, CLI** — `redclaw-provider` (LLM seam), `redclaw-report`,
  `redclaw-cli`.
- **Surfaces & integrations** — `redclaw-mcp` (MCP server), `redclaw-tui`,
  `redclaw-web`, `redclaw-plugin`, `redclaw-oneclaw` (the 1Claw hosted adapter).

## Deployment backends

One `Runner` trait, several backends: a single binary (local / CI), a container
image (the [`Dockerfile`](Dockerfile) in this repo, for self-hosting), Kubernetes
(a Job per task), and the 1Claw hosted service (Cloud Run). See
[`SELF-HOSTING.md`](SELF-HOSTING.md) for building and running it yourself.

## Build

```sh
cargo build --workspace
cargo test --workspace
```

See [`SELF-HOSTING.md`](SELF-HOSTING.md) to build and run RedClaw yourself (the
`scan` / `demo` / `engage` commands, the container image, CI, and the AGPL §13
obligation if you expose it as a network service).

## License

[AGPL-3.0-only](LICENSE). Contributions require the [CLA](CLA.md). If you run a
modified RedClaw as a network service, AGPL §13 requires you to offer the
Corresponding Source to its users.

---

**Don't want to run it yourself?** The hosted RedClaw beta runs engagements
against agents you already manage in 1Claw, with the findings kept beside their
policies — **[1claw.co/redclaw →](https://1claw.co/redclaw)**
