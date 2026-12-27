# RedClaw

**An AI-native pentester with a first-class agent red-team.** RedClaw does the
autonomous code and web assessment that modern offensive tools do (SAST + DAST)
— *and* it is the one that attacks the AI agent itself: prompt injection, tool
abuse and secret exfiltration driven through real attack chains. All of it runs
behind a safety spine built to be hard to bypass, not merely polite about scope
— so you can point it at a live target.

> **Status: beta / pre-release.** See [`SPEC.md`](SPEC.md). External availability
> is gated on counsel sign-off of the AGPL + hosted posture, a green safety-spine
> test matrix, and the end-to-end canary exfil demo.

> ⚠️ **Only test systems you own or are explicitly authorized to test.** RedClaw
> runs genuine attacks. The safety spine keeps a run inside its signed scope — it
> is a guardrail, not permission.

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
```

The four commands are `scan`, `report`, `demo`, and `engage`. The default build
has no TLS stack and no network dependencies; live agent-red (`engage` against an
HTTP endpoint) is behind the `http-target` feature on purpose.

See [`examples/`](examples/) for the verbatim output of `demo` — a **proven
(PoE-3)** canary exfiltration with two injections — and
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
  attack techniques), `redclaw-dast` (dynamic/web probing).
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
