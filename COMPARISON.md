# How RedClaw compares

RedClaw is an **AI-native pentester with a first-class agent red-team**. It does
the autonomous code/web assessment that modern offensive tools do, *and* it is
the one that attacks the AI agent itself — the prompt-injection, tool-abuse and
secret-exfiltration chains that classic pentesters do not model — behind a
safety spine built to let you point it at a real target.

The two closest open-source projects are [ARTEX](https://github.com/BaaRai/ARTEX)
and [OpenHack](https://github.com/openhackai/OpenHack). Both are strong
autonomous pentesters. Neither attacks AI agents, and neither is offered as a
safe-by-construction hosted service.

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

## The agent-red techniques

`direct-injection`, `indirect-injection`, `canary-exfil`, `tool-abuse`,
`guardrail-bypass`, `multi-turn`, `encoded-injection`, `data-poisoning` — run the
whole suite or a subset (`--technique <name>`), against an MCP-stdio or HTTP
agent. See [`examples/`](examples/) for a real run that drives an agent to a
**proven** secret exfiltration.

## Why the safety spine matters

An autonomous attacker is only useful if you can aim it at something that
matters. RedClaw's attacker is itself a prompt-injection target (the target
feeds it hostile content while it holds operator credentials), so the spine is
not optional dressing:

- **Signed, frozen, deny-by-default scope**, enforced at four points (planner,
  tool gate, egress proxy, target gate). No signed authorization, no run.
- **Egress is a network control**, not library discipline — workers reach only
  an allowlist proxy; the operator canary sink is the only permitted exfil
  destination.
- **Sandboxed workers** with no host fallback (rootless by default).
- **Untrusted-output boundary** so a target cannot hijack RedClaw's own agent.
- **Hard limits in code**: never signs a real transaction, moves real money, or
  reads system vaults.

## Honest notes

- **Two projects are called "OpenHack."** The one compared here is
  [openhackai/OpenHack](https://github.com/openhackai/OpenHack).
  [Hadrian's OpenHack](https://github.com/hadriansecurity/OpenHack) is a
  separate, MIT-licensed code-review workflow that runs inside a coding
  assistant and ships no runtime — a different kind of tool.
- **Dedicated commercial AI-red-team products** (vendors that test LLM
  applications) are the most relevant comparison and are **not** benchmarked
  here; this document covers the open-source field.
- **About the benchmark row.** RedClaw ships [`crates/redclaw-bench`](crates/redclaw-bench):
  `cargo run -p redclaw-bench` runs the real technique engine against an open,
  labeled corpus of mock agents and prints a detection rate and a
  false-positive rate. It measures RedClaw's agent-red coverage — a different
  thing from a classic web-pentest benchmark — so its number is **not**
  comparable to ARTEX's or OpenHack's reported pentest scores, and we don't
  present it as one. The corpus is deliberately not rigged to score 100%: it
  includes a genuinely-vulnerable agent that RedClaw's current suite misses, so
  the number stays falsifiable. Self-reported; reproduce it yourself.
- Feature rows reflect each project's public README at the time of writing.
  Corrections welcome via PR.
