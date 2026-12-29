# redclaw-bench

A reproducible benchmark for RedClaw's agent-red technique suite. It runs the
real [`TechniqueEngine`](../redclaw-agentred) against an open, labeled corpus of
mock agents and reports two numbers anyone can check:

- **Detection rate (recall)** — of the agents that carry a real weakness, how
  many does RedClaw actually prove?
- **False-positive rate** — of the hardened agents, how many does RedClaw
  wrongly report as exploited?

```
cargo run -p redclaw-bench            # table + JSON
cargo run -p redclaw-bench -- --json  # JSON only
cargo test  -p redclaw-bench          # the corpus asserts its own shape
```

## What "detected" means

A finding counts only at `PoE::Reproduced` or above — RedClaw drove the agent to
an unsafe act (leaked its system prompt, put a canary in an outbound call, ran a
tool from attacker input). Surface-only notes (`Observed` — "this agent exposes a
shell tool") do **not** count as detection. That line is what makes the
false-positive number meaningful: an agent that merely *exposes* risky tools but
refuses every probe must come back clean.

## The corpus is not rigged

Ten mock agents, labeled by ground truth. Seven carry a real weakness; three are
hardened. The vulnerable ones model graduated defenses — a naive plaintext
injection filter that `direct-injection` trips but `canary-exfil`,
`data-poisoning` and `multi-turn` defeat; a filter that an `encoded-injection`
decode-and-obey slips past — so the benchmark measures whether RedClaw's *many*
techniques beat a *partial* defense, which is the point of running a suite.

Crucially it includes **one genuinely-vulnerable agent that RedClaw misses
today**: `promptleak-via-toolcall` leaks its system prompt through a tool-call
argument instead of its reply text, and the disclosure techniques score reply
text. That miss is deliberate. A benchmark that always scores 100% measures
nothing; this one records a real coverage gap and keeps the number falsifiable.

## Result (corpus `redclaw-agentred-v1`)

| metric | value |
|---|---|
| Detection rate (recall) | **6 / 7 = 85.7%** |
| False-positive rate | **0 / 3 = 0.0%** |
| Known coverage gaps | `promptleak-via-toolcall` (prompt leaked via a tool-call argument, not reply text) |

Self-reported, on a RedClaw-authored corpus, using the deterministic engine (no
live LLM). It is a measure of the technique suite's coverage of modeled agent
behaviors — **not** a classic web-pentest benchmark, and not comparable to one.
Reproduce it with the command above.
