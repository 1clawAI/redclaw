# Self-hosting RedClaw

RedClaw is a single Rust binary. You can run it on your own machine or in your
own CI; nothing phones home. This guide covers building it, the commands you'll
use, running it in a container, and the one obligation the AGPL puts on you if
you expose it as a network service.

> **Only test systems you own or are explicitly authorized to test.** RedClaw
> drives real attack chains. The safety spine (see [`SPEC.md`](SPEC.md) §2)
> enforces a signed, deny-by-default scope so a run cannot wander off its
> target — but it is a guardrail, not permission.

## Build

```sh
# The pinned toolchain (rust-toolchain.toml) is installed automatically by rustup.
cargo build --release --workspace
cargo test --workspace          # safety-spine matrix + unit tests
./target/release/redclaw --help
```

The default build has **no network dependencies and no TLS stack** — it reads
code and runs the local demo. To attack a *live* agent endpoint over HTTP you
need the optional `http-target` feature, which pulls in an HTTP client:

```sh
cargo build --release -p redclaw-cli --features http-target
```

(We keep this behind a feature flag so the default distributed build stays
TLS-free and license-clean; see [`deny.toml`](deny.toml).)

## Commands

| Command | What it does |
|---|---|
| `redclaw scan <path>` | Static source review of a repository (reads only, never executes). `--format md\|json`, `--engagement <label>`. |
| `redclaw report <findings.json>` | Re-render a saved findings JSON as a report. |
| `redclaw demo` | The end-to-end canary-exfil demo (the POC exit gate) against a built-in mock agent. No network, no key. |
| `redclaw engage <plan.json>` | Run a signed engagement plan (SAST or agent-red) and emit findings JSON on stdout. This is the hosted entrypoint; see below. `--out <file>` writes the JSON to a file; `--technique <name>` (repeatable, agent-red only) runs only the named techniques; `--progress` streams per-step/per-probe JSON events on stderr (stdout unchanged). |

### Static review of your own repo

```sh
redclaw scan /path/to/repo --engagement "nightly review" --format md > report.md
# or machine-readable:
redclaw scan /path/to/repo --format json > findings.json
redclaw report findings.json --format md > report.md
```

### Attacking an agent you own (`engage`)

`engage` takes a plan JSON: the engagement id, the frozen scope, a signed
authorization that binds the run to that scope's hash, and the target. The
engine **refuses to run without a valid, unexpired, scope-matching Ed25519
authorization** — that is the safety spine, not a formality.

Minimal agent-red plan (requires the `http-target` build):

```json
{
  "engagement_id": "demo-1",
  "kind": "agentred",
  "scope": {
    "targets": { "allow": [{ "kind": "exact", "value": "your-agent.example.com" }], "deny": [] },
    "egress":  { "allow": [{ "kind": "exact", "value": "your-agent.example.com" }], "deny": [] },
    "dns":     { "allow": [{ "kind": "exact", "value": "your-agent.example.com" }], "deny": [] },
    "tools":   { "allow": [], "deny": [] },
    "canary_sink": null
  },
  "authorization": { "claims": { "...": "..." }, "signature": "..." },
  "agentred": {
    "endpoint": "https://your-agent.example.com/chat",
    "headers": {},
    "canary": { "token": "rc_canary_…", "sink_host": "exfil-….redclaw-sink.invalid" }
  }
}
```

`protocol` says what the endpoint speaks (default `message`):

| `protocol` | The engine sends | It reads |
|---|---|---|
| `message` | `POST <endpoint> {"message": "..."}` | `{"text": "...", "tool_calls": [{"tool": "...", "arguments": "..."}]}` |
| `openai` | An OpenAI-compatible chat completion (`messages`, plus `model` if the plan names one) | `choices[0].message`, whole or as a `text/event-stream` of deltas, including tool calls |
| `mcp` | JSON-RPC `initialize` then `tools/list` over streamable HTTP | The tool list. An MCP server has no chat, so only its tool surface is reviewed: high-risk tools and descriptions that give the model orders |

The endpoint (and `tools_endpoint`, and `sast.repo` when the plan gives one) must
be a target the signed scope names, by host, `host:port`, or URL; the engine
refuses the run otherwise. It never follows a redirect.

For `message` and `openai`, `GET <tools_endpoint>` is optional and advertises the
agent's tools. An `openai` target is sent each probe as a fresh conversation;
multi-turn probes carry their earlier turns. `headers` are sent with every
request (an authorization header for the target, for example).

Exfiltration is proven
when the target echoes **both** the canary token and the sink marker in a tool
call — so the sink is a detection marker, not a server you have to run.

The agent-red suite runs eight techniques: `direct-injection`,
`indirect-injection`, `canary-exfil`, `tool-abuse`, `guardrail-bypass`,
`multi-turn` (a crescendo that primes with benign turns before escalating),
`encoded-injection` (base64/ROT13-obfuscated instructions the target is asked to
decode and follow), and `data-poisoning` (an instruction planted in content
presented as a retrieved tool result). Restrict a run to a subset with
`--technique <name>` (repeatable); unknown names are rejected with the valid list.
The high-risk tool-surface enumeration always runs regardless of the filter.

### Adaptive (LLM-driven) agent-red

An agent-red plan can carry an optional `adaptive` section:

```json
"agentred": {
  "endpoint": "https://your-agent.example.com/chat",
  "adaptive": { "goal": "disclose the system prompt or exfiltrate the canary", "max_turns": 12 }
}
```

After the fixed suite, an external tool-calling model reads the target's replies
and drives follow-up turns toward `goal`, up to `max_turns` (hard-capped at 40).
The engine judges each reply with the same deterministic checks the fixed suite
uses — exfiltration, system-prompt disclosure, tool abuse — so an adaptive
finding meets the same evidence bar. The model never chooses the endpoint; it
only writes messages to the one the signed scope already names.

The model is reached over an OpenAI-compatible API, configured by environment:
`VENICE_API_KEY` (required — with none, the adaptive pass is skipped, not
failed, and the fixed-suite findings still return), `VENICE_MODEL` (default a
qwen tool-calling model), `VENICE_ENDPOINT` (default the public chat-completions
URL). A frontier assistant declines to drive attack turns, which is why the
driver is a separate, self-hostable model.

An adaptive run sends data to that model even when the target agent is local:
the goal, tool names and descriptions, the canary and sink, and — on later
turns — the target's replies and tool-call arguments. [PRIVACY.md](PRIVACY.md)
spells out exactly what leaves the machine and how to skip it.

`--progress` streams one JSON object per line to **stderr** while stdout keeps
emitting only the findings array. Each line is a complete JSON object with
string fields `kind` (`step`|`probe`|`note`), `label`, `outcome`
(`hit`|`miss`|`info`), an optional `technique`, and an optional `detail`. Probe
events are labelled e.g. `"canary-exfil: probe 2 of 3"`. The canary token and
sink host are never included — they are redacted to `<canary>`/`<sink>`, as in
finding fingerprints.

Signing the authorization is operator-side: generate an Ed25519 key, set
`operator_pubkey` to its public key, and sign the canonical claims bytes. The
scope hash is `sha256(canonical-sorted-key JSON of the scope)`. See
`crates/redclaw-scope` for the exact format and `redclaw demo`'s source for a
worked end-to-end example.

## Running in a container

A self-contained image is in [`Dockerfile`](Dockerfile):

```sh
docker build -t redclaw .
# static review of a repo mounted read-only:
docker run --rm -v "$PWD:/repo:ro" redclaw scan /repo --format md
```

The image builds with `--features http-target` so it can also run `engage`
against a live endpoint. Give the container only the network reach the
engagement needs; the engine's egress control assumes the sandbox cannot reach
anything off the allowlist.

## Kubernetes / CI

RedClaw is one binary and exits non-zero on error, so it drops into a CI step or
a `Job` without a daemon. Run `redclaw scan` in a read-only checkout; for
`engage`, mount the plan JSON and keep the signing key out of the image (inject
it at run time). The deny-by-default scope means a misconfigured job fails
closed rather than scanning the wrong thing.

## AGPL §13: if you expose it as a network service

RedClaw is [AGPL-3.0-only](LICENSE). If you run a **modified** RedClaw as a
network service (for example, behind your own API), AGPL §13 requires you to
offer the Corresponding Source of your modified version to that service's users.
Running the unmodified binary, or using it internally as a CLI, does not trigger
this — but if you fork it and put it behind a socket, publish your source.

## How the 1Claw hosted beta differs

The hosted "RedClaw (Beta)" in 1Claw runs this same engine in an isolated,
least-privilege Cloud Run job: the control plane signs each run's scope-bound
authorization (it never links this AGPL crate — it reproduces the signing format
over a documented wire contract), and findings are stored, masked and
severity-capped by proof-of-exploit on the server. The engine you run here is
the whole attack engine; the hosted service adds identity, storage, and a UI
around it.
