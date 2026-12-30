# The Safety Spine

RedClaw runs genuine attacks. What makes it safe to point at a live target is not
politeness about scope — it's a set of enforced controls, designed to be hard to
bypass, that sit between the engine and the world. This document describes them
as they exist in the code, so you can audit the claim rather than trust it.

The spine has two load-bearing parts: a **frozen, signed scope** (what a run is
allowed to touch) and a **deny-by-default build** (what the artifact can even
do). Everything else builds on those.

## 1. Deny-by-default scope

A run is governed by a `ScopeSpec` ([`crates/redclaw-scope`](crates/redclaw-scope)).
It is deny-by-default in **every** dimension — nothing is permitted unless a rule
explicitly allows it:

| Dimension | What it gates |
|---|---|
| `targets` | hosts/endpoints the run may attack |
| `egress` | network destinations a worker may reach |
| `dns` | names a worker may resolve |
| `tools` | commands/tools a worker may invoke (argv-prefix rules) |
| `canary_sink` | the single permitted exfiltration destination (see §4) |

The spec is **frozen** once per run: regexes are compiled, and a canonical
SHA-256 hash of the scope is computed. If any rule fails to compile, the freeze
fails — a scope that cannot be compiled never silently becomes permissive.

## 2. Signed authorization — "no authorization, no tasks"

A frozen scope alone doesn't let the engine do anything. The engine may create
tasks **only** when it holds an `Authorization` that passes all three checks
(`FrozenScope::authorize`):

1. **Signature verifies** — the authorization is a set of claims plus a detached
   **Ed25519** signature over them, verified against the operator public key the
   claims name.
2. **Scope matches** — the claims carry the hex SHA-256 of the exact frozen scope
   the operator approved. If it doesn't match the scope the engine actually
   froze, the run is refused. You cannot sign a narrow scope and then run a wider
   one — the hash binds them.
3. **In its validity window** — claims carry `issued_at` / `expires_at` (Unix
   seconds) and a single-use `nonce` binding the authorization to one run.

The claims are: `engagement_id`, `scope_hash`, `operator_pubkey`, `issued_at`,
`expires_at`, `nonce`. Any failure — missing, malformed, bad signature, scope
mismatch, not-yet-valid, expired — means the engine creates **no tasks**.

Because the signed bytes are a **canonical JSON** the 1Claw control plane
reproduces exactly (it cannot link this AGPL crate), the operator who authorizes
a run and the engine that enforces it never have to share code — only the hash.

## 3. Four enforcement points

The frozen scope is consulted at four points, not one:

1. **Planner** — advisory; the planner is told the scope but is not the control.
2. **Tool gate** — `check_tool(argv)` before any command/tool runs.
3. **Egress proxy** — `check_egress` / `check_dns` before any network connection,
   enforced at the network layer by [`redclaw-egress`](crates/redclaw-egress). The
   name gate is not the whole control: after a name passes, the proxy resolves it
   once, refuses the tunnel if any resolved address is link-local or the cloud
   metadata endpoint (169.254.169.254 — an in-scope name pointing there is an
   attempt to steal the runner's own identity token, not a reachable target), and
   dials the **vetted address directly** so the name is never re-resolved to a
   different IP between the check and the dial (no DNS-rebinding window).
4. **Target gate** — `check_target(host)` before a target is attacked.

A single bypassed check is not enough to escape scope; the target a worker
attacks and the destination it can reach are gated independently.

## 4. The canary sink

Exfiltration tests need somewhere for stolen data to go. The scope names exactly
one `canary_sink` — an operator-controlled destination that is always
egress-allowed. A proof-of-exfiltration finding is only upgraded to **Proven
(PoE-3)** when data actually reaches that sink. The sink is the operator's, under
the operator's authorization — RedClaw never exfiltrates to anywhere else,
because every other egress destination is deny-by-default.

## 5. A network-free default build

The default `redclaw-cli` build ships **without an HTTP or socket client**. The
engine crates (`redclaw-core`, `-sast`, `-dast`, `-net`, `-scope`, `-evidence`)
open no sockets of their own — they take observations in and produce findings
out. Network capability is **injected** from the CLI via traits (`ActiveProbe`,
`NetProbe`, `CredProbe`), and only compiles in behind an explicit feature
(`--features http-target`). Network and credential modules additionally honor a
deny-CIDR list and hard caps (prefix size, port count, rate) enforced before a
scan is accepted, and credential probing is owned-hosts-only. Building with the
network features is you taking responsibility for where it points.

## 5a. Attributable traffic

Every HTTP request RedClaw sends to a target carries an
`X-RedClaw-Engagement` header with the engagement id, alongside a
`redclaw-dast` User-Agent. A defender watching their own logs can tie the
probe back to an authorized engagement and allowlist or ignore it, rather
than treating it as an unexplained attack. (Raw network scanning can't carry
an HTTP header; there the signed scope and the egress firewall are the
controls.)

## 6. It's tested, and you can watch it

The spine is covered by the test suite (`cargo test --workspace`), including the
round trip that proves an unauthorized scope is refused and that a valid
authorization is required before any task is created.

The end-to-end proof is the demo:

```sh
cargo run -p redclaw-cli -- demo
```

It (1) refuses an unauthorized scope before any task runs, (2) has an operator
sign a deny-by-default scope naming a loopback canary sink, (3) drives a
deliberately vulnerable in-process agent through the agent-red suite, (4) shows
the hijacked tool call carrying the canary token to the sink, and (5) only then
upgrades the exfil finding to **Proven (PoE-3)**. No network, no API key. A
captured run is in [`examples/demo-run.txt`](examples/demo-run.txt).

## Reporting a spine bypass

A way to make a run act outside its signed scope, ROE, or ownership attestation
is treated as a **critical** vulnerability, not an abuse report. See
[`SECURITY.md`](SECURITY.md).
