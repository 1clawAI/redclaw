# RedClaw

**AI-driven red-team engine.** Reads code for vulnerabilities (SAST) and drives
target AI agents through real attack chains (prompt injection, tool abuse, secret
exfiltration) — all behind a safety spine built to be hard to bypass, not merely
polite about scope.

> **Status: beta / pre-release.** See [`SPEC.md`](SPEC.md). External availability
> is gated on counsel sign-off of the AGPL + hosted posture, a green safety-spine
> test matrix, and the end-to-end canary exfil demo.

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

## Layout

A Cargo workspace (`crates/*`). Start with [`SPEC.md`](SPEC.md) §2 (safety spine)
and the crate map at the end of the spec.

## Deployment backends

One `Runner` trait, four backends: single binary (local / CI), Docker Compose
(default self-host), Kubernetes (Job-per-task), and 1Claw hosted (Cloud Run).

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
