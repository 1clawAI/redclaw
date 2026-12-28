# Contributing to RedClaw

Thanks for your interest. RedClaw is an AI-native pentester with a first-class
agent red-team, licensed under AGPL-3.0. This guide covers how to build, test,
and submit changes.

## Before you start

- **Read [`SECURITY.md`](SECURITY.md).** RedClaw is offensive tooling: only ever
  run it against systems you own or are authorized to test, including while
  developing.
- **Sign-off / CLA.** Contributions are accepted under the
  [Contributor License Agreement](CLA.md), which lets 1Claw Enterprises, Inc.
  offer RedClaw under AGPL-3.0 and, if it chooses, a separate commercial
  license. (The CLA is a draft pending counsel review.)
- For anything larger than a bug fix, open an issue first so we can agree on the
  approach before you invest the time.

## Build and test

RedClaw is a Rust workspace. The toolchain is pinned in `rust-toolchain.toml`
(currently 1.95); `rustup` will install it automatically.

```sh
cargo build --workspace          # build everything
cargo test  --workspace --locked # run the test suite (CI uses --locked)
cargo run -p redclaw-cli -- demo # the zero-setup demo: injection -> exfil -> PoE-3
```

Your change must pass the same gates CI enforces before it will merge:

```sh
cargo fmt --all -- --check                        # formatting
cargo clippy --workspace --all-targets -- -D warnings  # lints (warnings are errors)
cargo deny check                                  # dependency licenses + advisories
```

`cargo clippy` runs with the **default (network-free) feature set**. A field or
item that is only used behind an optional feature needs
`#[cfg_attr(not(feature = "..."), allow(dead_code))]`, or the default build will
fail `-D warnings`.

## Architecture rules (please keep these)

- **The engine opens no socket.** `redclaw-core` and the analysis crates
  (`-sast`, `-dast`, `-net`, `-scope`, `-evidence`) are pure and testable: they
  take observations in and produce findings out. The **CLI** injects the
  network/HTTP capability via traits (e.g. `ActiveProbe`, `NetProbe`,
  `CredProbe`). Don't add a TLS or socket dependency to an engine crate — add a
  trait there and implement it in the CLI behind a feature.
- **TLS/network is opt-in.** The default `redclaw-cli` build ships without an
  HTTP client; live-target probing is compiled in with `--features http-target`.
  This keeps the default artifact network-free and keeps the TLS-stack licensing
  surface out of the default build.
- **Severity is capped by proof.** A finding's severity is clamped by its
  Proof-of-Exploitation level (`Observed` → Low, `Inspected` → Medium,
  `Reproduced` → High, `Proven` → Critical). Don't assert a severity the
  evidence doesn't support — the model enforces it, and tests check it.
- **Fingerprints are stable.** Finding fingerprints hash the check + host (not a
  full URL with volatile query params), so a verdict sticks across runs.

## Submitting a change

1. Branch from `main`.
2. Make the change with a test that fails before your fix and passes after.
3. Run the four gate commands above locally.
4. Open a pull request describing **what** changed and **why**, with the failing
   case your change addresses. The PR template's checklist mirrors the gates.

## Reporting bugs and vulnerabilities

- Ordinary bugs: open a GitHub issue with repro steps and the `redclaw` version
  (`cargo run -p redclaw-cli -- --version`).
- Security vulnerabilities, or RedClaw being used against an unauthorized
  target: **do not** open a public issue — follow [`SECURITY.md`](SECURITY.md).

## Code of conduct

This project follows the [Contributor Covenant](CODE_OF_CONDUCT.md). By
participating you agree to uphold it.
