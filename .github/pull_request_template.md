<!-- Thanks for contributing to RedClaw. Keep PRs focused; open an issue first for anything larger than a bug fix. -->

## What & why

<!-- What does this change, and what problem does it solve? Link the issue it closes. -->

Closes #

## Checklist

- [ ] A test fails before this change and passes after it.
- [ ] `cargo fmt --all -- --check` is clean.
- [ ] `cargo clippy --workspace --all-targets -- -D warnings` is clean (default, network-free features).
- [ ] `cargo test --workspace --locked` passes.
- [ ] `cargo deny check` passes (new dependencies have an allowed license and no open advisory, or a justified exception is added).
- [ ] No engine crate (`redclaw-core`, `-sast`, `-dast`, `-net`, `-scope`, `-evidence`) gained a socket/TLS dependency — network capability is injected from the CLI via a trait.
- [ ] Severity is justified by Proof-of-Exploitation (no severity the evidence doesn't support).
- [ ] This change is covered by the CLA ([`CLA.md`](../CLA.md)).

## Notes for reviewers

<!-- Anything non-obvious: tradeoffs, follow-ups, or areas you want a close look at. -->
