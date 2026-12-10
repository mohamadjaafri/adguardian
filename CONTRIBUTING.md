# Contributing to AdGuardian

## Ground rules

- Keep filtering local-first: no cloud backend for the MVP, no DNS
  history stored.
- Do not copy a community blocklist without checking its licence.
- Do not claim functionality that is not implemented and tested.
- Rust code must pass `cargo fmt --check`, `cargo clippy -- -D warnings`
  and `cargo test` before a PR is merged.

## Workflow

1. Open an issue or pick an existing one.
2. Work on a branch, keep PRs small and focused.
3. Add or update tests for behaviour changes in the Rust core.
4. Update `docs/` when architecture or limits change.
