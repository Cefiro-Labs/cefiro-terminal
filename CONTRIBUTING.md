# Contributing to Cefiro Terminal

Thank you for your interest in contributing to **Cefiro Terminal**.

## Issues & Feature Requests

- **Bug reports and feature requests:** Open a [GitHub issue](https://github.com/Cefiro-Labs/cefiro-terminal/issues) including your Cefiro Terminal version, macOS version, Apple silicon model, steps to reproduce, and redacted logs.
- **Security vulnerabilities:** Please follow [SECURITY.md](SECURITY.md) instead of opening a public issue.

## Pull Requests

- Work on a feature or fix branch and open a pull request against `main`.
- Keep changes focused and update [`docs/manual.md`](docs/manual.md) when user-facing behavior changes.
- By submitting a contribution, you agree that it is licensed under the terms of the [Apache License 2.0](LICENSE).
- **Testing policy:** New functionality and bug fixes must come with automated tests covering the changed behavior (unit tests in `mod tests` and/or localhost integration tests). A pull request that changes behavior without tests will be asked for them.

## Local Checks

Before submitting a pull request, run the same checks CI enforces:

```bash
cargo fmt --check
cargo clippy --locked --release --all-targets -- -D warnings
cargo test --locked
```

If you changed anything under `vm/`, also run:

```bash
cd vm && cargo test --locked
```

Architecture notes, conventions, localization (`locales/es.toml`), and optional integration tests against real servers are documented in [`AGENTS.md`](AGENTS.md) and [`vm/README.md`](vm/README.md).
