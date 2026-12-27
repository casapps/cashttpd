# Project Audit

Started: 2026-12-27

## Remaining Findings

- **TLS reload after privilege drop:** Generated private keys are mode `0600`. Verify their owner and parent directory allow the service identity to read them during SIGHUP reload; add a runtime test for the container startup path.
- **Sidecar reload:** `apply_reload` updates the resolved configuration but the running sidecar keeps its startup listener and token map. Apply sidecar enable/address/port/token changes on SIGHUP, preserving the prior listener if the new configuration cannot be applied.
- **Completion runtime coverage:** Candidate-engine tests cover all five supported shell names, but generated adapters have not been exercised inside Bash, Zsh, Fish, or PowerShell interpreters.
- **Provider CI:** Local GitHub workflow listing, test, lint, build, license, and Compose checks passed. Remote provider CI has not run for this change set.

## Verified Areas

- Diagnostics are available in the interactive TUI, and `/server-info` is no longer served on the HTTP protocol listener.
- The optional sidecar implements the current PART 14 health, Prometheus, Grafana, and Loki status routes with separate service bearer tokens and a distinct listener.
- The default TCP listener is dual-stack; the test suite verifies an IPv4 connection through the IPv6 wildcard socket.
- The Compose smoke checks the fixture, health JSON, authorized Prometheus/Grafana/Loki routes, and `401` for a missing metrics token.
- README and IDEA document the TUI diagnostics and sidecar behavior; the generated license region matches `cargo-about` output after the CI normalization.
