# Project Audit

Started: 2026-12-27

## Remaining Findings

- **Provider CI:** The previous pushed commit passed GitHub CI, and its Docker publish was still active at the last check. The current uncommitted changes need to be committed, pushed, and checked remotely.

## Verified Areas

- Diagnostics are available in the interactive TUI, and `/server-info` is no longer served on the HTTP protocol listener.
- The optional sidecar implements the current PART 14 health, Prometheus, Grafana, and Loki status routes with separate service bearer tokens and a distinct listener.
- The default TCP listener is dual-stack; the test suite verifies an IPv4 connection through the IPv6 wildcard socket.
- Sidecar SIGHUP reload decisions, token replacement without listener rebinding, and preservation after an invalid bind have focused unit coverage.
- `tests/run-interop.sh` builds the Compose runtime image, verifies TLS key ownership and readability as UID 8877, exercises HTTP and sidecar routes, and makes TLS requests before and after SIGHUP using `openssl s_client`.
- README and IDEA document the TUI diagnostics and sidecar behavior; the generated license region matches `cargo-about` output after the CI normalization.
