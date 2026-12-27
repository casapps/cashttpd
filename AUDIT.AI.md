# Project Audit

Started: 2026-12-27

## Pass 1: Security

- [ ] The default log directory is now prepared before privilege drop and assigned to the service identity; the Docker default config root is `/tmp/config`. Verify generated TLS key readability and SIGHUP config/certificate reload as the service identity.

## Pass 2: Code Quality

- [ ] `src/servers/info.rs` contains an HTML dashboard renderer and dashboard-specific tests, and `src/servers/mod.rs` still serves it on the HTTP protocol listener. PART 14 prohibits that route, while PART 0 requires preserving its diagnostics function. Move the renderer/function to a compliant management surface and update its tests/docs.

## Pass 3: Logic

- [ ] `Resolved` represents one listener (`src/configs/mod.rs:434–438`), `listen` defaults to `::1` (`src/configs/mod.rs:742–745`), and `bind_listener` binds one address (`src/servers/mod.rs:552–559`). This does not provide the AI.md PART 14 IPv4 + IPv6 dual-stack default and per-listener config (AI.md:3518–3523).
- [ ] The daemon does not implement the optional health/metrics sidecar configuration or listener. Implement the exact health JSON/status, metrics routes, per-service generated token storage and constant-time bearer auth defined by current AI.md PART 14 (AI.md:3525–3552).
- [x] `docker/docker-compose.test.yml` runs a curl client that fetches the fixture and asserts its body. The server health check and client assertion passed in a compose smoke run.
- [ ] The existing `--shell` completion test checks only generated text substrings (`src/uis/cli/mod.rs:505–518`). AI.md PART 3 requires per-shell tests for both command/flag orders, offered flag values, scope, and duplicate suppression (AI.md:734–741).
- [ ] The current `/server-info` route serves a dashboard on the HTTP protocol listener, violating PART 14 (AI.md:3443–3445). PART 0 (AI.md:117–124) requires preserving the diagnostics function on a different surface; move it and update the existing success test rather than deleting or weakening it.

## Pass 4: Documentation

- [x] README lists the `CASHTTPD_*` config overrides and output environment variables; the generated third-party attribution block in `LICENSE.md` was regenerated and its drift check passed.

## Pass 5: Spec Compliance

- [ ] `src/servers/mod.rs` serves `/server-info` on the HTTP listener, which violates PART 14 while PART 0 requires preserving the function on a management surface (AI.md lines 117–124 and 3443–3445). TODO.AI.md tracks the required migration.
- [ ] The PART 14 checklist is incomplete for dual-stack listeners, the sidecar, and real-client interop (AI.md:3518–3557); see the corresponding logic findings above.
- [ ] `act --list -W` passed for the changed GitHub CI, release, and Docker workflows. Remote CI remains pending until the changes are pushed.

## Pass 6: Code Flow Trace

- [ ] Verify platform path inputs (`HOME`, `USERPROFILE`, `AppData`, `LocalAppData`, `XDG_CONFIG_HOME`, `XDG_DATA_HOME`, `XDG_STATE_HOME`) and terminal inputs (`NO_COLOR`, `TERM`, `CI`, `COLORFGBG`, `COLORTERM`, `SHELL`) against the docs and container defaults.
