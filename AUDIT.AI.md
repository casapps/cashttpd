# Project Audit

Started: 2026-12-27

## Pass 1: Security

- [x] Complete the source and workflow security review, including the HTTP request, proxy, script, and sidecar paths. Bearer tokens and request Authorization values use secret wrappers, credential comparisons are constant-time, and CGI stderr is not exposed.

## Pass 2: Code Quality

- [x] Add focused tests for `save_ui_theme` covering YAML preservation, configuration-layer selection, invalid YAML, and I/O errors.

## Pass 3: Logic

- [x] SSI `DATE_LOCAL` now uses the localized operating-system time zone.
- [x] Human-readable counts, sizes, durations, and date/time output use the shipped locale catalogs.

## Pass 4: Documentation

- [x] Reconcile README, IDEA, Docker, and server-page claims with the current feature inventory; verify documented options against their implementation.

## Pass 5: Spec Compliance

- [x] Finish the AI.md requirement walk and verify requirements against the current code, docs, workflows, and nested instructions. Current AI.md template issues found during the walk are recorded in the external template tracker.

## Pass 6: Code Flow Trace

- [x] Trace environment, config, CLI, request, and sidecar inputs through current handlers, including visibility and error handling.

## Completed in this audit

- Source module directories were renamed to the singular paths required by AI.md, with imports and references updated.
- README and IDEA now describe Server-Side Includes; the README license badge and Makefile target list match AI.md.
- Removed the stale Cargo.toml claim that unsupported crypt-DES hashes are a TODO.
- Added the TUI theme Settings flow and YAML-preserving persistence; the settings UX review is complete.
- Added the required `.claude/memory/MEMORY.md` project memory index.
- Localized SSI dates and the shared human-readable formatting helpers.
- Fixed the Clippy findings in current source and removed unused date helpers.
- Moved generated license-check output to project-scoped temporary directories, enabled all-features attribution generation, and aligned provider jobs with the normalized license-content comparison.
- Updated the AWS-LC TLS setup to install the provider once at startup and use its default key-exchange ordering; removed the obsolete `prefer-post-quantum` feature.
- Updated the Rust terminal dependency stack and refreshed the lockfile and generated third-party license attributions.
- Implemented the current `log` schema for general application and error streams, HTTP access and error streams, unique safe log filenames, project-over-global settings, and compressed rotated logs. Protocol streams inherit global rotation and retention defaults unless a stream overrides them.
- Made Compose image references and build arguments follow the declared project identity, and updated interoperability paths and temporary directories to use project variables.
- Added workflow-policy regression tests for Compose local-build aliases and license text normalization; all five provider configurations use the shared checker and normalizer.
- Changed the Compose health probe to parse `/server/healthz` and assert the full healthy state; added a degradation test that asserts the missing proxy-child cause.

## Final verification

- `cargo fmt --all --check` and workspace Clippy pass in the Rust toolchain container.
- `make test` passes all 251 tests, the coverage threshold, parsed sidecar health, HTTP/TLS interop, and shell-completion checks.
- Workspace Clippy passes with all targets and features and warnings denied.
- `make release` passes Linux, Windows, and macOS artifacts for x86_64 and ARM64, including static-link checks. Both checksum manifests validate all six binaries and `version.txt`.
- `cargo audit`, `cargo deny`, and `cargo doc --workspace --no-deps` pass. `cargo deny` reports non-fatal duplicate-version and unmatched-allowlist warnings.
- The default dependency tree contains no `ring`; the workflow-pin checker, YAML parsing, targeted `act` job listing, and `act` license-compliance job pass.
- The generated license block matches after normalizing upstream CRLF, trailing whitespace, and trailing blank lines; each provider's license-check shell block passes syntax validation.
