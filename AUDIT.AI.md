# Project Audit

Started: 2026-12-30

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

- [x] Re-read the live AI.md after its updates and verify the applicable rules against current code, documentation, workflows, and nested instructions. The prior PART 14 reference and the terminal-color wording conflict have been removed from AI.md; no unresolved AI.md contradiction remains to log in the user-designated template.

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
- Implemented the current `logging` schema for general application and error streams, HTTP access and error streams, unique safe log filenames, project-over-global settings, shared retention and compression, and rotated files under `log_dir/old/`. General application and error records use the constant `text` format.
- Made Compose image references and build arguments follow the declared project identity, and updated interoperability paths and temporary directories to use project variables.
- Added workflow-policy regression tests for Compose local-build aliases and license text normalization; all five provider configurations use the shared checker and normalizer.
- Changed the Compose health probe to parse `/server/healthz` and assert the full healthy state; added a degradation test that asserts the missing proxy-child cause.
- Added stable event IDs to server, proxy, sidecar, HTTP/3, and configuration logs. Access logs retain the client IP and required request fields while redacting sensitive query values, and diagnostic snapshots omit sensitive request details.
- Routed unit-test temporary data through project-scoped run directories derived from `IDEA.md`, and kept Cargo target output outside the checkout.
- Updated all provider workflows to stage uploaded artifacts under `binaries/`, remove staging files in GitHub/Gitea/Forgejo jobs, and restore GitLab/Jenkins artifact ownership from their cleanup handlers. Image-scan builds now pull fresh bases and disable cache.
- Updated the six-target release paths to use external Cargo target directories, preserve uploaded release artifacts, and verify checksums and static linkage.
- Raised the D-Bus portal dependency to patched `zbus 6.10.0` for RUSTSEC-2026-0740 and regenerated the marked third-party license section from the current lockfile.
- Added timestamp round-trip coverage at the current AI.md epoch boundary and container-output ownership regression checks for the provider workflows.
- Declared the many-independent-instances model and serialized startup reset work while allowing each launch to continue as its own process. Shared config, generated TLS, and sidecar token files now use atomic writes; read-modify-write paths use file locks.
- Corrected the production image healthcheck so empty-site client errors count as a responsive server, while connection failures and server errors fail health.

## Final verification

- `cargo fmt --all --check` and workspace Clippy pass in the Rust toolchain container.
- `make test` passes all 280 Rust tests, the coverage threshold, 13 workflow helper tests, parsed sidecar health, HTTP/TLS interop, and shell-completion checks.
- Workspace Clippy passes with all targets and features and warnings denied.
- `make release` builds all six Linux, Windows, and macOS x86_64/ARM64 artifacts and passes static-link checks and aggregate checksums.
- `cargo audit`, `cargo deny check licenses advisories bans sources`, and `cargo doc --workspace --no-deps` pass with the patched D-Bus dependency.
- `make docker` builds and loads the production image; image metadata inspection and `docker run ... --version` pass. The image reaches `healthy` with an empty default site and stops cleanly on SIGTERM.
- The workflow-pin checker, YAML parsing for all provider workflows, `act --list` for GitHub CI and release workflows, ShellCheck, and shfmt pass.
- The generated license block matches after normalization, including the `yaml-edit` dependency, and provider ownership cleanup has dedicated regression tests.
