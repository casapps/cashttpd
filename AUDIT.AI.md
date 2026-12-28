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

- [x] Finish the AI.md requirement walk and verify requirements against the current code, docs, workflows, and nested instructions. The action-SHA versus Docker-digest policy ambiguity is recorded in the external template tracker.

## Pass 6: Code Flow Trace

- [x] Trace environment, config, CLI, request, and sidecar inputs through current handlers, including visibility and error handling.

## Completed in this audit (pending primary gates and commit)

- Source module directories were renamed to the singular paths required by AI.md, with imports and references updated.
- README and IDEA now describe Server-Side Includes; the README license badge and Makefile target list match AI.md.
- Removed the stale Cargo.toml claim that unsupported crypt-DES hashes are a TODO.
- Added the TUI theme Settings flow and YAML-preserving persistence; the settings UX review is complete.
- Added the required `.claude/memory/MEMORY.md` project memory index.
- Localized SSI dates and the shared human-readable formatting helpers.
- Fixed the Clippy findings in current source and removed unused date helpers.
