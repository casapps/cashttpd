# Project Audit

Started: 2026-12-26

## Pass 1: Security

## Pass 2: Code Quality
- [x] `src/uis/tui/mod.rs`: replaced the banner-only stub with the declared TUI surface.
- [x] `src/configs/mod.rs` and log writers: parsed access/error `format` settings were unused — implemented text/JSON writers and escaping.
- [x] `src/servers/info.rs`: removed the unsupported, unconstructible `MissingLanguageModule` taxonomy entry; missing executables are now classified as `MissingInterpreter`.

## Pass 3: Logic

## Pass 4: Documentation
- [ ] Release metadata: Cargo and xtask remain at `0.1.0`; no `v1.0.0` release/tag exists.

## Pass 5: Spec Compliance
- [x] TUI: implemented the interactive surface and preference consumption.
- [x] PART 7 output settings: theme/color/emoji settings are resolved and shared by UI consumers, including CLI color precedence.
- [x] PART 10 provider parity: Jenkins now has the required image tag matrix and optional third-party mirror; provider mirrors and GitLab behavior were updated.

## Pass 6: Code Flow Trace
- [ ] `docker/Dockerfile.dev` third-party image-copy path and all provider tag branches require workflow/provider validation in the primary session.

## Completed
- `--config-test`: invalid configuration now returns 78 (`EX_CONFIG`) and help documents that exit code.
- Boolean parsing: added the shared PART 7 truthy/falsey parser and routed config, color, CLI, and `CI` handling through it.
- Logging defaults: changed default rotation/retention to `weekly,50MB` / `none` per PART 7.
- GitHub, Gitea, and Forgejo: separated image publication into byte-identical `docker.yml` mirrors, removed duplicate publishing jobs from CI/release, added stable/beta/main tags and 7-day artifact retention, and validated stable release tags.
- GitLab: updated image tag selection and third-party mirroring; secret scanning now follows the PART 10 range/full-history results contract and shared exclusions.
- Secret scanning: added `.github/trufflehog-exclude.txt` and passed it to GitHub-family, GitLab, and Jenkins scans.
- `.htpasswd` compatibility limits: IDEA and README now name bcrypt, apr1/MD5-crypt, and `{SHA}` support and explicitly exclude crypt-DES.
- `.htaccess` hostname sources: IDEA and README now explicitly state that only `all`, IP, and CIDR rules are supported; hostname sources are ignored.
- Access and error log formats: implemented configured `text`/JSON rendering and log-field escaping; added focused formatter tests.
- Missing script executable diagnostics: process-start `NotFound` errors are recorded as `MissingInterpreter`.
- TUI: implemented the interactive foreground surface and shared theme/output preference consumption.
- Static files: implemented RFC `multipart/byteranges` with bounded count and payload size, retained the single-range path, and added GET/HEAD and parser tests.
- Compression: made the unknown-length bounded-memory fallback observable with `X-Cashttpd-Compression: skipped-unknown-length`, documented the behavior, and added a body-preservation test.
