# Project Audit

Started: 2026-12-26

## Pass 1: Security
- [ ] `.htaccess` hostname access rules: accepted host rules never match, so the configured access-control behavior is incomplete.
- [ ] Compression: upstream response bodies with unknown size are left uncompressed; the request path needs bounded streaming or a documented product limitation.

## Pass 2: Code Quality
- [ ] `src/uis/tui/mod.rs`: the declared TUI surface is a banner-only stub.
- [ ] `src/configs/mod.rs` and log writers: parsed access/error `format` settings are unused.
- [ ] `src/servers/info.rs`: `MissingLanguageModule` is never constructed despite being in the diagnostics taxonomy.

## Pass 3: Logic
- [ ] `.htpasswd`: crypt-DES entries are rejected; supported format scope must be resolved.
- [ ] `src/servers/mod.rs`: multi-range requests do not produce RFC `multipart/byteranges` responses.

## Pass 4: Documentation
- [ ] `docker/README.md`: confirm image publication wording after Jenkins is brought into tag and credential parity.
- [ ] Release metadata: Cargo and xtask remain at `0.1.0`; no `v1.0.0` release/tag exists.

## Pass 5: Spec Compliance
- [ ] TUI: IDEA.md declares TUI support, but `src/uis/tui/mod.rs` only prints a banner.
- [ ] PART 7 output settings: configured color/emoji settings are not represented in effective configuration.
- [ ] PART 10 provider parity: Jenkins is missing the required image tag matrix and optional third-party mirror; GitHub-family and GitLab behavior was updated in this audit.

## Pass 6: Code Flow Trace
- [ ] `docker/Dockerfile.dev` third-party image-copy path and all provider tag branches require workflow/provider validation in the primary session.

## Completed
- `--config-test`: invalid configuration now returns 78 (`EX_CONFIG`) and help documents that exit code.
- Boolean parsing: added the shared PART 7 truthy/falsey parser and routed config, color, CLI, and `CI` handling through it.
- Logging defaults: changed default rotation/retention to `weekly,50MB` / `none` per PART 7.
- GitHub, Gitea, and Forgejo: separated image publication into byte-identical `docker.yml` mirrors, removed duplicate publishing jobs from CI/release, added stable/beta/main tags and 7-day artifact retention, and validated stable release tags.
- GitLab: updated image tag selection and third-party mirroring; secret scanning now follows the PART 10 range/full-history results contract and shared exclusions.
- Secret scanning: added `.github/trufflehog-exclude.txt` and passed it to GitHub-family, GitLab, and Jenkins scans.
