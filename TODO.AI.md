# Unfinished Work

- Implement a functional TUI for the declared interactive foreground surface; `src/uis/tui/mod.rs` currently prints only a version banner.
- Decide and document the supported `.htpasswd` formats, or implement Apache crypt-DES compatibility; the code currently rejects legacy crypt-DES hashes.
- Make hostname-based `.htaccess` `Allow`/`Deny` rules effective or remove them from accepted syntax; the current `Host` rule never matches.
- Apply configured access and error log `format` values; both are parsed but currently ignored by the log writers.
- Implement multipart byte ranges (`multipart/byteranges`) for multi-range requests.
- Bound and stream compression of upstream responses so a client advertising compression does not receive an uncompressed proxied response solely because its body has no exact size hint.
- Classify script failures caused by missing language modules in `/server-info`; `MissingLanguageModule` currently has no construction path.
- Add the configured color/emoji settings described by AI.md PART 7 to the resolved config and presentation path, or remove unsupported config claims from user-facing documentation.
- Bring Jenkins image publication into AI.md PART 10 parity: main commit/devel tags, stable version/latest/YYMM tags, beta tags, optional third-party registry mirroring, and provider-selected `GIT_CREDENTIALS_ID`.
- Prepare the first `v1.0.0` release by aligning the workspace and xtask versions, setting the release metadata, and publishing only after all required gates pass; Cargo and xtask currently report `0.1.0` and no v1.0.0 release exists.
