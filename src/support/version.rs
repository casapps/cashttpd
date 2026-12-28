//! Version, commit, build-date, and site metadata (AI.md PART 6).

/// Version string embedded at build time, or `devel` when unset.
pub const VERSION: &str = version_or_devel(option_env!("APP_VERSION"));

/// Official site URL from `site.txt`, empty when no site is configured.
pub const OFFICIAL_SITE: &str = match option_env!("APP_OFFICIAL_SITE") {
    Some(v) => v,
    None => "",
};

const fn version_or_devel(version: Option<&str>) -> &str {
    match version {
        Some(value) => value,
        None => "devel",
    }
}

/// Git commit ID embedded at build time, `"N/A"` when unavailable.
pub const COMMIT_ID: &str = match option_env!("APP_COMMIT_ID") {
    Some(v) => v,
    None => "N/A",
};

/// Build epoch (Unix seconds, UTC) embedded at build time, `"0"` when unset.
pub const BUILD_EPOCH: &str = match option_env!("APP_BUILD_EPOCH") {
    Some(v) => v,
    None => "0",
};

#[cfg(test)]
mod tests {
    use super::version_or_devel;

    #[test]
    fn missing_version_uses_devel() {
        assert_eq!(version_or_devel(None), "devel");
    }

    #[test]
    fn configured_version_is_preserved() {
        assert_eq!(version_or_devel(Some("1.2.3")), "1.2.3");
    }
}
