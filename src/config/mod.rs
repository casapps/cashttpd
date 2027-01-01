//! Configuration loading and defaults (IDEA.md "Configuration file",
//! "CLI flags (full reference)"). Layering: CLI flag > environment variable
//! > per-project config > global config > built-in default.
//!
//! Parses and emits YAML via `serde_norway::Value` directly rather than
//! `#[derive(Deserialize)]` because the config schema's layered merge
//! doesn't map cleanly onto a single derived struct.
//!
//! Live reload (re-watching the global/per-project files while `serve` is
//! running and hot-applying changes, including listener rebind) is
//! implemented in `crate::server::run` via mtime polling of the same two
//! files this module loads — `load()` itself is reused verbatim for each
//! reload (see `config_paths` below for the path-derivation logic the
//! watcher shares with it). This module covers load-time layering,
//! autogeneration, and full resolved-configuration validation for
//! `--config-test`.

mod migrations;

use std::collections::BTreeMap;
use std::fs;
use std::hash::{Hash, Hasher};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use secrecy::{ExposeSecret, SecretString};
use serde_norway::Value;

static WARNED_BOOLEAN_SETTINGS: OnceLock<Mutex<std::collections::BTreeSet<String>>> =
    OnceLock::new();

/// One raw YAML config layer (global or per-project) — every key optional
/// so unset keys fall through to the next layer, per IDEA.md's precedence
/// rule. Mirrors the "Full schema" table in IDEA.md "Configuration file".
#[derive(Debug, Default, Clone)]
pub struct Layer {
    pub base_dir: Option<PathBuf>,
    pub listen: Option<String>,
    pub port: Option<u16>,
    pub log_dir: Option<PathBuf>,
    pub debug: Option<bool>,
    pub fqdn: Option<String>,
    pub tls_enabled: Option<bool>,
    pub directory_listing: Option<bool>,
    pub mime_types: BTreeMap<String, String>,
    pub script_handlers: BTreeMap<String, Option<String>>,
    pub ssi_extensions: Option<Vec<String>>,
    pub security_headers: BTreeMap<String, Option<String>>,
    pub server_tokens: Option<String>,
    pub cors: Option<CorsLayer>,
    pub proxy: ProxyLayer,
    pub logging_access: LogStreamLayer,
    pub logging_error: LogStreamLayer,
    pub log_level: Option<String>,
    pub log_rotate: Option<String>,
    pub log_retention: Option<String>,
    pub log_compress: Option<bool>,
    pub app_log: LogStreamLayer,
    pub app_error_log: LogStreamLayer,
    pub theme: Option<ThemePreference>,
    pub output_color: Option<bool>,
    pub output_emoji: Option<bool>,
    pub shutdown_timeout_secs: Option<u64>,
    pub sidecar: SidecarLayer,
}

#[derive(Debug, Default, Clone)]
pub struct SidecarLayer {
    pub enabled: Option<bool>,
    pub address: Option<String>,
    pub port: Option<u16>,
    pub tokens: BTreeMap<String, SecretString>,
}

/// Persisted UI theme preference from the user's configuration layer.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum ThemePreference {
    #[default]
    Dark,
    Light,
    Auto,
}

/// Resolves `auto` through the platform theme API, falling back to dark when
/// the host does not expose a preference (as is common in terminals).
pub fn resolve_theme_preference(preference: ThemePreference) -> ThemePreference {
    if preference != ThemePreference::Auto {
        return preference;
    }
    crate::platform::system_theme_preference().unwrap_or(ThemePreference::Dark)
}

impl ThemePreference {
    fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "dark" => Some(Self::Dark),
            "light" => Some(Self::Light),
            "auto" => Some(Self::Auto),
            _ => None,
        }
    }
}

/// The `cors` config key's two shapes (IDEA.md "Default security headers" →
/// "CORS"): a header map that overrides/adds to the permissive built-in set,
/// or the literal `false`, which disables CORS response headers entirely.
/// A missing key is `None` on the `Layer` and falls through to the next
/// layer — distinct from `Some(CorsLayer::Disabled)`, which is an explicit
/// "off" that the lower layer must not undo.
#[derive(Debug, Clone)]
pub enum CorsLayer {
    Disabled,
    Headers(BTreeMap<String, Option<String>>),
}

#[derive(Debug, Default, Clone)]
pub struct ProxyLayer {
    pub enabled: Option<bool>,
    pub kind: Option<String>,
    pub command: Option<String>,
    pub upstream: Option<String>,
    pub path_prefix: Option<String>,
}

#[derive(Debug, Default, Clone)]
pub struct LogStreamLayer {
    pub file: Option<String>,
    pub format: Option<String>,
    pub rotate: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogOptions {
    pub file: String,
    pub format: String,
    pub rotate: String,
    pub retention: String,
    pub compress: bool,
}

impl LogOptions {
    #[cfg(test)]
    pub fn application() -> Self {
        Self {
            file: "app.log".to_string(),
            format: "text".to_string(),
            rotate: "weekly,50MB".to_string(),
            retention: "0".to_string(),
            compress: true,
        }
    }

    #[cfg(test)]
    pub fn error() -> Self {
        Self {
            file: "error.log".to_string(),
            format: "text".to_string(),
            rotate: "weekly,50MB".to_string(),
            retention: "0".to_string(),
            compress: true,
        }
    }
}

fn s(v: &Value, key: &str) -> Option<String> {
    v.get(key)?.as_str().map(str::to_string)
}
fn string_setting(v: &Value, key: &str) -> Option<String> {
    let value = v.get(key)?;
    value
        .as_str()
        .map(str::to_string)
        .or_else(|| value.as_u64().map(|number| number.to_string()))
}
fn boolean_value(value: &Value) -> Option<bool> {
    if let Some(value) = value.as_bool() {
        crate::support::env::parse_bool(if value { "true" } else { "false" })
    } else if let Some(value) = value.as_str() {
        crate::support::env::parse_bool(value)
    } else if let Some(value) = value.as_i64() {
        crate::support::env::parse_bool(&value.to_string())
    } else if let Some(value) = value.as_u64() {
        crate::support::env::parse_bool(&value.to_string())
    } else {
        None
    }
}

fn warn_unrecognized_config_value(setting: &str) {
    let warned =
        WARNED_BOOLEAN_SETTINGS.get_or_init(|| Mutex::new(std::collections::BTreeSet::new()));
    if warned
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(setting.to_string())
    {
        eprintln!(
            "{}",
            crate::common::i18n::message(
                "config.warning.unrecognized_value",
                &[("setting", setting)],
            )
        );
    }
}

fn b(v: &Value, key: &str, setting: &str) -> Option<bool> {
    let raw = v.get(key)?;
    if raw.is_null() || raw.as_str().is_some_and(|value| value.trim().is_empty()) {
        return None;
    }
    let value = boolean_value(raw);
    if value.is_none() {
        warn_unrecognized_config_value(setting);
    }
    value
}
fn theme_value(v: &Value, setting: &str) -> Option<ThemePreference> {
    let raw = v.get("theme")?;
    if raw.is_null() || raw.as_str().is_some_and(|value| value.trim().is_empty()) {
        return None;
    }
    let parsed = raw.as_str().and_then(ThemePreference::parse);
    if parsed.is_none() {
        warn_unrecognized_config_value(setting);
    }
    parsed
}
fn u16_val(v: &Value, key: &str) -> Option<u16> {
    v.get(key)?.as_u64().and_then(|n| u16::try_from(n).ok())
}
fn path_val(v: &Value, key: &str) -> Option<PathBuf> {
    s(v, key)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}
fn str_map(v: &Value, key: &str) -> BTreeMap<String, String> {
    v.get(key)
        .and_then(Value::as_mapping)
        .map(|m| {
            m.iter()
                .filter_map(|(k, val)| Some((k.as_str()?.to_string(), val.as_str()?.to_string())))
                .collect()
        })
        .unwrap_or_default()
}
fn opt_str_map(v: &Value, key: &str) -> BTreeMap<String, Option<String>> {
    v.get(key)
        .and_then(Value::as_mapping)
        .map(|m| {
            m.iter()
                .filter_map(|(k, val)| {
                    let key = k.as_str()?.to_string();
                    Some((key, val.as_str().map(str::to_string)))
                })
                .collect()
        })
        .unwrap_or_default()
}

fn str_list(v: &Value, key: &str) -> Option<Vec<String>> {
    let seq = v.get(key)?.as_sequence()?;
    Some(
        seq.iter()
            .filter_map(|item| item.as_str().map(str::to_string))
            .collect(),
    )
}

fn cors_layer(v: &Value) -> Option<CorsLayer> {
    let raw = v.get("cors")?;
    if let Some(m) = raw.as_mapping() {
        return Some(CorsLayer::Headers(
            m.iter()
                .filter_map(|(k, val)| {
                    Some((k.as_str()?.to_string(), val.as_str().map(str::to_string)))
                })
                .collect(),
        ));
    }
    match boolean_value(raw) {
        Some(false) => Some(CorsLayer::Disabled),
        Some(true) => Some(CorsLayer::Headers(BTreeMap::new())),
        None => {
            if !raw.is_null() && !raw.as_str().is_some_and(|value| value.trim().is_empty()) {
                warn_unrecognized_config_value("cors");
            }
            None
        }
    }
}

/// Built-in Server-Side Includes extension list (IDEA.md "Server-Side
/// Includes (SSI)"). The `ssi_extensions` config key adds to this list, with
/// an empty list as the documented way to disable SSI entirely for a project
/// (see the merge in `load`).
pub fn builtin_ssi_extensions() -> Vec<String> {
    vec![".shtml".to_string()]
}

/// The `Server` response header's verbosity, mirroring Apache's
/// `ServerTokens` directive and its exact option set (IDEA.md "Default
/// security headers" → "`Server` header").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerTokens {
    Full,
    Os,
    Minor,
    Major,
    Min,
    Prod,
}

impl ServerTokens {
    /// Parses a config value case-insensitively. Apache's `ProductOnly` is
    /// accepted as the documented alias for `Prod`. An unrecognized value
    /// falls back to the `Full` default rather than failing startup, since
    /// a typo here must not take a local dev server down.
    pub fn parse(value: &str) -> Self {
        match value.trim().to_ascii_lowercase().as_str() {
            "os" => Self::Os,
            "minor" => Self::Minor,
            "major" => Self::Major,
            "min" => Self::Min,
            "prod" | "productonly" => Self::Prod,
            _ => Self::Full,
        }
    }

    /// Renders the `Server` header value for this verbosity level. `{os}`
    /// and `{arch}` come from the compile-time target triple constants, so
    /// they describe the binary that is actually running.
    pub fn header_value(self) -> String {
        let version = crate::support::version::VERSION;
        let os = std::env::consts::OS;
        let arch = std::env::consts::ARCH;
        let mut parts = version.split('.');
        let major = parts.next().unwrap_or("0");
        let minor = parts.next().unwrap_or("0");
        match self {
            Self::Full => format!("cashttpd/{version} ({os}; {arch})"),
            Self::Os => format!("cashttpd/{version} ({os})"),
            Self::Minor => format!("cashttpd/{major}.{minor}"),
            Self::Major => format!("cashttpd/{major}"),
            Self::Min => format!("cashttpd/{version}"),
            Self::Prod => "cashttpd".to_string(),
        }
    }
}

/// Built-in response headers set on every response unless the response
/// already carries them (IDEA.md "Default security headers"). `Server` is
/// part of this set so the `security_headers` override mechanism is the one
/// way to change or remove any default header, including it.
///
/// `Strict-Transport-Security` is included only when TLS is on — HSTS on a
/// plain-HTTP response is meaningless and actively wrong.
/// `Content-Security-Policy` and `X-XSS-Protection` are deliberately absent:
/// CSP needs per-project tuning to avoid breaking framework dev tooling, and
/// `X-XSS-Protection` is a removed browser feature. Both are addable through
/// `security_headers`.
pub fn builtin_security_headers(
    tls_enabled: bool,
    server_tokens: ServerTokens,
) -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    m.insert("Server".to_string(), server_tokens.header_value());
    m.insert("X-Content-Type-Options".to_string(), "nosniff".to_string());
    m.insert("X-Frame-Options".to_string(), "SAMEORIGIN".to_string());
    m.insert(
        "Referrer-Policy".to_string(),
        "no-referrer-when-downgrade".to_string(),
    );
    if tls_enabled {
        m.insert(
            "Strict-Transport-Security".to_string(),
            "max-age=31536000; includeSubDomains".to_string(),
        );
    }
    m
}

/// Built-in permissive CORS response headers (IDEA.md "Default security
/// headers" → "CORS"). Only the wildcard origin is unconditional; the
/// preflight `Access-Control-Allow-Methods`/`-Headers` echo is request-
/// dependent and is added by `crate::server::headers` at response time.
/// `Access-Control-Allow-Credentials` is deliberately absent — `true`
/// combined with a wildcard origin is invalid per the Fetch spec and
/// browsers reject the response outright.
pub fn builtin_cors_headers() -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    m.insert("Access-Control-Allow-Origin".to_string(), "*".to_string());
    m
}

/// Applies one override layer's `name -> value | null` map onto a resolved
/// header map: a value replaces or adds the header, and an empty/`null`
/// value removes it. Shared by `security_headers` and `cors`, which IDEA.md
/// documents as using the same override-merge pattern.
///
/// Matching against the built-in set is case-insensitive because HTTP field
/// names are (RFC 9110 §5.1) — `server: null` in a config file has to remove
/// the same header `Server` added, not add a second one. The built-in
/// spelling is kept when a key matches an existing one so the wire output
/// stays canonically cased.
fn merge_header_overrides(
    base: &mut BTreeMap<String, String>,
    overrides: &BTreeMap<String, Option<String>>,
) {
    for (name, value) in overrides {
        let existing = base
            .keys()
            .find(|k| k.eq_ignore_ascii_case(name))
            .cloned()
            .unwrap_or_else(|| name.clone());
        match value {
            Some(v) if !v.is_empty() => {
                base.insert(existing, v.clone());
            }
            _ => {
                base.remove(&existing);
            }
        }
    }
}

/// Built-in extension → interpreter command table (IDEA.md "Multi-language
/// script execution" → "Built-in table"). `script_handlers` config
/// (global then per-project) merges on top of this key-by-key — it never
/// wholesale-replaces it. The reserved value `exec` (used here for `.cgi`)
/// opts an extension into exec-directly mode, matching a `cgi-bin/` file.
pub fn builtin_script_handlers() -> BTreeMap<String, Option<String>> {
    let mut m = BTreeMap::new();
    m.insert("php".to_string(), Some("php-cgi".to_string()));
    m.insert("py".to_string(), Some("python3".to_string()));
    m.insert("pl".to_string(), Some("perl".to_string()));
    m.insert("lua".to_string(), Some("lua".to_string()));
    m.insert("rb".to_string(), Some("ruby".to_string()));
    m.insert("cgi".to_string(), Some("exec".to_string()));
    m
}

fn parse_layer(value: &Value) -> Layer {
    let tls_enabled = value
        .get("tls")
        .and_then(|t| b(t, "enabled", "tls.enabled"));
    let proxy_raw = value.get("proxy");
    let proxy = ProxyLayer {
        enabled: proxy_raw.and_then(|p| b(p, "enabled", "proxy.enabled")),
        kind: proxy_raw.and_then(|p| s(p, "type")),
        command: proxy_raw.and_then(|p| s(p, "command")),
        upstream: proxy_raw.and_then(|p| s(p, "upstream")),
        path_prefix: proxy_raw.and_then(|p| s(p, "path_prefix")),
    };
    let logging_raw = value.get("logging");
    let protocol_http = logging_raw
        .and_then(|logging| logging.get("protocol"))
        .and_then(|protocol| protocol.get("http"));
    let access_raw = protocol_http.and_then(|http| http.get("access"));
    let error_raw = protocol_http.and_then(|http| http.get("error"));
    let logging_access = LogStreamLayer {
        file: access_raw.and_then(|access| s(access, "file")),
        format: access_raw.and_then(|access| s(access, "format")),
        rotate: access_raw.and_then(|a| s(a, "rotate")),
    };
    let logging_error = LogStreamLayer {
        file: error_raw.and_then(|error| s(error, "file")),
        format: error_raw.and_then(|error| s(error, "format")),
        rotate: error_raw.and_then(|e| s(e, "rotate")),
    };
    let app_log_raw = logging_raw.and_then(|logging| logging.get("app_log"));
    let app_error_log_raw = logging_raw.and_then(|logging| logging.get("error_log"));
    let app_log = LogStreamLayer {
        file: app_log_raw.and_then(|app| s(app, "file")),
        format: None,
        rotate: app_log_raw.and_then(|app| s(app, "rotate")),
    };
    let app_error_log = LogStreamLayer {
        file: app_error_log_raw.and_then(|error| s(error, "file")),
        format: None,
        rotate: app_error_log_raw.and_then(|error| s(error, "rotate")),
    };
    let terminal_raw = value.get("terminal");
    let daemon_raw = value.get("daemon");
    let sidecar_raw = daemon_raw.and_then(|daemon| daemon.get("sidecar"));
    let sidecar_tokens = sidecar_raw
        .and_then(|sidecar| sidecar.get("token"))
        .and_then(Value::as_mapping)
        .into_iter()
        .flat_map(|mapping| mapping.iter())
        .filter_map(|(service, token)| {
            Some((
                service.as_str()?.to_string(),
                SecretString::from(token.as_str()?.to_string()),
            ))
        })
        .collect();
    let theme = theme_value(value, "theme");

    Layer {
        base_dir: path_val(value, "base_dir"),
        listen: s(value, "listen"),
        port: u16_val(value, "port"),
        log_dir: path_val(value, "log_dir"),
        debug: b(value, "debug", "debug"),
        fqdn: s(value, "fqdn"),
        tls_enabled,
        directory_listing: b(value, "directory_listing", "directory_listing"),
        mime_types: str_map(value, "mime_types"),
        script_handlers: opt_str_map(value, "script_handlers"),
        ssi_extensions: str_list(value, "ssi_extensions"),
        security_headers: opt_str_map(value, "security_headers"),
        server_tokens: s(value, "server_tokens"),
        cors: cors_layer(value),
        proxy,
        logging_access,
        logging_error,
        log_level: logging_raw.and_then(|logging| s(logging, "level")),
        log_rotate: logging_raw.and_then(|logging| s(logging, "rotate")),
        log_retention: logging_raw.and_then(|logging| string_setting(logging, "retention")),
        log_compress: logging_raw.and_then(|logging| b(logging, "compress", "logging.compress")),
        app_log,
        app_error_log,
        theme,
        output_color: terminal_raw.and_then(|terminal| b(terminal, "color", "terminal.color")),
        output_emoji: terminal_raw.and_then(|terminal| b(terminal, "emoji", "terminal.emoji")),
        shutdown_timeout_secs: daemon_raw
            .and_then(|daemon| daemon.get("shutdown_timeout"))
            .and_then(Value::as_u64),
        sidecar: SidecarLayer {
            enabled: sidecar_raw
                .and_then(|sidecar| b(sidecar, "enabled", "daemon.sidecar.enabled")),
            address: sidecar_raw.and_then(|sidecar| s(sidecar, "address")),
            port: sidecar_raw.and_then(|sidecar| u16_val(sidecar, "port")),
            tokens: sidecar_tokens,
        },
    }
}

fn default_port(tls_enabled: bool) -> u16 {
    if tls_enabled { 443 } else { 80 }
}

/// The fully resolved, concrete configuration `serve` actually runs with,
/// after applying CLI > env > per-project > global > built-in-default
/// precedence to every key in `Layer`.
#[derive(Debug, Clone)]
pub struct Resolved {
    pub base_dir: PathBuf,
    pub listen: String,
    pub port: u16,
    pub log_dir: PathBuf,
    pub debug: bool,
    pub fqdn: Option<String>,
    pub tls_enabled: bool,
    pub directory_listing: bool,
    pub mime_types: BTreeMap<String, String>,
    pub script_handlers: BTreeMap<String, Option<String>>,
    /// Extensions (leading dot included) whose responses get Server-Side
    /// Includes processing; empty disables SSI for this project.
    pub ssi_extensions: Vec<String>,
    /// The effective default response headers, already merged: built-in
    /// defaults (including `Server` and the TLS-conditional HSTS header)
    /// with the `security_headers` overrides applied and removals dropped.
    pub security_headers: BTreeMap<String, String>,
    /// Effective CORS response headers, or `None` when `cors: false`
    /// disabled them. The request-dependent preflight echo is added on top
    /// of this at response time by `crate::server::headers`.
    pub cors: Option<BTreeMap<String, String>>,
    pub proxy: ProxyLayer,
    pub logging_access_file: String,
    /// Access log format (`combined`, `common`, `nginx`, or `json`).
    pub logging_access_format: String,
    pub logging_access_rotate: String,
    /// Error log format (`standard` or `json`).
    pub logging_error_file: String,
    pub logging_error_format: String,
    pub logging_error_rotate: String,
    pub log_level: String,
    pub log_rotate: String,
    pub log_retention: String,
    pub log_compress: bool,
    pub app_log: LogOptions,
    pub app_error_log: LogOptions,
    /// User's persisted theme choice. `Auto` is resolved by the UI surface.
    pub theme: ThemePreference,
    /// Explicit setting for ANSI color, or `None` for terminal auto-detection.
    pub output_color: Option<bool>,
    /// Explicit setting for emoji output, or `None` for terminal auto-detection.
    pub output_emoji: Option<bool>,
    pub shutdown_timeout_secs: u64,
    pub sidecar_enabled: bool,
    pub sidecar_address: String,
    pub sidecar_port: Option<u16>,
    pub sidecar_tokens: BTreeMap<String, SecretString>,
    // The per-project config path is resolved here so a caller can report
    // which file a setting came from; the live-reload watcher derives the
    // same path independently via `config_paths` (which it must, since it
    // has to poll both files before any `Resolved` exists), so this copy has
    // no reader today. Kept because it is part of the resolved configuration
    // a future detailed configuration report can show verbatim.
    #[allow(dead_code)]
    pub project_config_path: PathBuf,
}

/// Derives `{derived_name}` from a `base_dir` (IDEA.md "Core behavior"):
/// the absolute path with every `/` replaced by `_`.
pub fn derived_name(base_dir: &Path) -> String {
    let resolved = base_dir
        .canonicalize()
        .unwrap_or_else(|_| base_dir.to_path_buf());
    let text = resolved.to_string_lossy().replace('\\', "/");
    let trimmed = text.trim_start_matches('/');
    if trimmed.is_empty() {
        "root".to_string()
    } else {
        trimmed.replace('/', "_")
    }
}

fn pick_string(cli: Option<&str>, env: &str) -> Option<String> {
    if let Some(v) = cli {
        return Some(v.to_string());
    }
    std::env::var(env).ok()
}

fn pick_bool_env(env: &str) -> Option<bool> {
    let value = std::env::var(env).ok()?;
    if value.trim().is_empty() {
        return None;
    }
    let parsed = crate::support::env::parse_bool(&value);
    if parsed.is_none() {
        warn_unrecognized_config_value(env);
    }
    parsed
}

fn pick_theme_env(env: &str) -> Option<ThemePreference> {
    let value = std::env::var(env).ok()?;
    if value.trim().is_empty() {
        return None;
    }
    let parsed = ThemePreference::parse(&value);
    if parsed.is_none() {
        warn_unrecognized_config_value(env);
    }
    parsed
}

fn log_format(
    project: Option<String>,
    global: Option<String>,
    default: &str,
    setting: &str,
) -> String {
    let value = project.or(global).unwrap_or_else(|| default.to_string());
    let normalized = value.trim().to_ascii_lowercase();
    let valid = if setting.ends_with(".access.format") {
        matches!(
            normalized.as_str(),
            "combined" | "common" | "nginx" | "json"
        )
    } else {
        matches!(normalized.as_str(), "standard" | "json")
    };
    if valid {
        normalized
    } else {
        warn_unrecognized_config_value(setting);
        default.to_string()
    }
}

fn log_file_name(
    project: Option<String>,
    global: Option<String>,
    default: String,
    setting: &str,
) -> String {
    let Some(value) = project.or(global) else {
        return default;
    };
    let safe = !value.is_empty()
        && value != "."
        && value != ".."
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'));
    if safe {
        value
    } else {
        warn_unrecognized_config_value(setting);
        default
    }
}

fn resolve_log_options(
    project: &LogStreamLayer,
    global: &LogStreamLayer,
    default_file: &str,
    default_rotate: &str,
    retention: &str,
    compress: bool,
    setting: &str,
) -> LogOptions {
    LogOptions {
        file: log_file_name(
            project.file.clone(),
            global.file.clone(),
            default_file.to_string(),
            &format!("{setting}.file"),
        ),
        rotate: project
            .rotate
            .clone()
            .or_else(|| global.rotate.clone())
            .unwrap_or_else(|| default_rotate.to_string()),
        format: "text".to_string(),
        retention: retention.to_string(),
        compress,
    }
}

mod app_reset_build {
    include!(concat!(env!("OUT_DIR"), "/app_reset.rs"));
}

const APP_RESET: bool = app_reset_build::APP_RESET;
const CASHTTPD_SPEC_VERSION: &str = app_reset_build::CASHTTPD_SPEC_VERSION;
const APP_RESET_CUTOFF: &str = app_reset_build::APP_RESET_CUTOFF;
const APP_RESET_FLOOR: &str = app_reset_build::APP_RESET_FLOOR;

fn effective_reset_cutoff(title: &str, requested: &str, now: &str, enabled: bool) -> String {
    if enabled && requested > title && requested <= now {
        requested.to_string()
    } else {
        title.to_string()
    }
}

fn active_reset_cutoff() -> String {
    let now = jiff::Timestamp::now().strftime("%Y%m%d%H%M").to_string();
    let cutoff = effective_reset_cutoff(CASHTTPD_SPEC_VERSION, APP_RESET_CUTOFF, &now, APP_RESET);
    if !APP_RESET_FLOOR.is_empty() && APP_RESET_FLOOR <= now.as_str() {
        cutoff.max(APP_RESET_FLOOR.to_string())
    } else {
        cutoff
    }
}

fn current_spec_version() -> String {
    active_reset_cutoff()
}

fn allowed_config_keys(path: &[String]) -> Option<&'static [&'static str]> {
    match path {
        [] => Some(&[
            "spec_version",
            "base_dir",
            "listen",
            "port",
            "log_dir",
            "debug",
            "fqdn",
            "tls",
            "directory_listing",
            "mime_types",
            "script_handlers",
            "ssi_extensions",
            "security_headers",
            "server_tokens",
            "cors",
            "proxy",
            "logging",
            "theme",
            "terminal",
            "daemon",
        ]),
        [a] if a == "tls" => Some(&["enabled"]),
        [a] if a == "proxy" => Some(&["enabled", "type", "command", "upstream", "path_prefix"]),
        [a] if a == "logging" => Some(&[
            "level",
            "rotate",
            "retention",
            "compress",
            "app_log",
            "error_log",
            "protocol",
        ]),
        [a, b] if a == "logging" && (b == "app_log" || b == "error_log") => {
            Some(&["file", "rotate"])
        }
        [a, b] if a == "logging" && b == "protocol" => None,
        [a, b, _service] if a == "logging" && b == "protocol" => None,
        [a, b, _service, _log] if a == "logging" && b == "protocol" => {
            Some(&["file", "format", "rotate"])
        }
        [a] if a == "terminal" => Some(&["color", "emoji"]),
        [a] if a == "daemon" => Some(&["shutdown_timeout", "sidecar"]),
        [a, b] if a == "daemon" && b == "sidecar" => Some(&["enabled", "address", "port", "token"]),
        [a, b, c] if a == "daemon" && b == "sidecar" && c == "token" => None,
        _ => None,
    }
}

fn prune_unknown_mapping(mapping: yaml_edit::Mapping, path: &mut Vec<String>) -> bool {
    let mut changed = false;
    for entry in mapping.entries().collect::<Vec<_>>() {
        let Some(key) = entry
            .key_node()
            .and_then(|node| node.as_scalar().map(|scalar| scalar.as_string()))
        else {
            continue;
        };
        let dynamic_values = matches!(path.as_slice(), [a] if a == "mime_types" || a == "script_handlers" || a == "security_headers" || a == "cors")
            || matches!(path.as_slice(), [a, b, c] if a == "daemon" && b == "sidecar" && c == "token");
        let dynamic_names = matches!(path.as_slice(), [a, b] if a == "logging" && b == "protocol")
            || matches!(path.as_slice(), [a, b, _] if a == "logging" && b == "protocol");
        let allowed = allowed_config_keys(path);
        if !dynamic_values
            && !dynamic_names
            && allowed.is_some_and(|keys| !keys.contains(&key.as_str()))
        {
            mapping.remove(key.as_str());
            changed = true;
            continue;
        }
        if dynamic_values {
            continue;
        }
        if let Some(yaml_edit::YamlNode::Mapping(child)) = entry.value_node() {
            path.push(key);
            changed |= prune_unknown_mapping(child, path);
            path.pop();
        }
    }
    changed
}

pub(crate) fn write_atomic_owner_only(path: &Path, contents: &str) -> io::Result<()> {
    use std::io::Write;
    static NEXT_TEMP: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "config path has no parent"))?;
    ensure_dir(parent)?;
    let (temporary, mut file) = loop {
        let serial = NEXT_TEMP.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let candidate = parent.join(format!(".config-{}-{serial}.tmp", std::process::id()));
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&candidate) {
            Ok(file) => break (candidate, file),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        }
    };
    let result = (|| {
        file.write_all(contents.as_bytes())?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temporary, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(temporary);
    }
    result
}

/// Locks one shared configuration or state file across independent processes.
pub fn with_file_lock<T>(path: &Path, operation: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    absolute_path(path)?.hash(&mut hasher);
    let lock_path = std::env::temp_dir().join(format!("cashttpd-{:016x}.lock", hasher.finish()));
    let file = loop {
        if let Some(file) = open_startup_lock_file(&lock_path)? {
            break file;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    };
    let result = operation();
    drop(file);
    result
}

fn normalize_config_file(path: &Path) -> io::Result<()> {
    with_file_lock(path, || normalize_config_file_locked(path))
}

fn normalize_config_file_locked(path: &Path) -> io::Result<()> {
    if !path.exists() {
        return Ok(());
    }
    let original = fs::read_to_string(path)?;
    let _: Value = serde_norway::from_str(&original).map_err(|error| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{}: {error}", path.display()),
        )
    })?;
    let document: yaml_edit::Document = original.parse().map_err(|error| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{}: {error}", path.display()),
        )
    })?;
    let changed = document
        .as_mapping()
        .is_some_and(|root| prune_unknown_mapping(root, &mut Vec::new()));
    if changed {
        let cleaned = document.to_string();
        let _: Value = serde_norway::from_str(&cleaned).map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{}: {error}", path.display()),
            )
        })?;
        let backup = path.with_extension("yaml.bak");
        write_atomic_owner_only(&backup, &original)?;
        write_atomic_owner_only(path, &cleaned)?;
    }
    Ok(())
}

fn normalize_existing_configs(global_path: &Path, project_path: &Path) -> io::Result<()> {
    normalize_config_file(global_path)?;
    if project_path != global_path {
        normalize_config_file(project_path)?;
    }
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
enum StartupResetOutcome {
    Current,
    Disabled { recorded: String },
    Reset { recorded: String },
}

fn recorded_spec_version(path: &Path) -> io::Result<Option<String>> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Ok(None);
    }
    let original = fs::read_to_string(path)?;
    let Ok(value) = serde_norway::from_str::<Value>(&original) else {
        return Ok(None);
    };
    Ok(value.get("spec_version").and_then(|value| {
        value
            .as_str()
            .map(str::to_string)
            .or_else(|| value.as_u64().map(|number| number.to_string()))
    }))
}

fn absolute_path(path: &Path) -> io::Result<PathBuf> {
    if let Ok(canonical) = path.canonicalize() {
        return Ok(canonical);
    }
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let mut normalized = PathBuf::new();
    for component in absolute.components() {
        match component {
            std::path::Component::Prefix(prefix) => normalized.push(prefix.as_os_str()),
            std::path::Component::RootDir => normalized.push(component.as_os_str()),
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                normalized.pop();
            }
            std::path::Component::Normal(part) => normalized.push(part),
        }
    }
    let mut ancestor = normalized.clone();
    let mut suffix = Vec::new();
    loop {
        if let Ok(canonical) = ancestor.canonicalize() {
            let mut resolved = canonical;
            for part in suffix.iter().rev() {
                resolved.push(part);
            }
            return Ok(resolved);
        }
        let Some(name) = ancestor.file_name().map(std::ffi::OsStr::to_owned) else {
            return Ok(normalized);
        };
        suffix.push(name);
        if !ancestor.pop() {
            return Ok(normalized);
        }
    }
}

fn external_configured_paths(paths: &[PathBuf], roots: &[PathBuf]) -> io::Result<Vec<PathBuf>> {
    let roots = roots
        .iter()
        .map(|root| absolute_path(root))
        .collect::<io::Result<Vec<_>>>()?;
    let mut external = Vec::new();
    for path in paths {
        let path = absolute_path(path)?;
        if !roots.iter().any(|root| path.starts_with(root)) && !external.contains(&path) {
            external.push(path);
        }
    }
    Ok(external)
}

fn apply_startup_reset(
    enabled: bool,
    first_run: bool,
    recorded: Option<&str>,
    cutoff: &str,
    roots: &[PathBuf],
    config_file: &Path,
) -> io::Result<StartupResetOutcome> {
    if first_run {
        return Ok(StartupResetOutcome::Current);
    }
    let recorded = recorded.unwrap_or("missing");
    let older = recorded
        .parse::<u64>()
        .ok()
        .zip(cutoff.parse::<u64>().ok())
        .is_none_or(|(recorded, cutoff)| recorded < cutoff);
    if !older {
        return Ok(StartupResetOutcome::Current);
    }
    if !enabled {
        return Ok(StartupResetOutcome::Disabled {
            recorded: recorded.to_string(),
        });
    }
    crate::platform::paths::reset_app_directories_at(roots, config_file)?;
    Ok(StartupResetOutcome::Reset {
        recorded: recorded.to_string(),
    })
}

fn configured_external_paths(args: &[String], roots: &[PathBuf]) -> io::Result<Vec<PathBuf>> {
    let cli = crate::server::parse_cli_overrides(args);
    let (global_path, project_path) = config_paths(&cli);
    let global_log = read_layer(&global_path)
        .ok()
        .and_then(|layer| layer.log_dir);
    let project_log = read_layer(&project_path)
        .ok()
        .and_then(|layer| layer.log_dir);
    let log_dir = cli
        .log_dir
        .or_else(|| std::env::var_os("CASHTTPD_LOG_DIR").map(PathBuf::from))
        .or(project_log)
        .or(global_log)
        .unwrap_or_else(crate::platform::paths::log_dir);
    let mut paths = vec![log_dir];
    if let Some(config_path) = cli.config_path {
        paths.push(config_path);
    }
    external_configured_paths(&paths, roots)
}

/// Runs the build-time app reset before dispatching the normal application UI.
pub fn startup_step_zero(args: &[String]) -> io::Result<()> {
    let config_dir = crate::platform::paths::config_dir();
    let _lock = acquire_startup_lock(&config_dir)?;
    let config_path = config_dir.join("config.yaml");
    let cli = crate::server::parse_cli_overrides(args);
    let recorded = recorded_spec_version(&config_path)?;
    let first_run =
        recorded.is_none() && !directory_has_stored_file(&crate::platform::paths::data_dir())?;
    let roots = [
        config_dir.clone(),
        crate::platform::paths::data_dir(),
        crate::platform::paths::log_dir(),
    ];
    let external_config = if let Some(path) = cli.config_path {
        (!external_configured_paths(std::slice::from_ref(&path), &roots)?.is_empty())
            .then_some(path)
    } else {
        None
    };
    let recorded_number = recorded.as_deref().unwrap_or("missing").parse::<u64>().ok();
    let cutoff = active_reset_cutoff();
    let cutoff_number = cutoff.parse::<u64>().ok();
    let reset_enabled = APP_RESET || !APP_RESET_FLOOR.is_empty();
    let external = if reset_enabled
        && !first_run
        && recorded_number
            .zip(cutoff_number)
            .is_none_or(|(recorded, cutoff)| recorded < cutoff)
    {
        configured_external_paths(args, &roots)?
    } else {
        Vec::new()
    };
    match apply_startup_reset(
        reset_enabled,
        first_run,
        recorded.as_deref(),
        &cutoff,
        &roots,
        &config_path,
    )? {
        StartupResetOutcome::Current => {}
        StartupResetOutcome::Disabled { recorded } => eprintln!(
            "WARN: install specification {recorded} is older than reset cutoff {cutoff}; app_reset is not set"
        ),
        StartupResetOutcome::Reset { recorded } => {
            let preserved = if external.is_empty() {
                String::new()
            } else {
                format!(
                    "; configured paths outside app directories were left untouched: {}",
                    external
                        .iter()
                        .map(|path| path.display().to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            };
            eprintln!(
                "WARN: install reset from specification {recorded} to {cutoff}; app config, data, default log, and config backup files were deleted; ssl/, tor/ and i2p/ were kept; no backup remains{preserved}"
            );
            ensure_dir(&config_dir)?;
            write_owner_only(&config_path, &default_config_yaml())?;
            if let Some(path) = &external_config {
                update_external_spec_record(path, &current_spec_version())?;
            }
        }
    }
    migrations::run(&config_path, migrations::MIGRATION_STEPS)?;
    Ok(())
}

fn acquire_startup_lock(config_dir: &Path) -> io::Result<fs::File> {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    absolute_path(config_dir)?.hash(&mut hasher);
    let lock_path = std::env::temp_dir().join(format!("cashttpd-{:016x}.lock", hasher.finish()));
    loop {
        if let Some(file) = open_startup_lock_file(&lock_path)? {
            return Ok(file);
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

fn open_startup_lock_file(path: &Path) -> io::Result<Option<fs::File>> {
    let mut options = fs::OpenOptions::new();
    options.create(true).read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.open(path)?;
    match file.try_lock() {
        Ok(()) => Ok(Some(file)),
        Err(std::fs::TryLockError::WouldBlock) => Ok(None),
        Err(std::fs::TryLockError::Error(error)) => Err(error),
    }
}

fn directory_has_stored_file(path: &Path) -> io::Result<bool> {
    let entries = match fs::read_dir(path) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error),
    };
    for entry in entries {
        let entry = entry?;
        let entry_path = entry.path();
        let metadata = fs::symlink_metadata(&entry_path)?;
        if metadata.file_type().is_symlink() || metadata.is_file() {
            return Ok(true);
        }
        if metadata.is_dir() && directory_has_stored_file(&entry_path)? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn update_external_spec_record(path: &Path, version: &str) -> io::Result<()> {
    with_file_lock(path, || update_external_spec_record_locked(path, version))
}

fn update_external_spec_record_locked(path: &Path, version: &str) -> io::Result<()> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Ok(());
    }
    let content = fs::read_to_string(path)?;
    let mut found = false;
    let mut updated = String::new();
    for line in content.split_inclusive('\n') {
        let (body, ending) = line.strip_suffix('\n').map_or((line, ""), |body| {
            (body.strip_suffix('\r').unwrap_or(body), "\n")
        });
        let ending = if line.ends_with("\r\n") {
            "\r\n"
        } else {
            ending
        };
        if !body.starts_with(' ') && !body.starts_with('\t') && body.starts_with("spec_version:") {
            let comment = body
                .find(" #")
                .map(|index| &body[index..])
                .unwrap_or_default();
            updated.push_str(&format!("spec_version: \"{version}\"{comment}{ending}"));
            found = true;
        } else {
            updated.push_str(body);
            updated.push_str(ending);
        }
    }
    if !found {
        let ending = if content.contains("\r\n") {
            "\r\n"
        } else {
            "\n"
        };
        updated.insert_str(0, &format!("spec_version: \"{version}\"{ending}"));
    }
    if updated != content {
        write_atomic_owner_only(path, &updated)?;
    }
    Ok(())
}

fn default_config_yaml() -> String {
    let mut value: Value = serde_norway::from_str(crate::assets::DEFAULT_CONFIG_YAML)
        .expect("embedded default config must be valid YAML");
    if let Value::Mapping(root) = &mut value {
        root.insert("spec_version".into(), current_spec_version().into());
    }
    serde_norway::to_string(&value).expect("embedded default config must serialize")
}

fn read_layer(path: &Path) -> io::Result<Layer> {
    if !path.exists() {
        return Ok(Layer::default());
    }
    let text = fs::read_to_string(path)?;
    if text.trim().is_empty() {
        return Ok(Layer::default());
    }
    let value: Value = serde_norway::from_str(&text).map_err(|err| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{}: {err}", path.display()),
        )
    })?;
    Ok(parse_layer(&value))
}

#[cfg(unix)]
fn write_owner_only(path: &Path, contents: &str) -> io::Result<()> {
    write_atomic_owner_only(path, contents)
}

#[cfg(not(unix))]
fn write_owner_only(path: &Path, contents: &str) -> io::Result<()> {
    write_atomic_owner_only(path, contents)
}

fn ensure_dir(path: &Path) -> io::Result<()> {
    fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// CLI-flag values actually supplied on this invocation (highest-precedence
/// layer, per IDEA.md's "CLI flag > env > per-project > global > default").
#[derive(Debug, Default, Clone)]
pub struct CliOverrides {
    pub base_dir: Option<PathBuf>,
    pub listen: Option<String>,
    pub port: Option<u16>,
    pub log_dir: Option<PathBuf>,
    pub debug: Option<bool>,
    pub fqdn: Option<String>,
    pub config_path: Option<PathBuf>,
    pub color: Option<bool>,
}

/// The presentation preferences that CLI and TUI surfaces share.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UiPreferences {
    pub theme: ThemePreference,
    pub color: Option<bool>,
    pub emoji: Option<bool>,
}

/// Loads and normalizes persisted UI preferences without creating config files.
pub fn load_ui_preferences(cli: &CliOverrides) -> io::Result<UiPreferences> {
    let (global_path, project_path) = config_paths(cli);
    normalize_existing_configs(&global_path, &project_path)?;
    let resolved = load(cli, false)?;
    Ok(UiPreferences {
        theme: resolved.theme,
        color: resolved.output_color,
        emoji: resolved.output_emoji,
    })
}

/// Persists a theme choice in the active configuration layer while retaining
/// every other setting already present in that YAML file.
pub fn save_ui_theme(cli: &CliOverrides, theme: ThemePreference) -> io::Result<()> {
    let (global_path, project_path) = config_paths(cli);
    normalize_existing_configs(&global_path, &project_path)?;
    save_ui_theme_to_paths(&global_path, &project_path, theme)
}

fn save_ui_theme_to_paths(
    global_path: &Path,
    project_path: &Path,
    theme: ThemePreference,
) -> io::Result<()> {
    let target =
        if read_layer(project_path)?.theme.is_some() || read_layer(global_path)?.theme.is_none() {
            project_path
        } else {
            global_path
        };
    with_file_lock(target, || {
        save_ui_theme_to_paths_locked(global_path, project_path, theme)
    })
}

fn save_ui_theme_to_paths_locked(
    global_path: &Path,
    project_path: &Path,
    theme: ThemePreference,
) -> io::Result<()> {
    let project_has_theme = read_layer(project_path)?.theme.is_some();
    let global_has_theme = read_layer(global_path)?.theme.is_some();
    let path = if project_has_theme || !global_has_theme {
        project_path.to_path_buf()
    } else {
        global_path.to_path_buf()
    };

    if let Some(parent) = path.parent() {
        ensure_dir(parent)?;
    }
    let mut root = if path.exists() {
        let text = fs::read_to_string(&path)?;
        if text.trim().is_empty() {
            serde_norway::Mapping::new()
        } else {
            match serde_norway::from_str::<Value>(&text).map_err(|error| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("{}: {error}", path.display()),
                )
            })? {
                Value::Mapping(mapping) => mapping,
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "{}: configuration root must be a YAML mapping",
                            path.display()
                        ),
                    ));
                }
            }
        }
    } else {
        serde_norway::Mapping::new()
    };
    root.entry("spec_version".into())
        .or_insert_with(|| current_spec_version().into());
    root.insert(
        "theme".into(),
        match theme {
            ThemePreference::Dark => "dark",
            ThemePreference::Light => "light",
            ThemePreference::Auto => "auto",
        }
        .into(),
    );
    let contents = serde_norway::to_string(&Value::Mapping(root))
        .map_err(|error| io::Error::other(error.to_string()))?;
    write_atomic_owner_only(&path, &contents)
}

fn autogenerated_yaml(resolved: &Resolved) -> String {
    let mut root = serde_norway::Mapping::new();
    root.insert("spec_version".into(), current_spec_version().into());
    root.insert(
        "base_dir".into(),
        resolved.base_dir.to_string_lossy().to_string().into(),
    );
    root.insert("listen".into(), resolved.listen.clone().into());
    root.insert("port".into(), (resolved.port as u64).into());
    root.insert(
        "log_dir".into(),
        resolved.log_dir.to_string_lossy().to_string().into(),
    );
    root.insert("debug".into(), resolved.debug.into());
    if let Some(fqdn) = &resolved.fqdn {
        root.insert("fqdn".into(), fqdn.clone().into());
    }
    let mut tls = serde_norway::Mapping::new();
    tls.insert("enabled".into(), resolved.tls_enabled.into());
    root.insert("tls".into(), Value::Mapping(tls));
    root.insert(
        "directory_listing".into(),
        resolved.directory_listing.into(),
    );
    root.insert(
        "theme".into(),
        match resolved.theme {
            ThemePreference::Dark => "dark",
            ThemePreference::Light => "light",
            ThemePreference::Auto => "auto",
        }
        .into(),
    );
    let mut terminal = serde_norway::Mapping::new();
    if let Some(color) = resolved.output_color {
        terminal.insert("color".into(), color.into());
    }
    if let Some(emoji) = resolved.output_emoji {
        terminal.insert("emoji".into(), emoji.into());
    }
    if !terminal.is_empty() {
        root.insert("terminal".into(), Value::Mapping(terminal));
    }
    let mut logging = serde_norway::Mapping::new();
    logging.insert("level".into(), resolved.log_level.clone().into());
    logging.insert("rotate".into(), resolved.log_rotate.clone().into());
    logging.insert("retention".into(), resolved.log_retention.clone().into());
    logging.insert("compress".into(), resolved.log_compress.into());
    let mut app = serde_norway::Mapping::new();
    app.insert("file".into(), resolved.app_log.file.clone().into());
    app.insert("rotate".into(), resolved.app_log.rotate.clone().into());
    logging.insert("app_log".into(), Value::Mapping(app));
    let mut error = serde_norway::Mapping::new();
    error.insert("file".into(), resolved.app_error_log.file.clone().into());
    error.insert(
        "rotate".into(),
        resolved.app_error_log.rotate.clone().into(),
    );
    logging.insert("error_log".into(), Value::Mapping(error));
    let mut access = serde_norway::Mapping::new();
    access.insert("file".into(), resolved.logging_access_file.clone().into());
    access.insert(
        "format".into(),
        resolved.logging_access_format.clone().into(),
    );
    access.insert(
        "rotate".into(),
        resolved.logging_access_rotate.clone().into(),
    );
    let mut protocol_error = serde_norway::Mapping::new();
    protocol_error.insert("file".into(), resolved.logging_error_file.clone().into());
    protocol_error.insert(
        "format".into(),
        resolved.logging_error_format.clone().into(),
    );
    protocol_error.insert(
        "rotate".into(),
        resolved.logging_error_rotate.clone().into(),
    );
    let mut http = serde_norway::Mapping::new();
    http.insert("access".into(), Value::Mapping(access));
    http.insert("error".into(), Value::Mapping(protocol_error));
    let mut protocol = serde_norway::Mapping::new();
    protocol.insert("http".into(), Value::Mapping(http));
    logging.insert("protocol".into(), Value::Mapping(protocol));
    root.insert("logging".into(), Value::Mapping(logging));
    let mut daemon = serde_norway::Mapping::new();
    daemon.insert(
        "shutdown_timeout".into(),
        resolved.shutdown_timeout_secs.into(),
    );
    let mut sidecar = serde_norway::Mapping::new();
    sidecar.insert("enabled".into(), resolved.sidecar_enabled.into());
    sidecar.insert("address".into(), resolved.sidecar_address.clone().into());
    if let Some(port) = resolved.sidecar_port {
        sidecar.insert("port".into(), (port as u64).into());
    }
    daemon.insert("sidecar".into(), Value::Mapping(sidecar));
    root.insert("daemon".into(), Value::Mapping(daemon));
    serde_norway::to_string(&Value::Mapping(root)).unwrap_or_default()
}

/// Derives the two file paths `load()` reads (global config, then the
/// active per-project config) from `cli`, without touching the filesystem.
/// Factored out so `crate::server::run`'s live-reload mtime watcher can
/// poll the exact same two files `load()` itself will re-read on the next
/// call, rather than re-deriving (and risking drift from) this logic.
pub fn config_paths(cli: &CliOverrides) -> (PathBuf, PathBuf) {
    let config_dir = crate::platform::paths::config_dir();
    let projects_dir = config_dir.join("projects");
    let global_path = config_dir.join("config.yaml");

    // base_dir is resolved before the project config can be located (its
    // filename is derived from base_dir) — CLI > env > default "."; the
    // project config's own `base_dir` key (if present) can still override
    // once loaded (see `load`), but that override never changes *which*
    // file is the active per-project config for this invocation.
    let base_dir_str = pick_string(
        cli.base_dir.as_deref().and_then(|p| p.to_str()),
        "CASHTTPD_BASE_DIR",
    );
    let mut base_dir = base_dir_str
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    base_dir = base_dir.canonicalize().unwrap_or(base_dir);

    let name = derived_name(&base_dir);
    let project_path = cli
        .config_path
        .clone()
        .unwrap_or_else(|| projects_dir.join(format!("{name}.yaml")));
    (global_path, project_path)
}

/// Loads and merges the effective configuration for `serve`/`--config-test`,
/// autogenerating the global and per-project config files on first run when
/// `autogenerate` is true (skipped for `--config-test`, which must never
/// write to disk).
pub fn load(cli: &CliOverrides, autogenerate: bool) -> io::Result<Resolved> {
    let config_dir = crate::platform::paths::config_dir();
    let projects_dir = config_dir.join("projects");
    if autogenerate {
        ensure_dir(&config_dir)?;
        ensure_dir(&projects_dir)?;
    }

    let (global_path, project_path) = config_paths(cli);
    if autogenerate {
        normalize_existing_configs(&global_path, &project_path)?;
    }
    let global = read_layer(&global_path)?;

    let base_dir_str = pick_string(
        cli.base_dir.as_deref().and_then(|p| p.to_str()),
        "CASHTTPD_BASE_DIR",
    );
    let mut base_dir = base_dir_str
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    base_dir = base_dir.canonicalize().unwrap_or(base_dir);

    let mut project = read_layer(&project_path)?;

    if cli.base_dir.is_none()
        && std::env::var("CASHTTPD_BASE_DIR").is_err()
        && let Some(p) = project.base_dir.take()
    {
        base_dir = p.canonicalize().unwrap_or(p);
    }

    let listen = pick_string(cli.listen.as_deref(), "CASHTTPD_LISTEN")
        .or_else(|| project.listen.clone())
        .or_else(|| global.listen.clone())
        .unwrap_or_else(|| "::".to_string());

    let log_dir = cli
        .log_dir
        .clone()
        .or_else(|| std::env::var_os("CASHTTPD_LOG_DIR").map(PathBuf::from))
        .or_else(|| project.log_dir.clone())
        .or_else(|| global.log_dir.clone())
        .unwrap_or_else(crate::platform::paths::log_dir);

    let debug = cli
        .debug
        .or_else(|| pick_bool_env("CASHTTPD_DEBUG"))
        .or(project.debug)
        .or(global.debug)
        .unwrap_or(false);

    let fqdn = pick_string(cli.fqdn.as_deref(), "CASHTTPD_FQDN")
        .or_else(|| project.fqdn.clone())
        .or_else(|| global.fqdn.clone());

    let tls_enabled = pick_bool_env("CASHTTPD_TLS_ENABLED")
        .or(project.tls_enabled)
        .or(global.tls_enabled)
        .unwrap_or(false);

    let port = cli
        .port
        .or_else(|| {
            std::env::var("CASHTTPD_PORT")
                .ok()
                .and_then(|v| v.parse().ok())
        })
        .or(project.port)
        .or(global.port)
        .unwrap_or_else(|| default_port(tls_enabled));

    let directory_listing = pick_bool_env("CASHTTPD_DIRECTORY_LISTING")
        .or(project.directory_listing)
        .or(global.directory_listing)
        .unwrap_or(false);

    let mut mime_types = global.mime_types.clone();
    mime_types.extend(project.mime_types.clone());

    let mut script_handlers = builtin_script_handlers();
    script_handlers.extend(global.script_handlers.clone());
    script_handlers.extend(project.script_handlers.clone());

    // `ssi_extensions` *adds* to the built-in set rather than replacing it,
    // with the one special case IDEA.md calls out explicitly: an empty list
    // disables SSI entirely, so it clears the set instead of being a no-op
    // union. Later layers still apply after a clear, which is what lets a
    // project re-enable SSI over a global `ssi_extensions: []`.
    let mut ssi_extensions = builtin_ssi_extensions();
    for layer in [&global.ssi_extensions, &project.ssi_extensions] {
        let Some(list) = layer else { continue };
        if list.is_empty() {
            ssi_extensions.clear();
            continue;
        }
        // Every entry is normalized to a leading dot and lowercased so
        // `shtml`, `.shtml`, and `.SHTML` all name the same extension, and
        // a repeat across layers collapses instead of accumulating.
        for ext in list {
            let ext = ext.trim().to_ascii_lowercase();
            let ext = if ext.starts_with('.') {
                ext
            } else {
                format!(".{ext}")
            };
            if !ssi_extensions.contains(&ext) {
                ssi_extensions.push(ext);
            }
        }
    }

    let server_tokens = pick_string(None, "CASHTTPD_SERVER_TOKENS")
        .or_else(|| project.server_tokens.clone())
        .or_else(|| global.server_tokens.clone())
        .map(|v| ServerTokens::parse(&v))
        .unwrap_or(ServerTokens::Full);

    let mut security_headers = builtin_security_headers(tls_enabled, server_tokens);
    merge_header_overrides(&mut security_headers, &global.security_headers);
    merge_header_overrides(&mut security_headers, &project.security_headers);

    // An explicit `cors: false` at either layer disables CORS; the
    // per-project layer still wins, so a project can re-enable it over a
    // global `false` by supplying its own header map.
    let cors = match (global.cors.clone(), project.cors.clone()) {
        (_, Some(CorsLayer::Disabled)) | (Some(CorsLayer::Disabled), None) => None,
        (global_cors, project_cors) => {
            let mut headers = builtin_cors_headers();
            if let Some(CorsLayer::Headers(overrides)) = global_cors {
                merge_header_overrides(&mut headers, &overrides);
            }
            if let Some(CorsLayer::Headers(overrides)) = project_cors {
                merge_header_overrides(&mut headers, &overrides);
            }
            Some(headers)
        }
    };

    let proxy = ProxyLayer {
        enabled: project.proxy.enabled.or(global.proxy.enabled),
        kind: project
            .proxy
            .kind
            .clone()
            .or_else(|| global.proxy.kind.clone()),
        command: project
            .proxy
            .command
            .clone()
            .or_else(|| global.proxy.command.clone()),
        upstream: project
            .proxy
            .upstream
            .clone()
            .or_else(|| global.proxy.upstream.clone()),
        path_prefix: project
            .proxy
            .path_prefix
            .clone()
            .or_else(|| global.proxy.path_prefix.clone()),
    };

    let log_name = derived_name(&base_dir);
    let logging_access_file = log_file_name(
        project.logging_access.file.clone(),
        global.logging_access.file.clone(),
        format!("{log_name}_access.log"),
        "log.protocol.http.access.file",
    );
    let logging_error_file = log_file_name(
        project.logging_error.file.clone(),
        global.logging_error.file.clone(),
        format!("{log_name}_error.log"),
        "log.protocol.http.error.file",
    );
    let logging_access_format = log_format(
        project.logging_access.format.clone(),
        global.logging_access.format.clone(),
        "combined",
        "logging.protocol.http.access.format",
    );
    let logging_error_format = log_format(
        project.logging_error.format.clone(),
        global.logging_error.format.clone(),
        "standard",
        "logging.protocol.http.error.format",
    );
    let log_rotate = project
        .log_rotate
        .clone()
        .or_else(|| global.log_rotate.clone())
        .unwrap_or_else(|| "weekly,50MB".to_string());
    let log_retention = project
        .log_retention
        .clone()
        .or_else(|| global.log_retention.clone())
        .unwrap_or_else(|| "0".to_string());
    let log_compress = project.log_compress.or(global.log_compress).unwrap_or(true);
    let logging_error_rotate = project
        .logging_error
        .rotate
        .clone()
        .or_else(|| global.logging_error.rotate.clone())
        .unwrap_or_else(|| log_rotate.clone());
    let logging_access_rotate = project
        .logging_access
        .rotate
        .clone()
        .or_else(|| global.logging_access.rotate.clone())
        .unwrap_or_else(|| log_rotate.clone());
    let log_level = project
        .log_level
        .clone()
        .or_else(|| global.log_level.clone())
        .unwrap_or_else(|| "info".to_string())
        .to_ascii_lowercase();
    let log_level = if matches!(log_level.as_str(), "debug" | "info" | "warn" | "error") {
        log_level
    } else {
        warn_unrecognized_config_value("logging.level");
        "warn".to_string()
    };
    let app_log = resolve_log_options(
        &project.app_log,
        &global.app_log,
        "app.log",
        &log_rotate,
        &log_retention,
        log_compress,
        "logging.app_log",
    );
    let app_error_log = resolve_log_options(
        &project.app_error_log,
        &global.app_error_log,
        "error.log",
        &log_rotate,
        &log_retention,
        log_compress,
        "logging.error_log",
    );
    let theme = pick_theme_env("CASHTTPD_THEME")
        .or(project.theme)
        .or(global.theme)
        .unwrap_or_default();
    let output_color = cli
        .color
        .or_else(|| pick_bool_env("CASHTTPD_OUTPUT_COLOR"))
        .or(project.output_color)
        .or(global.output_color);
    let output_emoji = pick_bool_env("CASHTTPD_OUTPUT_EMOJI")
        .or(project.output_emoji)
        .or(global.output_emoji);
    let shutdown_timeout_secs = project
        .shutdown_timeout_secs
        .or(global.shutdown_timeout_secs)
        .unwrap_or(30);
    let sidecar_enabled = project
        .sidecar
        .enabled
        .or(global.sidecar.enabled)
        .unwrap_or(false);
    let sidecar_address = project
        .sidecar
        .address
        .clone()
        .or_else(|| global.sidecar.address.clone())
        .unwrap_or_else(|| "127.0.0.1".to_string());
    let sidecar_port = project.sidecar.port.or(global.sidecar.port);
    let mut sidecar_tokens = global.sidecar.tokens.clone();
    sidecar_tokens.extend(project.sidecar.tokens.clone());

    let resolved = Resolved {
        base_dir,
        listen,
        port,
        log_dir,
        debug,
        fqdn,
        tls_enabled,
        directory_listing,
        mime_types,
        script_handlers,
        ssi_extensions,
        security_headers,
        cors,
        proxy,
        logging_access_file,
        logging_access_format,
        logging_access_rotate,
        logging_error_file,
        logging_error_format,
        logging_error_rotate,
        log_level,
        log_rotate,
        log_retention,
        log_compress,
        app_log,
        app_error_log,
        theme,
        output_color,
        output_emoji,
        shutdown_timeout_secs,
        sidecar_enabled,
        sidecar_address,
        sidecar_port,
        sidecar_tokens,
        project_config_path: project_path.clone(),
    };

    if autogenerate {
        with_file_lock(&global_path, || {
            if !global_path.exists() {
                write_owner_only(&global_path, &default_config_yaml())?;
            }
            Ok(())
        })?;
        with_file_lock(&project_path, || {
            if !project_path.exists() {
                write_owner_only(&project_path, &autogenerated_yaml(&resolved))?;
            }
            Ok(())
        })?;
    }

    Ok(resolved)
}

/// Parse and resolve the effective configuration without touching sockets
/// or running state — backs `--config-test` / `-t` (AI.md PART 14
/// "Signals & Lifecycle"). It reads every applicable configuration layer,
/// applies normal precedence, and validates cross-field requirements without
/// creating or modifying files.
pub fn validate(cli: &CliOverrides) -> Result<(), String> {
    let resolved = load(cli, false).map_err(|err| err.to_string())?;
    validate_resolved(&resolved)
}

pub fn validate_resolved(resolved: &Resolved) -> Result<(), String> {
    if resolved.listen.trim().is_empty() {
        return Err(crate::common::i18n::text("config.error.listen_empty").to_string());
    }
    if resolved.tls_enabled && resolved.fqdn.as_deref().unwrap_or("").trim().is_empty() {
        return Err(crate::common::i18n::text("config.error.tls_fqdn_required").to_string());
    }
    if !matches!(
        resolved.log_level.as_str(),
        "debug" | "info" | "warn" | "error"
    ) {
        return Err(crate::common::i18n::text("config.error.log_level_invalid").to_string());
    }
    let log_files = [
        resolved.app_log.file.as_str(),
        resolved.app_error_log.file.as_str(),
        resolved.logging_access_file.as_str(),
        resolved.logging_error_file.as_str(),
    ];
    if !log_file_names_unique(log_files) {
        return Err(crate::common::i18n::text("config.error.log_files_not_unique").to_string());
    }
    if resolved.sidecar_enabled {
        if resolved.sidecar_port.is_none() {
            return Err(
                crate::common::i18n::text("config.error.sidecar_port_required").to_string(),
            );
        }
        resolved
            .sidecar_address
            .parse::<std::net::IpAddr>()
            .map_err(|_| {
                crate::common::i18n::text("config.error.sidecar_address_invalid").to_string()
            })?;
        if let Some(service) = resolved
            .sidecar_tokens
            .keys()
            .find(|service| !matches!(service.as_str(), "prometheus" | "grafana" | "loki"))
        {
            return Err(crate::common::i18n::message(
                "config.error.sidecar_service_unsupported",
                &[("service", service)],
            ));
        }
        if let Some(service) = resolved
            .sidecar_tokens
            .iter()
            .find_map(|(service, token)| token.expose_secret().trim().is_empty().then_some(service))
        {
            return Err(crate::common::i18n::message(
                "config.error.sidecar_token_empty",
                &[("service", service)],
            ));
        }
    }

    Ok(())
}

fn log_file_names_unique(files: [&str; 4]) -> bool {
    files
        .iter()
        .enumerate()
        .all(|(index, file)| !files[..index].contains(file))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn unique_dir(name: &str) -> PathBuf {
        crate::common::test_support::unique_dir(&format!("cfg-{name}"))
    }

    #[test]
    fn normalization_preserves_an_older_spec_version_until_startup_reset() {
        let dir = unique_dir("old-config");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.yaml");
        let original = "spec_version: 202612310625\nport: 8123\n";
        fs::write(&path, original).unwrap();
        normalize_config_file(&path).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), original);
        assert!(!path.with_extension("yaml.bak").exists());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn old_template_version_is_not_migrated_to_spec_version() {
        let dir = unique_dir("old-template-key");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.yaml");
        fs::write(&path, "template_version: 202612310625\nport: 8123\n").unwrap();
        assert_eq!(recorded_spec_version(&path).unwrap(), None);
        normalize_config_file(&path).unwrap();
        let cleaned = fs::read_to_string(&path).unwrap();
        assert!(!cleaned.contains("template_version"));
        assert!(!cleaned.contains("spec_version"));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn first_run_default_config_records_the_current_spec_version() {
        let value: Value = serde_norway::from_str(&default_config_yaml()).unwrap();
        assert_eq!(
            value.get("spec_version").and_then(Value::as_str),
            Some(current_spec_version().as_str())
        );
    }

    #[test]
    fn startup_lock_releases_after_the_guard_drops() {
        let dir = unique_dir("startup-lock");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("startup.lock");
        let first = open_startup_lock_file(&path).unwrap().unwrap();
        assert!(open_startup_lock_file(&path).unwrap().is_none());
        drop(first);
        assert!(open_startup_lock_file(&path).unwrap().is_some());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn file_lock_waits_for_a_writer_and_then_allows_another_instance() {
        let dir = unique_dir("shared-file-lock");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.yaml");
        let (held_tx, held_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let first_path = path.clone();
        let first = std::thread::spawn(move || {
            with_file_lock(&first_path, || {
                held_tx.send(()).unwrap();
                release_rx.recv().unwrap();
                Ok(())
            })
        });
        held_rx.recv().unwrap();
        let (second_started_tx, second_started_rx) = std::sync::mpsc::channel();
        let (second_done_tx, second_done_rx) = std::sync::mpsc::channel();
        let second_path = path.clone();
        let second = std::thread::spawn(move || {
            second_started_tx.send(()).unwrap();
            with_file_lock(&second_path, || {
                second_done_tx.send(()).unwrap();
                Ok(())
            })
        });
        second_started_rx.recv().unwrap();
        assert!(
            second_done_rx
                .recv_timeout(std::time::Duration::from_millis(50))
                .is_err()
        );
        release_tx.send(()).unwrap();
        second_done_rx
            .recv_timeout(std::time::Duration::from_secs(2))
            .unwrap();
        first.join().unwrap().unwrap();
        second.join().unwrap().unwrap();
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn reset_updates_only_the_spec_record_in_an_external_config() {
        let dir = unique_dir("external-reset-record");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("custom.yaml");
        let original =
            "# keep this comment\nspec_version: 202001010000 # keep this note\nport: 8123\n";
        fs::write(&path, original).unwrap();
        update_external_spec_record(&path, "202612312214").unwrap();
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            "# keep this comment\nspec_version: \"202612312214\" # keep this note\nport: 8123\n"
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn future_reset_cutoff_is_dormant_until_its_timestamp() {
        assert_eq!(
            effective_reset_cutoff("202612310843", "202701010000", "202612311200", true),
            "202612310843"
        );
        assert_eq!(
            effective_reset_cutoff("202612310843", "202701010000", "202701010000", true),
            "202701010000"
        );
        assert_eq!(
            effective_reset_cutoff("202612310843", "202701010000", "202701010001", false),
            "202612310843"
        );
    }

    #[test]
    fn external_configured_paths_are_reported_without_being_app_owned() {
        let dir = unique_dir("external-reset-paths");
        let app = dir.join("app");
        let custom_log = dir.join("custom-logs");
        fs::create_dir_all(&app).unwrap();
        let external = external_configured_paths(
            &[app.join("config.yaml"), custom_log.clone()],
            std::slice::from_ref(&app),
        )
        .unwrap();
        assert_eq!(external, vec![custom_log]);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn compiled_app_reset_constants_match_current_specification() {
        let reset = crate::support::app_reset_spec::parse(
            include_str!("../../SPEC.md"),
            crate::support::env::parse_bool,
        )
        .unwrap();
        let title = include_str!("../../AI.md")
            .lines()
            .next()
            .unwrap()
            .rsplit('.')
            .next()
            .unwrap();
        let expected = if reset.enabled {
            reset
                .reset_cutoff
                .as_deref()
                .map_or(title, |cutoff| std::cmp::max(cutoff, title))
        } else {
            title
        };
        assert_eq!(APP_RESET, reset.enabled);
        assert_eq!(APP_RESET_CUTOFF, expected);
        assert_eq!(APP_RESET_FLOOR, reset.reset_floor.as_deref().unwrap_or(""));
        assert_eq!(
            current_spec_version(),
            effective_reset_cutoff(
                title,
                expected,
                &jiff::Timestamp::now().strftime("%Y%m%d%H%M").to_string(),
                reset.enabled
            )
        );
    }

    #[test]
    fn reset_disabled_warns_without_deleting_install_data() {
        let dir = unique_dir("reset-off");
        let config = dir.join("config");
        fs::create_dir_all(&config).unwrap();
        fs::write(config.join("config.yaml"), "old config").unwrap();
        let result = apply_startup_reset(
            false,
            false,
            Some("202612310625"),
            APP_RESET_CUTOFF,
            std::slice::from_ref(&config),
            &config.join("config.yaml"),
        )
        .unwrap();
        assert_eq!(
            result,
            StartupResetOutcome::Disabled {
                recorded: "202612310625".to_string()
            }
        );
        assert_eq!(
            fs::read_to_string(config.join("config.yaml")).unwrap(),
            "old config"
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn first_run_does_not_reset_even_when_the_config_record_is_missing() {
        let dir = unique_dir("reset-first-run");
        let config = dir.join("config");
        fs::create_dir_all(&config).unwrap();
        fs::write(config.join("user-config.yaml"), "port: 8123\n").unwrap();
        let result = apply_startup_reset(
            true,
            true,
            None,
            APP_RESET_CUTOFF,
            std::slice::from_ref(&config),
            &config.join("config.yaml"),
        )
        .unwrap();
        assert_eq!(result, StartupResetOutcome::Current);
        assert_eq!(
            fs::read_to_string(config.join("user-config.yaml")).unwrap(),
            "port: 8123\n"
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn reset_enabled_clears_install_data_once_and_keeps_network_keys() {
        let dir = unique_dir("reset-on");
        let config = dir.join("config");
        let data = dir.join("data");
        let logs = dir.join("logs");
        fs::create_dir_all(&config).unwrap();
        fs::create_dir_all(data.join("ssl")).unwrap();
        fs::create_dir_all(data.join("certs")).unwrap();
        fs::create_dir_all(&logs).unwrap();
        fs::write(config.join("config.yaml"), "old config").unwrap();
        fs::write(config.join("config.yaml.bak"), "old backup").unwrap();
        fs::write(data.join("ssl/key"), "keep").unwrap();
        fs::write(data.join("certs/cert.pem"), "delete").unwrap();
        fs::write(logs.join("app.log"), "delete").unwrap();

        let roots = [config.clone(), data.clone(), logs.clone()];
        let result = apply_startup_reset(
            true,
            false,
            Some("202612310625"),
            APP_RESET_CUTOFF,
            &roots,
            &config.join("config.yaml"),
        )
        .unwrap();

        assert_eq!(
            result,
            StartupResetOutcome::Reset {
                recorded: "202612310625".to_string()
            }
        );
        assert!(!config.join("config.yaml").exists());
        assert!(!config.join("config.yaml.bak").exists());
        assert!(!data.join("certs").exists());
        assert_eq!(fs::read_to_string(data.join("ssl/key")).unwrap(), "keep");
        assert!(!logs.join("app.log").exists());
        let current = apply_startup_reset(
            true,
            false,
            Some(APP_RESET_CUTOFF),
            APP_RESET_CUTOFF,
            &roots,
            &config.join("config.yaml"),
        )
        .unwrap();
        assert_eq!(current, StartupResetOutcome::Current);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn unknown_config_keys_are_removed_with_backup_and_comments_preserved() {
        let dir = unique_dir("prune");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.yaml");
        let original = format!(
            "# user note preserved\nspec_version: {}\nport: 8123\nunknown: remove\nlogging:\n  level: debug\n  unknown_nested: remove\n  app_log:\n    file: app.log\n    compress: remove\n",
            current_spec_version()
        );
        fs::write(&path, &original).unwrap();
        let normalized_result = normalize_config_file(&path);
        assert!(
            normalized_result.is_ok(),
            "normalization failed: {normalized_result:?}"
        );
        normalized_result.unwrap();
        assert_eq!(
            fs::read_to_string(path.with_extension("yaml.bak")).unwrap(),
            original
        );
        let cleaned = fs::read_to_string(&path).unwrap();
        assert!(cleaned.contains("# user note preserved"));
        assert!(cleaned.contains("port: 8123"));
        assert!(!cleaned.contains("unknown"));
        assert!(!cleaned.contains("compress: remove"));
        let parsed: Value = serde_norway::from_str(&cleaned).unwrap();
        assert_eq!(
            parsed
                .get("logging")
                .and_then(|value| value.get("level"))
                .and_then(Value::as_str),
            Some("debug")
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn current_config_is_not_rewritten_without_unknown_keys() {
        let dir = unique_dir("current");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.yaml");
        let original = format!("spec_version: {}\nport: 8123\n", current_spec_version());
        fs::write(&path, &original).unwrap();
        normalize_config_file(&path).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), original);
        assert!(!path.with_extension("yaml.bak").exists());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn validate_reports_success_when_no_config_files_exist() {
        let overrides = CliOverrides {
            base_dir: Some(unique_dir("validate-missing")),
            ..Default::default()
        };
        assert_eq!(validate(&overrides), Ok(()));
    }

    #[test]
    fn read_only_validation_does_not_reset_unversioned_config() {
        let dir = unique_dir("validate-unversioned");
        fs::create_dir_all(&dir).unwrap();
        let config = dir.join("config.yaml");
        let original = "port: 8123\n";
        fs::write(&config, original).unwrap();
        let overrides = CliOverrides {
            base_dir: Some(dir.clone()),
            config_path: Some(config.clone()),
            ..Default::default()
        };
        assert_eq!(validate(&overrides), Ok(()));
        assert_eq!(fs::read_to_string(&config).unwrap(), original);
        assert!(!config.with_extension("yaml.bak").exists());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn validate_reports_error_for_malformed_yaml() {
        let dir = unique_dir("validate-bad");
        fs::create_dir_all(&dir).unwrap();
        let bad = dir.join("bad.yaml");
        fs::write(&bad, "not: [valid: yaml").unwrap();
        let overrides = CliOverrides {
            base_dir: Some(dir.clone()),
            config_path: Some(bad),
            ..Default::default()
        };
        assert!(validate(&overrides).is_err());
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn validate_rejects_tls_without_a_fully_resolved_fqdn() {
        let dir = unique_dir("validate-tls-fqdn");
        fs::create_dir_all(&dir).unwrap();
        let config = dir.join("config.yaml");
        fs::write(&config, "tls:\n  enabled: true\n").unwrap();
        let overrides = CliOverrides {
            base_dir: Some(dir.clone()),
            config_path: Some(config),
            ..Default::default()
        };
        assert!(validate(&overrides).is_err());
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn sidecar_is_disabled_by_default_and_requires_an_explicit_port_when_enabled() {
        let dir = unique_dir("sidecar-default");
        fs::create_dir_all(&dir).unwrap();
        let overrides = CliOverrides {
            base_dir: Some(dir.clone()),
            ..Default::default()
        };
        let resolved = load(&overrides, false).unwrap();
        assert!(!resolved.sidecar_enabled);
        assert_eq!(resolved.sidecar_address, "127.0.0.1");
        assert_eq!(resolved.sidecar_port, None);
        assert_eq!(validate(&overrides), Ok(()));

        let config = dir.join("sidecar.yaml");
        fs::write(&config, "daemon:\n  sidecar:\n    enabled: true\n").unwrap();
        let overrides = CliOverrides {
            base_dir: Some(dir.clone()),
            config_path: Some(config),
            ..Default::default()
        };
        let error = validate(&overrides).unwrap_err();
        assert!(!error.is_empty());
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn sidecar_config_resolves_listener_and_service_tokens() {
        let dir = unique_dir("sidecar-config");
        fs::create_dir_all(&dir).unwrap();
        let config = dir.join("sidecar.yaml");
        fs::write(
            &config,
            "daemon:\n  sidecar:\n    enabled: true\n    address: 0.0.0.0\n    port: 8123\n    token:\n      prometheus: p-token\n      grafana: g-token\n      loki: l-token\n",
        )
        .unwrap();
        let overrides = CliOverrides {
            base_dir: Some(dir.clone()),
            config_path: Some(config),
            ..Default::default()
        };
        let resolved = load(&overrides, false).unwrap();
        assert!(resolved.sidecar_enabled);
        assert_eq!(resolved.sidecar_address, "0.0.0.0");
        assert_eq!(resolved.sidecar_port, Some(8123));
        assert_eq!(
            resolved.sidecar_tokens["prometheus"].expose_secret(),
            "p-token"
        );
        assert_eq!(
            resolved.sidecar_tokens["grafana"].expose_secret(),
            "g-token"
        );
        assert_eq!(resolved.sidecar_tokens["loki"].expose_secret(), "l-token");
        assert_eq!(validate(&overrides), Ok(()));
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn iana_http_and_https_ports_are_the_default_when_unset() {
        assert_eq!(default_port(false), 80);
        assert_eq!(default_port(true), 443);
    }

    #[test]
    fn default_listener_is_dual_stack_wildcard() {
        let dir = unique_dir("default-listener");
        fs::create_dir_all(&dir).unwrap();
        let overrides = CliOverrides {
            base_dir: Some(dir.clone()),
            ..Default::default()
        };
        let resolved = load(&overrides, false).unwrap();
        assert_eq!(resolved.listen, "::");
        assert_eq!(resolved.output_color, None);
        assert_eq!(resolved.output_emoji, None);
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn empty_config_paths_use_platform_defaults() {
        let value: Value = serde_norway::from_str("base_dir: ''\nlog_dir: ''\n").unwrap();
        let layer = parse_layer(&value);
        assert_eq!(layer.base_dir, None);
        assert_eq!(layer.log_dir, None);
    }

    #[test]
    fn derived_name_replaces_separators_with_underscores() {
        let dir = unique_dir("derived");
        fs::create_dir_all(&dir).unwrap();
        let name = derived_name(&dir);
        assert!(!name.contains('/'));
        assert!(!name.is_empty());
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn yaml_boolean_settings_accept_shared_truthy_falsey_values() {
        for (input, expected) in [
            ("true", Some(true)),
            ("'  OKAY  '", Some(true)),
            ("1", Some(true)),
            ("false", Some(false)),
            ("' nee '", Some(false)),
            ("0", Some(false)),
            ("sometimes", None),
        ] {
            let value: Value = serde_norway::from_str(input).unwrap();
            assert_eq!(boolean_value(&value), expected, "{input}");
        }
    }

    #[test]
    fn ui_preferences_parse_theme_and_shared_boolean_values() {
        let value: Value = serde_norway::from_str(
            "theme: ' Light '\nterminal:\n  color: 'okay'\n  emoji: 'nee'\n",
        )
        .unwrap();
        let layer = parse_layer(&value);
        assert_eq!(layer.theme, Some(ThemePreference::Light));
        assert_eq!(layer.output_color, Some(true));
        assert_eq!(layer.output_emoji, Some(false));

        let invalid: Value =
            serde_norway::from_str("theme: bright\nterminal:\n  color: maybe\n").unwrap();
        let layer = parse_layer(&invalid);
        assert_eq!(layer.theme, None);
        assert_eq!(layer.output_color, None);
    }

    #[test]
    fn saving_theme_updates_project_config_without_dropping_other_values() {
        let dir = unique_dir("save-theme-project");
        fs::create_dir_all(&dir).unwrap();
        let global = dir.join("global.yaml");
        let project = dir.join("project.yaml");
        fs::write(&global, "theme: dark\nterminal:\n  color: true\n").unwrap();
        fs::write(
            &project,
            "theme: dark\nport: 8123\nlogging:\n  protocol:\n    http:\n      access:\n        format: json\n",
        )
        .unwrap();

        save_ui_theme_to_paths(&global, &project, ThemePreference::Light).unwrap();

        let project_yaml: Value =
            serde_norway::from_str(&fs::read_to_string(&project).unwrap()).unwrap();
        assert_eq!(project_yaml["theme"].as_str(), Some("light"));
        assert_eq!(project_yaml["port"].as_u64(), Some(8123));
        assert_eq!(
            project_yaml["logging"]["protocol"]["http"]["access"]["format"].as_str(),
            Some("json")
        );
        let global_yaml: Value =
            serde_norway::from_str(&fs::read_to_string(&global).unwrap()).unwrap();
        assert_eq!(global_yaml["theme"].as_str(), Some("dark"));
        assert_eq!(global_yaml["terminal"]["color"].as_bool(), Some(true));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn saving_theme_updates_global_config_when_project_has_no_theme() {
        let dir = unique_dir("save-theme-global");
        fs::create_dir_all(&dir).unwrap();
        let global = dir.join("global.yaml");
        let project = dir.join("project.yaml");
        fs::write(&global, "theme: dark\nterminal:\n  color: false\n").unwrap();
        fs::write(&project, "port: 8123\n").unwrap();

        save_ui_theme_to_paths(&global, &project, ThemePreference::Auto).unwrap();

        let global_yaml: Value =
            serde_norway::from_str(&fs::read_to_string(&global).unwrap()).unwrap();
        let project_yaml: Value =
            serde_norway::from_str(&fs::read_to_string(&project).unwrap()).unwrap();
        assert_eq!(global_yaml["theme"].as_str(), Some("auto"));
        assert_eq!(global_yaml["terminal"]["color"].as_bool(), Some(false));
        assert_eq!(project_yaml["port"].as_u64(), Some(8123));
        assert!(project_yaml.get("theme").is_none());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn saving_theme_rejects_invalid_yaml_without_overwriting_it() {
        let dir = unique_dir("save-theme-invalid");
        fs::create_dir_all(&dir).unwrap();
        let global = dir.join("global.yaml");
        let project = dir.join("project.yaml");
        let contents = "logging:\n  access: [\n";
        fs::write(&project, contents).unwrap();

        let error = save_ui_theme_to_paths(&global, &project, ThemePreference::Light).unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(fs::read_to_string(&project).unwrap(), contents);
        assert!(!global.exists());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn saving_theme_propagates_configuration_io_errors() {
        let dir = unique_dir("save-theme-io-error");
        fs::create_dir_all(&dir).unwrap();
        let global = dir.join("global.yaml");
        let project = dir.join("project.yaml");
        fs::create_dir(&project).unwrap();

        let error = save_ui_theme_to_paths(&global, &project, ThemePreference::Light).unwrap_err();

        assert!(!global.exists());
        assert!(!error.to_string().is_empty());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn protocol_log_config_reads_new_format_keys_and_safe_names() {
        let value: Value = serde_norway::from_str(
            "logging:\n  protocol:\n    http:\n      access:\n        file: web-access.log\n        format: json\n        rotate: daily\n      error:\n        file: web-error.log\n        format: standard\n",
        ).unwrap();
        let layer = parse_layer(&value);
        assert_eq!(layer.logging_access.file.as_deref(), Some("web-access.log"));
        assert_eq!(layer.logging_access.format.as_deref(), Some("json"));
        assert_eq!(layer.logging_access.rotate.as_deref(), Some("daily"));
        assert_eq!(layer.logging_error.file.as_deref(), Some("web-error.log"));
        assert_eq!(layer.logging_error.format.as_deref(), Some("standard"));
        assert_eq!(
            log_format(
                Some("json".into()),
                None,
                "combined",
                "logging.protocol.http.access.format"
            ),
            "json"
        );
        assert_eq!(
            log_format(
                Some("text".into()),
                None,
                "combined",
                "logging.protocol.http.access.format"
            ),
            "combined"
        );
        assert_eq!(
            log_file_name(
                Some("../outside.log".into()),
                None,
                "safe.log".into(),
                "logging.protocol.http.access.file"
            ),
            "safe.log"
        );
    }

    #[test]
    fn general_log_config_uses_global_retention_and_compression() {
        let value: Value = serde_norway::from_str(
            "logging:\n  level: debug\n  rotate: daily\n  retention: 4\n  compress: true\n  app_log:\n    file: events.log\n  error_log:\n    file: failures.log\n",
        ).unwrap();
        let layer = parse_layer(&value);
        assert_eq!(layer.log_level.as_deref(), Some("debug"));
        assert_eq!(layer.log_rotate.as_deref(), Some("daily"));
        assert_eq!(layer.log_retention.as_deref(), Some("4"));
        assert_eq!(layer.log_compress, Some(true));
        assert_eq!(layer.app_log.file.as_deref(), Some("events.log"));
        assert_eq!(layer.app_error_log.file.as_deref(), Some("failures.log"));
    }

    #[test]
    fn general_log_options_use_constant_text_format() {
        let global = LogStreamLayer {
            file: Some("global-events.log".to_string()),
            rotate: Some("daily".to_string()),
            ..Default::default()
        };
        let project = LogStreamLayer {
            file: Some("project-events.log".to_string()),
            ..Default::default()
        };
        let resolved = resolve_log_options(
            &project,
            &global,
            "app.log",
            "weekly,50MB",
            "5",
            true,
            "logging.app_log",
        );
        assert_eq!(resolved.file, "project-events.log");
        assert_eq!(resolved.format, "text");
        assert_eq!(resolved.rotate, "daily");
        assert_eq!(resolved.retention, "5");
        assert!(resolved.compress);
    }

    #[test]
    fn protocol_logs_inherit_global_rotation_and_retention() {
        let dir = unique_dir("protocol-log-rotation");
        let config_home = unique_dir("protocol-log-rotation-config-home");
        fs::create_dir_all(&dir).unwrap();
        fs::create_dir_all(&config_home).unwrap();
        let previous_config_home = std::env::var_os("XDG_CONFIG_HOME");
        unsafe { std::env::set_var("XDG_CONFIG_HOME", &config_home) };
        let overrides = CliOverrides {
            base_dir: Some(dir.clone()),
            ..Default::default()
        };
        let (global_path, project_path) = config_paths(&overrides);
        fs::create_dir_all(global_path.parent().unwrap()).unwrap();
        fs::create_dir_all(project_path.parent().unwrap()).unwrap();
        fs::write(&global_path, "logging:\n  rotate: daily\n  retention: 4\n").unwrap();
        fs::write(&project_path, "logging:\n  rotate: monthly\n  retention: 2\n  protocol:\n    http:\n      access:\n        rotate: yearly\n").unwrap();
        let resolved = load(&overrides, false).unwrap();
        assert_eq!(resolved.logging_access_rotate, "yearly");
        assert_eq!(resolved.logging_error_rotate, "monthly");
        assert_eq!(resolved.log_retention, "2");
        fs::write(
            &project_path,
            "logging:\n  protocol:\n    http:\n      access:\n        rotate: yearly\n",
        )
        .unwrap();
        let resolved = load(&overrides, false).unwrap();
        assert_eq!(resolved.logging_access_rotate, "yearly");
        assert_eq!(resolved.logging_error_rotate, "daily");
        assert_eq!(resolved.log_retention, "4");
        if let Some(previous) = previous_config_home {
            unsafe { std::env::set_var("XDG_CONFIG_HOME", previous) };
        } else {
            unsafe { std::env::remove_var("XDG_CONFIG_HOME") };
        }
        fs::remove_dir_all(&dir).ok();
        fs::remove_dir_all(&config_home).ok();
    }

    #[test]
    fn protocol_and_general_log_filenames_must_be_unique() {
        assert!(log_file_names_unique([
            "app.log",
            "error.log",
            "http-access.log",
            "http-error.log"
        ]));
        assert!(!log_file_names_unique([
            "app.log",
            "error.log",
            "http-access.log",
            "error.log"
        ]));
    }

    #[test]
    fn load_autogenerates_project_config_with_resolved_settings() {
        let dir = unique_dir("load-autogen");
        fs::create_dir_all(&dir).unwrap();
        let config_home = unique_dir("load-autogen-config-home");
        // Isolate this test's config_dir from the real per-user location by
        // pointing XDG_CONFIG_HOME (used on the non-macOS/Windows path this
        // test runs under in CI) at a private scratch directory.
        unsafe { std::env::set_var("XDG_CONFIG_HOME", &config_home) };

        let overrides = CliOverrides {
            base_dir: Some(dir.clone()),
            listen: Some("127.0.0.1".to_string()),
            port: Some(12345),
            ..Default::default()
        };
        let resolved = load(&overrides, true).unwrap();
        assert_eq!(resolved.listen, "127.0.0.1");
        assert_eq!(resolved.port, 12345);
        assert!(resolved.project_config_path.exists());
        let generated: Value =
            serde_norway::from_str(&fs::read_to_string(&resolved.project_config_path).unwrap())
                .unwrap();
        assert_eq!(
            generated["logging"]["protocol"]["http"]["access"]["file"].as_str(),
            Some(resolved.logging_access_file.as_str())
        );
        assert_eq!(
            generated["logging"]["protocol"]["http"]["access"]["format"].as_str(),
            Some("combined")
        );

        let reloaded = load(&overrides, false).unwrap();
        assert_eq!(reloaded.port, 12345);

        unsafe { std::env::remove_var("XDG_CONFIG_HOME") };
        fs::remove_dir_all(&dir).ok();
        fs::remove_dir_all(&config_home).ok();
    }

    #[test]
    fn load_cli_override_wins_over_env_var() {
        let dir = unique_dir("load-precedence");
        fs::create_dir_all(&dir).unwrap();
        unsafe { std::env::set_var("CASHTTPD_PORT", "9999") };
        let overrides = CliOverrides {
            base_dir: Some(dir.clone()),
            port: Some(1111),
            ..Default::default()
        };
        let resolved = load(&overrides, false).unwrap();
        assert_eq!(resolved.port, 1111);
        unsafe { std::env::remove_var("CASHTTPD_PORT") };
        fs::remove_dir_all(&dir).ok();
    }
}
