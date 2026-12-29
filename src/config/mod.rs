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

use std::collections::BTreeMap;
use std::fs;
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
    pub log_keep: Option<String>,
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
    pub keep: Option<String>,
    pub compress: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogOptions {
    pub file: String,
    pub format: String,
    pub rotate: String,
    pub keep: String,
    pub compress: bool,
}

impl LogOptions {
    #[cfg(test)]
    pub fn application() -> Self {
        Self {
            file: "app.log".to_string(),
            format: "text".to_string(),
            rotate: "weekly,50MB".to_string(),
            keep: "none".to_string(),
            compress: false,
        }
    }

    #[cfg(test)]
    pub fn error() -> Self {
        Self {
            file: "error.log".to_string(),
            format: "text".to_string(),
            rotate: "weekly,50MB".to_string(),
            keep: "none".to_string(),
            compress: false,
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
    s(v, key).map(PathBuf::from)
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
    let log_raw = value.get("log");
    let logging_raw = value.get("logging");
    let protocol_http = log_raw
        .and_then(|logging| logging.get("protocol"))
        .and_then(|protocol| protocol.get("http"))
        .or_else(|| {
            logging_raw
                .and_then(|logging| logging.get("protocol"))
                .and_then(|protocol| protocol.get("http"))
        });
    let access_raw = protocol_http
        .and_then(|http| http.get("access"))
        .or_else(|| logging_raw.and_then(|logging| logging.get("access")));
    let error_raw = protocol_http
        .and_then(|http| http.get("error"))
        .or_else(|| logging_raw.and_then(|logging| logging.get("error")));
    let logging_access = LogStreamLayer {
        file: access_raw.and_then(|access| s(access, "file")),
        format: access_raw
            .and_then(|access| s(access, "type"))
            .or_else(|| access_raw.and_then(|access| s(access, "format"))),
        rotate: access_raw.and_then(|a| s(a, "rotate")),
        keep: access_raw.and_then(|a| string_setting(a, "keep")),
        compress: None,
    };
    let logging_error = LogStreamLayer {
        file: error_raw.and_then(|error| s(error, "file")),
        format: error_raw
            .and_then(|error| s(error, "type"))
            .or_else(|| error_raw.and_then(|error| s(error, "format"))),
        rotate: error_raw.and_then(|e| s(e, "rotate")),
        keep: error_raw.and_then(|e| string_setting(e, "keep")),
        compress: None,
    };
    let app_log_raw = log_raw.and_then(|logging| logging.get("app"));
    let app_error_log_raw = log_raw.and_then(|logging| logging.get("error"));
    let app_log = LogStreamLayer {
        file: app_log_raw.and_then(|app| s(app, "file")),
        format: app_log_raw.and_then(|app| s(app, "type")),
        rotate: app_log_raw.and_then(|app| s(app, "rotate")),
        keep: app_log_raw.and_then(|app| string_setting(app, "keep")),
        compress: app_log_raw.and_then(|app| b(app, "compress", "log.app.compress")),
    };
    let app_error_log = LogStreamLayer {
        file: app_error_log_raw.and_then(|error| s(error, "file")),
        format: app_error_log_raw.and_then(|error| s(error, "type")),
        rotate: app_error_log_raw.and_then(|error| s(error, "rotate")),
        keep: app_error_log_raw.and_then(|error| string_setting(error, "keep")),
        compress: app_error_log_raw.and_then(|error| b(error, "compress", "log.error.compress")),
    };
    let output_raw = value.get("output");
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
        log_level: log_raw.and_then(|logging| s(logging, "level")),
        log_rotate: log_raw.and_then(|logging| s(logging, "rotate")),
        log_keep: log_raw.and_then(|logging| string_setting(logging, "keep")),
        app_log,
        app_error_log,
        theme,
        output_color: output_raw.and_then(|o| b(o, "color", "output.color")),
        output_emoji: output_raw.and_then(|o| b(o, "emoji", "output.emoji")),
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
    /// Access log format (`combined`/`text` or `json`).
    pub logging_access_format: String,
    pub logging_access_rotate: String,
    pub logging_access_keep: String,
    /// Error log format (`standard`/`text` or `json`).
    pub logging_error_file: String,
    pub logging_error_format: String,
    pub logging_error_rotate: String,
    pub logging_error_keep: String,
    pub log_level: String,
    pub log_rotate: String,
    pub log_keep: String,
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
    if matches!(
        normalized.as_str(),
        "text" | "json" | "combined" | "common" | "nginx" | "standard"
    ) {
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
    default_format: &str,
    default_rotate: &str,
    default_keep: &str,
    setting: &str,
) -> LogOptions {
    let format = project
        .format
        .clone()
        .or_else(|| global.format.clone())
        .unwrap_or_else(|| default_format.to_string())
        .trim()
        .to_ascii_lowercase();
    let format = if matches!(format.as_str(), "text" | "json") {
        format
    } else {
        warn_unrecognized_config_value(&format!("{setting}.type"));
        default_format.to_string()
    };
    LogOptions {
        file: log_file_name(
            project.file.clone(),
            global.file.clone(),
            default_file.to_string(),
            &format!("{setting}.file"),
        ),
        format,
        rotate: project
            .rotate
            .clone()
            .or_else(|| global.rotate.clone())
            .unwrap_or_else(|| default_rotate.to_string()),
        keep: project
            .keep
            .clone()
            .or_else(|| global.keep.clone())
            .unwrap_or_else(|| default_keep.to_string()),
        compress: project.compress.or(global.compress).unwrap_or(false),
    }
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
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    use std::io::Write;
    f.write_all(contents.as_bytes())
}

#[cfg(not(unix))]
fn write_owner_only(path: &Path, contents: &str) -> io::Result<()> {
    fs::write(path, contents)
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

/// Loads persisted UI preferences without creating or changing config files.
pub fn load_ui_preferences(cli: &CliOverrides) -> io::Result<UiPreferences> {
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
    save_ui_theme_to_paths(&global_path, &project_path, theme)
}

fn save_ui_theme_to_paths(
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
    write_owner_only(&path, &contents)
}

fn autogenerated_yaml(resolved: &Resolved) -> String {
    let mut root = serde_norway::from_str::<Value>(crate::assets::DEFAULT_CONFIG_YAML)
        .ok()
        .and_then(|value| value.as_mapping().cloned())
        .unwrap_or_default();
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
    let mut access = serde_norway::Mapping::new();
    access.insert("file".into(), resolved.logging_access_file.clone().into());
    access.insert("type".into(), resolved.logging_access_format.clone().into());
    access.insert(
        "rotate".into(),
        resolved.logging_access_rotate.clone().into(),
    );
    access.insert("keep".into(), resolved.logging_access_keep.clone().into());
    let mut protocol_error = serde_norway::Mapping::new();
    protocol_error.insert("file".into(), resolved.logging_error_file.clone().into());
    protocol_error.insert("type".into(), resolved.logging_error_format.clone().into());
    protocol_error.insert(
        "rotate".into(),
        resolved.logging_error_rotate.clone().into(),
    );
    protocol_error.insert("keep".into(), resolved.logging_error_keep.clone().into());
    let mut http = serde_norway::Mapping::new();
    http.insert("access".into(), Value::Mapping(access));
    http.insert("error".into(), Value::Mapping(protocol_error));
    let mut protocol = serde_norway::Mapping::new();
    protocol.insert("http".into(), Value::Mapping(http));
    let mut app = serde_norway::Mapping::new();
    app.insert("file".into(), resolved.app_log.file.clone().into());
    app.insert("type".into(), resolved.app_log.format.clone().into());
    app.insert("rotate".into(), resolved.app_log.rotate.clone().into());
    app.insert("keep".into(), resolved.app_log.keep.clone().into());
    app.insert("compress".into(), resolved.app_log.compress.into());
    let mut general_error = serde_norway::Mapping::new();
    general_error.insert("file".into(), resolved.app_error_log.file.clone().into());
    general_error.insert("type".into(), resolved.app_error_log.format.clone().into());
    general_error.insert(
        "rotate".into(),
        resolved.app_error_log.rotate.clone().into(),
    );
    general_error.insert("keep".into(), resolved.app_error_log.keep.clone().into());
    general_error.insert("compress".into(), resolved.app_error_log.compress.into());
    let mut log = serde_norway::Mapping::new();
    log.insert("level".into(), resolved.log_level.clone().into());
    log.insert("rotate".into(), resolved.log_rotate.clone().into());
    log.insert("keep".into(), resolved.log_keep.clone().into());
    log.insert("app".into(), Value::Mapping(app));
    log.insert("error".into(), Value::Mapping(general_error));
    log.insert("protocol".into(), Value::Mapping(protocol));
    root.insert("log".into(), Value::Mapping(log));
    root.insert(
        "theme".into(),
        match resolved.theme {
            ThemePreference::Dark => "dark",
            ThemePreference::Light => "light",
            ThemePreference::Auto => "auto",
        }
        .into(),
    );
    if resolved.output_color.is_some() || resolved.output_emoji.is_some() {
        let mut output = serde_norway::Mapping::new();
        if let Some(color) = resolved.output_color {
            output.insert("color".into(), color.into());
        }
        if let Some(emoji) = resolved.output_emoji {
            output.insert("emoji".into(), emoji.into());
        }
        root.insert("output".into(), Value::Mapping(output));
    }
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
        "log.protocol.http.access.type",
    );
    let logging_error_format = log_format(
        project.logging_error.format.clone(),
        global.logging_error.format.clone(),
        "standard",
        "log.protocol.http.error.type",
    );
    let log_rotate = project
        .log_rotate
        .clone()
        .or_else(|| global.log_rotate.clone())
        .unwrap_or_else(|| "weekly,50MB".to_string());
    let log_keep = project
        .log_keep
        .clone()
        .or_else(|| global.log_keep.clone())
        .unwrap_or_else(|| "none".to_string());
    let logging_error_rotate = project
        .logging_error
        .rotate
        .clone()
        .or_else(|| global.logging_error.rotate.clone())
        .unwrap_or_else(|| log_rotate.clone());
    let logging_error_keep = project
        .logging_error
        .keep
        .clone()
        .or_else(|| global.logging_error.keep.clone())
        .unwrap_or_else(|| log_keep.clone());
    let logging_access_rotate = project
        .logging_access
        .rotate
        .clone()
        .or_else(|| global.logging_access.rotate.clone())
        .unwrap_or_else(|| log_rotate.clone());
    let logging_access_keep = project
        .logging_access
        .keep
        .clone()
        .or_else(|| global.logging_access.keep.clone())
        .unwrap_or_else(|| log_keep.clone());
    let log_level = project
        .log_level
        .clone()
        .or_else(|| global.log_level.clone())
        .unwrap_or_else(|| "info".to_string())
        .to_ascii_lowercase();
    let log_level = if matches!(log_level.as_str(), "debug" | "info" | "warn" | "error") {
        log_level
    } else {
        warn_unrecognized_config_value("log.level");
        "warn".to_string()
    };
    let app_log = resolve_log_options(
        &project.app_log,
        &global.app_log,
        "app.log",
        "text",
        &log_rotate,
        &log_keep,
        "log.app",
    );
    let app_error_log = resolve_log_options(
        &project.app_error_log,
        &global.app_error_log,
        "error.log",
        "text",
        &log_rotate,
        &log_keep,
        "log.error",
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
        logging_access_keep,
        logging_error_file,
        logging_error_format,
        logging_error_rotate,
        logging_error_keep,
        log_level,
        log_rotate,
        log_keep,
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
        if !global_path.exists() {
            write_owner_only(
                &global_path,
                "# cashttpd global config — see IDEA.md \"Configuration file\"\n",
            )?;
        }
        if !project_path.exists() {
            write_owner_only(&project_path, &autogenerated_yaml(&resolved))?;
        }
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
        let mut dir = std::env::temp_dir();
        dir.push(format!(
            "cashttpd-cfg-test-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        dir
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
        fs::remove_dir_all(&dir).ok();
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
        let value: Value =
            serde_norway::from_str("theme: ' Light '\noutput:\n  color: 'okay'\n  emoji: 'nee'\n")
                .unwrap();
        let layer = parse_layer(&value);
        assert_eq!(layer.theme, Some(ThemePreference::Light));
        assert_eq!(layer.output_color, Some(true));
        assert_eq!(layer.output_emoji, Some(false));

        let invalid: Value =
            serde_norway::from_str("theme: bright\noutput:\n  color: maybe\n").unwrap();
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
        fs::write(&global, "theme: dark\noutput:\n  color: true\n").unwrap();
        fs::write(
            &project,
            "theme: dark\nport: 8123\nlogging:\n  access:\n    format: json\n",
        )
        .unwrap();

        save_ui_theme_to_paths(&global, &project, ThemePreference::Light).unwrap();

        let project_yaml: Value =
            serde_norway::from_str(&fs::read_to_string(&project).unwrap()).unwrap();
        assert_eq!(project_yaml["theme"].as_str(), Some("light"));
        assert_eq!(project_yaml["port"].as_u64(), Some(8123));
        assert_eq!(
            project_yaml["logging"]["access"]["format"].as_str(),
            Some("json")
        );
        let global_yaml: Value =
            serde_norway::from_str(&fs::read_to_string(&global).unwrap()).unwrap();
        assert_eq!(global_yaml["theme"].as_str(), Some("dark"));
        assert_eq!(global_yaml["output"]["color"].as_bool(), Some(true));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn saving_theme_updates_global_config_when_project_has_no_theme() {
        let dir = unique_dir("save-theme-global");
        fs::create_dir_all(&dir).unwrap();
        let global = dir.join("global.yaml");
        let project = dir.join("project.yaml");
        fs::write(&global, "theme: dark\noutput:\n  color: false\n").unwrap();
        fs::write(&project, "port: 8123\n").unwrap();

        save_ui_theme_to_paths(&global, &project, ThemePreference::Auto).unwrap();

        let global_yaml: Value =
            serde_norway::from_str(&fs::read_to_string(&global).unwrap()).unwrap();
        let project_yaml: Value =
            serde_norway::from_str(&fs::read_to_string(&project).unwrap()).unwrap();
        assert_eq!(global_yaml["theme"].as_str(), Some("auto"));
        assert_eq!(global_yaml["output"]["color"].as_bool(), Some(false));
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
    fn log_formats_accept_text_and_json_and_ignore_unknown_values() {
        assert_eq!(
            log_format(
                Some(" JSON ".into()),
                None,
                "combined",
                "log.protocol.http.access.type"
            ),
            "json"
        );
        assert_eq!(
            log_format(
                Some("text".into()),
                None,
                "combined",
                "log.protocol.http.access.type"
            ),
            "text"
        );
        assert_eq!(
            log_format(
                Some("custom".into()),
                None,
                "combined",
                "log.protocol.http.access.type"
            ),
            "combined"
        );
    }

    #[test]
    fn protocol_log_config_reads_file_and_type_and_rejects_unsafe_names() {
        let value: Value = serde_norway::from_str(
            "log:\n  protocol:\n    http:\n      access:\n        file: web-access.log\n        type: json\n        rotate: daily\n        keep: 7d\n      error:\n        file: web-error.log\n        type: standard\n",
        )
        .unwrap();
        let layer = parse_layer(&value);
        assert_eq!(layer.logging_access.file.as_deref(), Some("web-access.log"));
        assert_eq!(layer.logging_access.format.as_deref(), Some("json"));
        assert_eq!(layer.logging_access.rotate.as_deref(), Some("daily"));
        assert_eq!(layer.logging_access.keep.as_deref(), Some("7d"));
        assert_eq!(layer.logging_error.file.as_deref(), Some("web-error.log"));
        assert_eq!(layer.logging_error.format.as_deref(), Some("standard"));
        assert_eq!(
            log_file_name(
                Some("../outside.log".into()),
                None,
                "safe.log".into(),
                "log.protocol.http.access.file"
            ),
            "safe.log"
        );
    }

    #[test]
    fn legacy_logging_protocol_config_remains_accepted() {
        let value: Value = serde_norway::from_str(
            "logging:\n  protocol:\n    http:\n      access:\n        file: legacy-access.log\n",
        )
        .unwrap();
        let layer = parse_layer(&value);
        assert_eq!(
            layer.logging_access.file.as_deref(),
            Some("legacy-access.log")
        );
    }

    #[test]
    fn general_log_config_reads_level_formats_and_compression() {
        let value: Value = serde_norway::from_str(
            "log:\n  level: debug\n  rotate: daily\n  keep: 4\n  app:\n    file: events.log\n    type: json\n    compress: true\n  error:\n    file: failures.log\n    type: text\n    compress: false\n",
        )
        .unwrap();
        let layer = parse_layer(&value);
        assert_eq!(layer.log_level.as_deref(), Some("debug"));
        assert_eq!(layer.log_rotate.as_deref(), Some("daily"));
        assert_eq!(layer.log_keep.as_deref(), Some("4"));
        assert_eq!(layer.app_log.file.as_deref(), Some("events.log"));
        assert_eq!(layer.app_log.format.as_deref(), Some("json"));
        assert_eq!(layer.app_log.compress, Some(true));
        assert_eq!(layer.app_error_log.file.as_deref(), Some("failures.log"));
        assert_eq!(layer.app_error_log.compress, Some(false));
    }

    #[test]
    fn general_log_options_merge_project_over_global_values() {
        let global = LogStreamLayer {
            file: Some("global-events.log".to_string()),
            format: Some("json".to_string()),
            rotate: Some("daily".to_string()),
            keep: Some("3".to_string()),
            compress: Some(true),
        };
        let project = LogStreamLayer {
            file: Some("project-events.log".to_string()),
            ..Default::default()
        };
        let resolved = resolve_log_options(
            &project,
            &global,
            "app.log",
            "text",
            "weekly,50MB",
            "none",
            "log.app",
        );
        assert_eq!(resolved.file, "project-events.log");
        assert_eq!(resolved.format, "json");
        assert_eq!(resolved.rotate, "daily");
        assert_eq!(resolved.keep, "3");
        assert!(resolved.compress);
    }

    #[test]
    fn protocol_log_streams_inherit_global_and_project_rotation_settings() {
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
        fs::write(&global_path, "log:\n  rotate: daily\n  keep: 4\n").unwrap();
        fs::write(
            &project_path,
            "log:\n  rotate: monthly\n  keep: 2\n  protocol:\n    http:\n      access:\n        rotate: hourly\n        keep: forever\n",
        )
        .unwrap();

        let project_resolved = load(&overrides, false).unwrap();
        assert_eq!(project_resolved.logging_access_rotate, "hourly");
        assert_eq!(project_resolved.logging_access_keep, "forever");
        assert_eq!(project_resolved.logging_error_rotate, "monthly");
        assert_eq!(project_resolved.logging_error_keep, "2");

        fs::write(
            &project_path,
            "log:\n  protocol:\n    http:\n      access:\n        rotate: hourly\n",
        )
        .unwrap();
        let global_resolved = load(&overrides, false).unwrap();
        assert_eq!(global_resolved.logging_access_rotate, "hourly");
        assert_eq!(global_resolved.logging_access_keep, "4");
        assert_eq!(global_resolved.logging_error_rotate, "daily");
        assert_eq!(global_resolved.logging_error_keep, "4");

        if let Some(previous_config_home) = previous_config_home {
            unsafe { std::env::set_var("XDG_CONFIG_HOME", previous_config_home) };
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
            generated["log"]["protocol"]["http"]["access"]["file"].as_str(),
            Some(resolved.logging_access_file.as_str())
        );
        assert_eq!(
            generated["log"]["protocol"]["http"]["access"]["type"].as_str(),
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
