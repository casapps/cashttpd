//! Structured diagnostics for the interactive TUI and optional sidecar.
//! Everything here is in-memory aggregate state
//! for *this* process only — bounded structures, no per-request history, no
//! persistence, resets to zero on every restart (consistent with "no
//! persisted state across restarts" elsewhere in IDEA.md). This is a
//! distinct, additional surface: the on-disk access/error log written by
//! `Logger` remains the durable per-request record and is never replaced by
//! anything in this module.
//!
//! Trust boundary: bounded request data is retained only in process memory;
//! diagnostic snapshots redact paths, targets, headers, and free-form causes.

use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicI32, AtomicI64, AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use super::ServeOptions;

pub fn safe_method(method: &str) -> &str {
    if matches!(
        method,
        "GET" | "HEAD" | "POST" | "PUT" | "DELETE" | "PATCH" | "OPTIONS"
    ) {
        method
    } else {
        "-"
    }
}

/// Which pipeline stage ultimately produced a response — IDEA.md's exact
/// handler-type breakdown list ("static file, directory listing,
/// script/CGI, `cgi-bin/`, framework proxy, `.htaccess`-denied").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HandlerType {
    StaticFile,
    DirectoryListing,
    ScriptCgi,
    CgiBin,
    FrameworkProxy,
    HtaccessDenied,
}

impl HandlerType {
    const ALL: [HandlerType; 6] = [
        HandlerType::StaticFile,
        HandlerType::DirectoryListing,
        HandlerType::ScriptCgi,
        HandlerType::CgiBin,
        HandlerType::FrameworkProxy,
        HandlerType::HtaccessDenied,
    ];

    fn label(self) -> &'static str {
        match self {
            HandlerType::StaticFile => "static file",
            HandlerType::DirectoryListing => "directory listing",
            HandlerType::ScriptCgi => "script/CGI",
            HandlerType::CgiBin => "cgi-bin/",
            HandlerType::FrameworkProxy => "framework proxy",
            HandlerType::HtaccessDenied => ".htaccess-denied",
        }
    }
}

/// The exact tracked-issue taxonomy from IDEA.md's "Error/issue list — what
/// counts as a tracked issue" bullet list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IssueKind {
    BrokenStaticRef,
    ScriptFailure,
    MissingInterpreter,
    FrameworkProxyError,
    AccessControlDenial,
    TlsIssue,
    /// A live config-file reload (IDEA.md "Configuration file" → "Live
    /// reload") that could not be fully applied — e.g. a `base_dir` change
    /// (never live-appliable) or a listener rebind that failed (a
    /// privileged-port rebind after privileges were already dropped).
    ConfigReloadIssue,
}

impl IssueKind {
    fn label(self) -> &'static str {
        match self {
            IssueKind::BrokenStaticRef => "broken static reference",
            IssueKind::ScriptFailure => "script/CGI failure",
            IssueKind::MissingInterpreter => "missing interpreter",
            IssueKind::FrameworkProxyError => "framework proxy error",
            IssueKind::AccessControlDenial => "access-control denial",
            IssueKind::TlsIssue => "TLS/certificate issue",
            IssueKind::ConfigReloadIssue => "config reload issue",
        }
    }
}

/// Full request context for one occurrence of a grouped issue (IDEA.md
/// "Tracing / correlation" — request-derived details stay internal and are
/// redacted from diagnostics snapshots.
#[derive(Debug, Clone)]
pub struct Occurrence {
    pub unix_secs: u64,
    pub method: String,
    pub status: u16,
}

/// One grouped issue entry (IDEA.md "Grouping and lifecycle" — "repeated
/// occurrences of the same underlying issue (same path, same cause) are
/// grouped into a single entry with an occurrence count and a last-seen
/// timestamp"). Bounded occurrence list — only the most recent occurrences
/// are retained for internal grouping; snapshots redact request-derived data.
struct IssueGroup {
    kind: IssueKind,
    count: u64,
    last_seen: u64,
    occurrences: Vec<Occurrence>,
}

const MAX_ISSUE_GROUPS: usize = 200;
const MAX_OCCURRENCES_PER_GROUP: usize = 20;
const MAX_TRACKED_PATHS: usize = 1000;
const MAX_LATENCY_SAMPLES: usize = 256;
const RATE_WINDOW_SECS: u64 = 60;

struct IssueList {
    groups: HashMap<(IssueKind, String, String), IssueGroup>,
}

impl IssueList {
    fn new() -> Self {
        Self {
            groups: HashMap::new(),
        }
    }

    fn record(&mut self, kind: IssueKind, path: &str, cause: &str, occ: Occurrence) {
        let key = (kind, path.to_string(), cause.to_string());
        if let Some(group) = self.groups.get_mut(&key) {
            group.count += 1;
            group.last_seen = occ.unix_secs;
            if group.occurrences.len() >= MAX_OCCURRENCES_PER_GROUP {
                group.occurrences.remove(0);
            }
            group.occurrences.push(occ);
            return;
        }
        if self.groups.len() >= MAX_ISSUE_GROUPS {
            // Evict the group with the oldest `last_seen` — bounded total
            // size (IDEA.md "Bounded total issue-list size ... evict
            // oldest-grouped-entry on overflow").
            if let Some(oldest_key) = self
                .groups
                .iter()
                .min_by_key(|(_, g)| g.last_seen)
                .map(|(k, _)| k.clone())
            {
                self.groups.remove(&oldest_key);
            }
        }
        self.groups.insert(
            key,
            IssueGroup {
                kind,
                count: 1,
                last_seen: occ.unix_secs,
                occurrences: vec![occ],
            },
        );
    }
}

/// Bounded min/avg/max + rough p50/p95 latency tracking for one handler
/// type (IDEA.md "Latency" — "a bounded reservoir or fixed-size sample
/// buffer is fine, no unbounded Vec").
struct HandlerStats {
    count: u64,
    total_ms: u64,
    min_ms: u64,
    max_ms: u64,
    samples: Vec<u64>,
}

impl HandlerStats {
    fn new() -> Self {
        Self {
            count: 0,
            total_ms: 0,
            min_ms: u64::MAX,
            max_ms: 0,
            samples: Vec::new(),
        }
    }

    fn record(&mut self, elapsed: Duration) {
        let ms = elapsed.as_millis().min(u128::from(u64::MAX)) as u64;
        self.count += 1;
        self.total_ms += ms;
        self.min_ms = self.min_ms.min(ms);
        self.max_ms = self.max_ms.max(ms);
        if self.samples.len() >= MAX_LATENCY_SAMPLES {
            self.samples.remove(0);
        }
        self.samples.push(ms);
    }

    fn avg_ms(&self) -> u64 {
        self.total_ms.checked_div(self.count).unwrap_or(0)
    }

    fn percentile(&self, pct: f64) -> u64 {
        if self.samples.is_empty() {
            return 0;
        }
        let mut sorted = self.samples.clone();
        sorted.sort_unstable();
        let idx = ((sorted.len() as f64 - 1.0) * pct).round() as usize;
        sorted[idx.min(sorted.len() - 1)]
    }
}

/// Per-second request-count buckets used only to derive a live
/// requests/sec figure over a short rolling window — never a stored history
/// of every request's timestamp (IDEA.md "Throughput").
struct RateWindow {
    buckets: HashMap<u64, u64>,
}

impl RateWindow {
    fn new() -> Self {
        Self {
            buckets: HashMap::new(),
        }
    }

    fn record(&mut self, now_secs: u64) {
        *self.buckets.entry(now_secs).or_insert(0) += 1;
        self.prune(now_secs);
    }

    fn prune(&mut self, now_secs: u64) {
        self.buckets
            .retain(|secs, _| now_secs.saturating_sub(*secs) < RATE_WINDOW_SECS);
    }

    fn rate_per_sec(&self, now_secs: u64) -> f64 {
        let window_start = now_secs.saturating_sub(RATE_WINDOW_SECS);
        let total: u64 = self
            .buckets
            .iter()
            .filter(|(secs, _)| **secs > window_start && **secs <= now_secs)
            .map(|(_, c)| *c)
            .sum();
        total as f64 / RATE_WINDOW_SECS as f64
    }
}

/// Bounded top-N path counter (IDEA.md "Hot paths" — "bounded `HashMap`,
/// evict/cap it — no unbounded growth").
struct PathCounter {
    counts: HashMap<String, u64>,
}

impl PathCounter {
    fn new() -> Self {
        Self {
            counts: HashMap::new(),
        }
    }

    fn record(&mut self, path: &str) {
        if let Some(c) = self.counts.get_mut(path) {
            *c += 1;
            return;
        }
        if self.counts.len() >= MAX_TRACKED_PATHS
            && let Some(min_key) = self
                .counts
                .iter()
                .min_by_key(|(_, c)| **c)
                .map(|(k, _)| k.clone())
        {
            self.counts.remove(&min_key);
        }
        self.counts.insert(path.to_string(), 1);
    }

    fn top(&self, n: usize) -> Vec<(String, u64)> {
        let mut v: Vec<(String, u64)> = self.counts.iter().map(|(k, c)| (k.clone(), *c)).collect();
        v.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        v.truncate(n);
        v
    }
}

/// Request/response stats + issue list for one cashttpd process (IDEA.md
/// "Request/response stats tracking"). Constructed once in `run()` and
/// shared via `Arc` into every connection/request, same pattern as
/// `proxy_target`.
pub struct Stats {
    started_at: Instant,
    start_wall_secs: u64,
    sandboxing_posture: &'static str,
    proxy_child_pid: AtomicI32,
    in_flight: AtomicI64,
    active_upstream: AtomicI64,
    total_requests: AtomicU64,
    bytes_sent: AtomicU64,
    bytes_received: AtomicU64,
    by_method: Mutex<HashMap<String, u64>>,
    by_status: Mutex<HashMap<u16, u64>>,
    by_class: Mutex<HashMap<&'static str, u64>>,
    by_handler: Mutex<HashMap<HandlerType, HandlerStats>>,
    top_paths: Mutex<PathCounter>,
    top_error_paths: Mutex<PathCounter>,
    rate: Mutex<RateWindow>,
    issues: Mutex<IssueList>,
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn status_class(status: u16) -> &'static str {
    match status / 100 {
        2 => "2xx",
        3 => "3xx",
        4 => "4xx",
        5 => "5xx",
        _ => "other",
    }
}

/// RAII guard decrementing the in-flight counter on drop, so every
/// `handle_request` exit path — including early returns — is covered
/// without threading extra bookkeeping through every call site.
pub struct InFlightGuard<'a> {
    stats: &'a Stats,
}

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        self.stats.in_flight.fetch_sub(1, Ordering::Relaxed);
    }
}

/// RAII guard decrementing the active-upstream-connections counter on drop
/// (IDEA.md "Concurrency" — "active upstream connections when framework
/// proxying is active").
pub struct UpstreamGuard<'a> {
    stats: &'a Stats,
}

impl Drop for UpstreamGuard<'_> {
    fn drop(&mut self) {
        self.stats.active_upstream.fetch_sub(1, Ordering::Relaxed);
    }
}

impl Stats {
    pub fn new(sandboxing_posture: &'static str) -> Self {
        Self {
            started_at: Instant::now(),
            start_wall_secs: now_secs(),
            sandboxing_posture,
            proxy_child_pid: AtomicI32::new(0),
            in_flight: AtomicI64::new(0),
            active_upstream: AtomicI64::new(0),
            total_requests: AtomicU64::new(0),
            bytes_sent: AtomicU64::new(0),
            bytes_received: AtomicU64::new(0),
            by_method: Mutex::new(HashMap::new()),
            by_status: Mutex::new(HashMap::new()),
            by_class: Mutex::new(HashMap::new()),
            by_handler: Mutex::new(HashMap::new()),
            top_paths: Mutex::new(PathCounter::new()),
            top_error_paths: Mutex::new(PathCounter::new()),
            rate: Mutex::new(RateWindow::new()),
            issues: Mutex::new(IssueList::new()),
        }
    }

    pub fn set_proxy_child_pid(&self, pid: u32) {
        self.proxy_child_pid.store(pid as i32, Ordering::SeqCst);
    }

    pub fn total_requests(&self) -> u64 {
        self.total_requests.load(Ordering::Relaxed)
    }

    pub fn in_flight_guard(&self) -> InFlightGuard<'_> {
        self.in_flight.fetch_add(1, Ordering::Relaxed);
        InFlightGuard { stats: self }
    }

    pub fn upstream_guard(&self) -> UpstreamGuard<'_> {
        self.active_upstream.fetch_add(1, Ordering::Relaxed);
        UpstreamGuard { stats: self }
    }

    /// Records the per-request totals every request produces regardless of
    /// how it was handled: by method, by exact status and status class,
    /// throughput, the rolling requests/sec window, and hot/error paths.
    pub fn record_totals(
        &self,
        method: &str,
        path: &str,
        status: u16,
        bytes_sent: u64,
        bytes_received: u64,
    ) {
        self.total_requests.fetch_add(1, Ordering::Relaxed);
        self.bytes_sent.fetch_add(bytes_sent, Ordering::Relaxed);
        self.bytes_received
            .fetch_add(bytes_received, Ordering::Relaxed);
        if let Ok(mut m) = self.by_method.lock() {
            *m.entry(method.to_string()).or_insert(0) += 1;
        }
        if let Ok(mut m) = self.by_status.lock() {
            *m.entry(status).or_insert(0) += 1;
        }
        if let Ok(mut m) = self.by_class.lock() {
            *m.entry(status_class(status)).or_insert(0) += 1;
        }
        if let Ok(mut r) = self.rate.lock() {
            r.record(now_secs());
        }
        if let Ok(mut p) = self.top_paths.lock() {
            p.record(path);
        }
        if status >= 400
            && let Ok(mut p) = self.top_error_paths.lock()
        {
            p.record(path);
        }
    }

    /// Records the handler-type-specific count and latency for a request
    /// (IDEA.md "Totals since start" / "Latency" — tracked per handler
    /// type since a static file, a CGI script, and a proxied framework
    /// request have meaningfully different expected latencies).
    pub fn record_handler(&self, handler: HandlerType, elapsed: Duration) {
        if let Ok(mut m) = self.by_handler.lock() {
            m.entry(handler)
                .or_insert_with(HandlerStats::new)
                .record(elapsed);
        }
    }

    /// Records one occurrence of a tracked issue, grouped by
    /// `(kind, path, cause)` (IDEA.md "Grouping and lifecycle").
    // Each parameter is one field of the `Occurrence`/grouping key this
    // records (IDEA.md "Grouping and lifecycle" needs kind+path+cause for
    // the group, plus method/target/status/referer for the occurrence
    // detail shown per-group) — collapsing them into a struct here would
    // just move the same fields one level out without reducing what call
    // sites (scattered across request handling) have to supply.
    #[allow(clippy::too_many_arguments)]
    pub fn record_issue(
        &self,
        kind: IssueKind,
        path: &str,
        cause: &str,
        method: &str,
        _target: &str,
        status: u16,
        _referer: Option<String>,
    ) {
        let occ = Occurrence {
            unix_secs: now_secs(),
            method: method.to_string(),
            status,
        };
        if let Ok(mut issues) = self.issues.lock() {
            issues.record(kind, path, cause, occ);
        }
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct CountSnapshot {
    pub label: String,
    pub count: u64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ProxySnapshot {
    pub kind: String,
    pub upstream: String,
    pub path_prefix: String,
    pub child_pid: Option<u32>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct HandlerSnapshot {
    pub handler: String,
    pub count: u64,
    pub min_ms: u64,
    pub avg_ms: u64,
    pub max_ms: u64,
    pub p50_ms: u64,
    pub p95_ms: u64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PathCountSnapshot {
    pub path: String,
    pub count: u64,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct OccurrenceSnapshot {
    pub unix_secs: u64,
    pub method: String,
    pub path: String,
    pub target: String,
    pub status: u16,
    pub referer: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct IssueSnapshot {
    pub kind: String,
    pub path: String,
    pub cause_summary: String,
    pub cause: String,
    pub count: u64,
    pub last_seen: u64,
    pub occurrences: Vec<OccurrenceSnapshot>,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct DiagnosticsSnapshot {
    pub started_at: String,
    pub uptime_seconds: u64,
    pub listen: String,
    pub port: u16,
    pub tls_enabled: bool,
    pub base_dir: String,
    pub sandboxing_posture: String,
    pub proxy: Option<ProxySnapshot>,
    pub total_requests: u64,
    pub in_flight: u64,
    pub active_upstream: u64,
    pub requests_per_second: f64,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub by_method: Vec<CountSnapshot>,
    pub by_status: Vec<CountSnapshot>,
    pub by_status_class: Vec<CountSnapshot>,
    pub handlers: Vec<HandlerSnapshot>,
    pub hot_paths: Vec<PathCountSnapshot>,
    pub error_paths: Vec<PathCountSnapshot>,
    pub issues: Vec<IssueSnapshot>,
}

fn rfc3339_timestamp(unix_secs: u64) -> String {
    let timestamp = i64::try_from(unix_secs).unwrap_or(i64::MAX);
    time::OffsetDateTime::from_unix_timestamp(timestamp)
        .ok()
        .and_then(|datetime| {
            datetime
                .format(&time::format_description::well_known::Rfc3339)
                .ok()
        })
        .unwrap_or_else(|| "1970-01-01T00:00:00Z".to_string())
}

impl Stats {
    pub fn snapshot(
        &self,
        opts: &ServeOptions,
        proxy_target: Option<&super::proxy::ProxyTarget>,
    ) -> DiagnosticsSnapshot {
        let by_method = self
            .by_method
            .lock()
            .map(|counts| {
                let mut normalized = std::collections::BTreeMap::new();
                for (label, count) in counts.iter() {
                    *normalized
                        .entry(safe_method(label).to_string())
                        .or_insert(0) += count;
                }
                normalized
                    .into_iter()
                    .map(|(label, count)| CountSnapshot { label, count })
                    .collect()
            })
            .unwrap_or_default();
        let by_status = self
            .by_status
            .lock()
            .map(|counts| {
                let mut values: Vec<_> = counts
                    .iter()
                    .map(|(label, count)| CountSnapshot {
                        label: label.to_string(),
                        count: *count,
                    })
                    .collect();
                values.sort_by(|a, b| {
                    a.label
                        .parse::<u16>()
                        .unwrap_or_default()
                        .cmp(&b.label.parse::<u16>().unwrap_or_default())
                });
                values
            })
            .unwrap_or_default();
        let by_status_class = self
            .by_class
            .lock()
            .map(|counts| {
                let mut values: Vec<_> = counts
                    .iter()
                    .map(|(label, count)| CountSnapshot {
                        label: (*label).to_string(),
                        count: *count,
                    })
                    .collect();
                values.sort_by(|a, b| a.label.cmp(&b.label));
                values
            })
            .unwrap_or_default();
        let handlers = self
            .by_handler
            .lock()
            .map(|counts| {
                HandlerType::ALL
                    .iter()
                    .filter_map(|handler| {
                        counts.get(handler).map(|value| HandlerSnapshot {
                            handler: handler.label().to_string(),
                            count: value.count,
                            min_ms: value.min_ms,
                            avg_ms: value.avg_ms(),
                            max_ms: value.max_ms,
                            p50_ms: value.percentile(0.50),
                            p95_ms: value.percentile(0.95),
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        let hot_paths = self
            .top_paths
            .lock()
            .map(|paths| {
                let count = paths
                    .top(MAX_TRACKED_PATHS)
                    .iter()
                    .map(|(_, count)| count)
                    .sum();
                if count == 0 {
                    Vec::new()
                } else {
                    vec![PathCountSnapshot {
                        path: "/*".to_string(),
                        count,
                    }]
                }
            })
            .unwrap_or_default();
        let error_paths = self
            .top_error_paths
            .lock()
            .map(|paths| {
                let count = paths
                    .top(MAX_TRACKED_PATHS)
                    .iter()
                    .map(|(_, count)| count)
                    .sum();
                if count == 0 {
                    Vec::new()
                } else {
                    vec![PathCountSnapshot {
                        path: "/*".to_string(),
                        count,
                    }]
                }
            })
            .unwrap_or_default();
        let issues = self
            .issues
            .lock()
            .map(|issues| {
                let mut values: Vec<_> = issues
                    .groups
                    .iter()
                    .map(|((_, path, _), group)| IssueSnapshot {
                        kind: group.kind.label().to_string(),
                        path: if path.starts_with('/') { "/*" } else { "-" }.to_string(),
                        cause_summary: "[redacted]".to_string(),
                        cause: "[redacted]".to_string(),
                        count: group.count,
                        last_seen: group.last_seen,
                        occurrences: group
                            .occurrences
                            .iter()
                            .rev()
                            .map(|occurrence| OccurrenceSnapshot {
                                unix_secs: occurrence.unix_secs,
                                method: if matches!(
                                    occurrence.method.as_str(),
                                    "GET"
                                        | "HEAD"
                                        | "POST"
                                        | "PUT"
                                        | "DELETE"
                                        | "PATCH"
                                        | "OPTIONS"
                                ) {
                                    occurrence.method.clone()
                                } else {
                                    "-".to_string()
                                },
                                path: "/*".to_string(),
                                target: "[redacted]".to_string(),
                                status: occurrence.status,
                                referer: None,
                            })
                            .collect(),
                    })
                    .collect();
                values.sort_by_key(|value| std::cmp::Reverse(value.last_seen));
                values
            })
            .unwrap_or_default();
        let proxy = proxy_target.map(|_| {
            let pid = self.proxy_child_pid.load(Ordering::SeqCst);
            ProxySnapshot {
                kind: "configured".to_string(),
                upstream: "[redacted]".to_string(),
                path_prefix: "[redacted]".to_string(),
                child_pid: (pid > 0).then_some(pid as u32),
            }
        });
        let uptime_seconds = self.started_at.elapsed().as_secs();

        DiagnosticsSnapshot {
            started_at: rfc3339_timestamp(self.start_wall_secs),
            uptime_seconds,
            listen: "[redacted]".to_string(),
            port: opts.port,
            tls_enabled: opts.tls_enabled,
            base_dir: "[redacted]".to_string(),
            sandboxing_posture: self.sandboxing_posture.to_string(),
            proxy,
            total_requests: self.total_requests.load(Ordering::Relaxed),
            in_flight: self.in_flight.load(Ordering::Relaxed).max(0) as u64,
            active_upstream: self.active_upstream.load(Ordering::Relaxed).max(0) as u64,
            requests_per_second: self
                .rate
                .lock()
                .map(|rate| rate.rate_per_sec(now_secs()))
                .unwrap_or(0.0),
            bytes_sent: self.bytes_sent.load(Ordering::Relaxed),
            bytes_received: self.bytes_received.load(Ordering::Relaxed),
            by_method,
            by_status,
            by_status_class,
            handlers,
            hot_paths,
            error_paths,
            issues,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn test_opts() -> ServeOptions {
        crate::config::Resolved {
            base_dir: crate::common::test_support::root(),
            listen: "127.0.0.1".to_string(),
            port: 8080,
            log_dir: crate::common::test_support::root(),
            debug: false,
            fqdn: None,
            tls_enabled: false,
            directory_listing: false,
            mime_types: Default::default(),
            script_handlers: Default::default(),
            proxy: Default::default(),
            logging_access_file: "cashttpd_access.log".to_string(),
            logging_access_format: "combined".to_string(),
            logging_access_rotate: "weekly,50MB".to_string(),
            logging_error_file: "cashttpd_error.log".to_string(),
            logging_error_format: "standard".to_string(),
            logging_error_rotate: "weekly,50MB".to_string(),
            log_level: "debug".to_string(),
            log_rotate: "weekly,50MB".to_string(),
            log_retention: "0".to_string(),
            log_compress: true,
            app_log: crate::config::LogOptions::application(),
            app_error_log: crate::config::LogOptions::error(),
            theme: crate::config::ThemePreference::Dark,
            output_color: None,
            output_emoji: None,
            shutdown_timeout_secs: 30,
            sidecar_enabled: false,
            sidecar_address: "127.0.0.1".to_string(),
            sidecar_port: None,
            sidecar_tokens: Default::default(),
            ssi_extensions: crate::config::builtin_ssi_extensions(),
            security_headers: crate::config::builtin_security_headers(
                false,
                crate::config::ServerTokens::Full,
            ),
            cors: Some(crate::config::builtin_cors_headers()),
            project_config_path: PathBuf::new(),
        }
    }

    #[test]
    fn rfc3339_timestamps_preserve_64_bit_epoch_boundaries() {
        for seconds in [
            2_147_483_647_u64,
            2_147_483_648,
            2_208_988_800,
            253_402_207_200,
        ] {
            let formatted = rfc3339_timestamp(seconds);
            let serialized = serde_json::to_string(&formatted).unwrap();
            let restored: String = serde_json::from_str(&serialized).unwrap();
            let parsed: jiff::Timestamp = restored.parse().unwrap();
            assert_eq!(parsed.as_second(), seconds as i64, "{seconds}");
        }
    }

    #[test]
    fn records_totals_by_method_and_status_and_class() {
        let stats = Stats::new("test posture");
        stats.record_totals("GET", "/a", 200, 100, 0);
        stats.record_totals("GET", "/b", 404, 0, 0);
        stats.record_totals("POST", "/c", 500, 10, 20);
        assert_eq!(stats.total_requests(), 3);
        let by_method = stats.by_method.lock().unwrap();
        assert_eq!(by_method.get("GET"), Some(&2));
        assert_eq!(by_method.get("POST"), Some(&1));
        drop(by_method);
        let by_status = stats.by_status.lock().unwrap();
        assert_eq!(by_status.get(&200), Some(&1));
        assert_eq!(by_status.get(&404), Some(&1));
        drop(by_status);
        let by_class = stats.by_class.lock().unwrap();
        assert_eq!(by_class.get("2xx"), Some(&1));
        assert_eq!(by_class.get("4xx"), Some(&1));
        assert_eq!(by_class.get("5xx"), Some(&1));
    }

    #[test]
    fn records_handler_type_counts_and_latency() {
        let stats = Stats::new("test posture");
        stats.record_handler(HandlerType::StaticFile, Duration::from_millis(10));
        stats.record_handler(HandlerType::StaticFile, Duration::from_millis(20));
        stats.record_handler(HandlerType::ScriptCgi, Duration::from_millis(5));
        let by_handler = stats.by_handler.lock().unwrap();
        let sf = by_handler.get(&HandlerType::StaticFile).unwrap();
        assert_eq!(sf.count, 2);
        assert_eq!(sf.min_ms, 10);
        assert_eq!(sf.max_ms, 20);
        assert_eq!(sf.avg_ms(), 15);
        assert_eq!(by_handler.get(&HandlerType::ScriptCgi).unwrap().count, 1);
    }

    #[test]
    fn issue_grouping_increments_occurrence_count_not_new_entries() {
        let stats = Stats::new("test posture");
        for _ in 0..5 {
            stats.record_issue(
                IssueKind::BrokenStaticRef,
                "/css/main.css",
                "404 not found",
                "GET",
                "/base/css/main.css",
                404,
                Some("/index.html".to_string()),
            );
        }
        let issues = stats.issues.lock().unwrap();
        assert_eq!(issues.groups.len(), 1);
        let group = issues.groups.values().next().unwrap();
        assert_eq!(group.count, 5);
        assert!(group.occurrences.len() <= MAX_OCCURRENCES_PER_GROUP);
    }

    #[test]
    fn issue_grouping_keeps_distinct_cause_separate() {
        let stats = Stats::new("test posture");
        stats.record_issue(
            IssueKind::ScriptFailure,
            "/cgi-bin/a.pl",
            "exit code 1",
            "GET",
            "/base/cgi-bin/a.pl",
            500,
            None,
        );
        stats.record_issue(
            IssueKind::ScriptFailure,
            "/cgi-bin/a.pl",
            "exit code 2",
            "GET",
            "/base/cgi-bin/a.pl",
            500,
            None,
        );
        let issues = stats.issues.lock().unwrap();
        assert_eq!(issues.groups.len(), 2);
    }

    #[test]
    fn in_flight_guard_increments_and_decrements() {
        let stats = Stats::new("test posture");
        assert_eq!(stats.in_flight.load(Ordering::Relaxed), 0);
        {
            let _g = stats.in_flight_guard();
            assert_eq!(stats.in_flight.load(Ordering::Relaxed), 1);
        }
        assert_eq!(stats.in_flight.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn upstream_guard_increments_and_decrements() {
        let stats = Stats::new("test posture");
        {
            let _g = stats.upstream_guard();
            assert_eq!(stats.active_upstream.load(Ordering::Relaxed), 1);
        }
        assert_eq!(stats.active_upstream.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn snapshot_preserves_empty_diagnostics_state() {
        let stats = Stats::new("unavailable on this platform");
        let opts = test_opts();
        let snapshot = stats.snapshot(&opts, None);
        assert_eq!(snapshot.total_requests, 0);
        assert_eq!(snapshot.listen, "[redacted]");
        assert!(snapshot.handlers.is_empty());
        assert!(snapshot.hot_paths.is_empty());
        assert!(snapshot.issues.is_empty());
    }

    #[test]
    fn snapshot_preserves_totals_handlers_paths_and_issue_occurrences() {
        let stats = Stats::new("active (best-effort)");
        let opts = test_opts();
        stats.record_totals("GET", "/index.html", 200, 512, 0);
        stats.record_totals("GET", "/missing.css", 404, 0, 0);
        stats.record_handler(HandlerType::StaticFile, Duration::from_millis(3));
        stats.record_handler(HandlerType::ScriptCgi, Duration::from_millis(40));
        stats.record_issue(
            IssueKind::BrokenStaticRef,
            "/missing.css",
            "404 not found",
            "GET",
            "/base/missing.css",
            404,
            Some("/index.html".to_string()),
        );
        stats.record_issue(
            IssueKind::ScriptFailure,
            "/cgi-bin/broken.pl",
            "exited with status code 1\nsome stderr output",
            "GET",
            "/base/cgi-bin/broken.pl",
            500,
            Some("/index.html".to_string()),
        );
        let target = super::super::proxy::ProxyTarget {
            kind: "vite".to_string(),
            command: "npm run dev".to_string(),
            upstream: "127.0.0.1:5173".to_string(),
            path_prefix: "/".to_string(),
        };
        stats.set_proxy_child_pid(1234);
        let snapshot = stats.snapshot(&opts, Some(&target));
        assert_eq!(snapshot.total_requests, 2);
        assert_eq!(snapshot.by_method[0].label, "GET");
        assert_eq!(snapshot.by_method[0].count, 2);
        assert!(
            snapshot
                .handlers
                .iter()
                .any(|handler| { handler.handler == "static file" && handler.count == 1 })
        );
        assert!(snapshot.hot_paths.iter().any(|path| path.path == "/*"));
        assert!(snapshot.error_paths.iter().any(|path| path.path == "/*"));
        let issue = snapshot
            .issues
            .iter()
            .find(|issue| issue.kind == "script/CGI failure")
            .unwrap();
        assert_eq!(issue.count, 1);
        assert_eq!(issue.path, "/*");
        assert_eq!(issue.cause, "[redacted]");
        assert_eq!(issue.cause_summary, "[redacted]");
        let occurrence = issue.occurrences.first().unwrap();
        assert_eq!(occurrence.method, "GET");
        assert_eq!(occurrence.path, "/*");
        assert_eq!(occurrence.target, "[redacted]");
        assert_eq!(occurrence.status, 500);
        assert_eq!(occurrence.referer, None);
        let proxy = snapshot.proxy.unwrap();
        assert_eq!(proxy.child_pid, Some(1234));
        assert_eq!(proxy.kind, "configured");
        assert_eq!(proxy.upstream, "[redacted]");
        assert_eq!(proxy.path_prefix, "[redacted]");
        assert_eq!(snapshot.base_dir, "[redacted]");
        assert_eq!(snapshot.listen, "[redacted]");
        assert_eq!(snapshot.issues.len(), 2);
    }

    #[test]
    fn snapshot_redacts_nonstandard_request_methods() {
        let stats = Stats::new("test posture");
        let opts = test_opts();
        stats.record_totals("X-Secret-Token", "/private/person@example.test", 400, 0, 0);
        let snapshot = stats.snapshot(&opts, None);
        assert_eq!(snapshot.by_method.len(), 1);
        assert_eq!(snapshot.by_method[0].label, "-");
        assert_eq!(snapshot.by_method[0].count, 1);
    }

    #[test]
    fn issue_list_evicts_oldest_group_on_overflow() {
        let stats = Stats::new("test posture");
        for i in 0..(MAX_ISSUE_GROUPS + 5) {
            stats.record_issue(
                IssueKind::BrokenStaticRef,
                &format!("/path-{i}"),
                "404 not found",
                "GET",
                &format!("/base/path-{i}"),
                404,
                None,
            );
        }
        let issues = stats.issues.lock().unwrap();
        assert!(issues.groups.len() <= MAX_ISSUE_GROUPS);
    }

    #[test]
    fn top_paths_bounded_and_sorted() {
        let stats = Stats::new("test posture");
        for i in 0..5 {
            for _ in 0..(i + 1) {
                stats.record_totals("GET", &format!("/p{i}"), 200, 0, 0);
            }
        }
        let top = stats.top_paths.lock().unwrap().top(2);
        assert_eq!(top.len(), 2);
        assert_eq!(top[0].0, "/p4");
        assert_eq!(top[1].0, "/p3");
    }
}
