use std::collections::BTreeMap;
use std::io;
use std::net::{IpAddr, SocketAddr, TcpListener};
use std::path::Path;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use base64::Engine as _;
use bytes::Bytes;
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::header::{AUTHORIZATION, CONTENT_TYPE, WWW_AUTHENTICATE};
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use secrecy::{ExposeSecret, SecretString};
use serde_json::{Value, json};
use tokio::task::JoinSet;
use tokio::time::timeout;

use super::info::DiagnosticsSnapshot;

const SERVICES: [&str; 3] = ["prometheus", "grafana", "loki"];
type SharedServiceTokens = Arc<RwLock<BTreeMap<String, SecretString>>>;
#[cfg(test)]
const METRIC_NAMES: [&str; 23] = [
    "cashttpd_requests_total",
    "cashttpd_requests_in_flight",
    "cashttpd_active_upstream_connections",
    "cashttpd_requests_per_second",
    "cashttpd_bytes_sent_total",
    "cashttpd_bytes_received_total",
    "cashttpd_process_uptime_seconds",
    "cashttpd_requests_by_method",
    "cashttpd_responses_by_status",
    "cashttpd_responses_by_status_class",
    "cashttpd_handler_requests_total",
    "cashttpd_handler_latency_min_milliseconds",
    "cashttpd_handler_latency_average_milliseconds",
    "cashttpd_handler_latency_max_milliseconds",
    "cashttpd_handler_latency_p50_milliseconds",
    "cashttpd_handler_latency_p95_milliseconds",
    "cashttpd_hot_path_requests_total",
    "cashttpd_error_path_requests_total",
    "cashttpd_issue_occurrences_total",
    "cashttpd_issue_last_seen_timestamp_seconds",
    "cashttpd_server_info",
    "cashttpd_proxy_child_pid",
    "cashttpd_proxy_info",
];

pub(crate) struct BoundSidecar {
    listener: TcpListener,
    tokens: SharedServiceTokens,
}

impl BoundSidecar {
    #[cfg(test)]
    pub(crate) fn for_test(listener: TcpListener) -> Self {
        Self {
            listener,
            tokens: Arc::new(RwLock::new(BTreeMap::new())),
        }
    }

    pub(crate) fn clone_parts(&self) -> io::Result<(TcpListener, SharedServiceTokens)> {
        Ok((self.listener.try_clone()?, Arc::clone(&self.tokens)))
    }

    pub(crate) fn replace_tokens(&self, tokens: BTreeMap<String, SecretString>) {
        *self
            .tokens
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = tokens;
    }
}

pub(crate) fn bind(opts: &crate::config::Resolved) -> io::Result<Option<BoundSidecar>> {
    if !opts.sidecar_enabled {
        return Ok(None);
    }
    let port = opts.sidecar_port.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            crate::common::i18n::text("config.error.sidecar_port_required"),
        )
    })?;
    let address = opts.sidecar_address.parse::<IpAddr>().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            crate::common::i18n::text("config.error.sidecar_address_invalid"),
        )
    })?;
    let listener = TcpListener::bind(SocketAddr::new(address, port))?;
    listener.set_nonblocking(true)?;
    let tokens = load_tokens(&opts.base_dir, &opts.sidecar_tokens)?;
    Ok(Some(BoundSidecar {
        listener,
        tokens: Arc::new(RwLock::new(tokens)),
    }))
}

pub(crate) fn reload_tokens(
    base_dir: &Path,
    configured: &BTreeMap<String, SecretString>,
) -> io::Result<BTreeMap<String, SecretString>> {
    load_tokens(base_dir, configured)
}

pub(crate) async fn serve(
    listener: tokio::net::TcpListener,
    tokens: SharedServiceTokens,
    snapshot: Arc<dyn Fn() -> DiagnosticsSnapshot + Send + Sync>,
    mut stop: tokio::sync::watch::Receiver<bool>,
    drain_timeout: Duration,
) -> io::Result<()> {
    let mut connections = JoinSet::new();

    loop {
        tokio::select! {
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                let (stream, _) = accepted?;
                let tokens = Arc::clone(&tokens);
                let snapshot = Arc::clone(&snapshot);
                connections.spawn(async move {
                    let service = service_fn(move |request| {
                        let tokens = Arc::clone(&tokens);
                        let snapshot = Arc::clone(&snapshot);
                        async move { handle_request(request, &tokens, snapshot.as_ref()) }
                    });
                    let result = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                    if let Err(error) = result {
                        Err(io::Error::other(error))
                    } else {
                        Ok(())
                    }
                });
            }
            Some(_) = connections.join_next(), if !connections.is_empty() => {}
        }
    }

    let drain = async { while connections.join_next().await.is_some() {} };
    if timeout(drain_timeout, drain).await.is_err() {
        connections.abort_all();
        while connections.join_next().await.is_some() {}
    }
    Ok(())
}

fn handle_request(
    request: Request<Incoming>,
    tokens: &SharedServiceTokens,
    snapshot: &(dyn Fn() -> DiagnosticsSnapshot + Send + Sync),
) -> Result<Response<Full<Bytes>>, hyper::Error> {
    let tokens = tokens
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let authorization = request
        .headers()
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok());
    Ok(route_request(
        request.method(),
        request.uri().path(),
        authorization,
        &tokens,
        snapshot,
    ))
}

fn route_request(
    method: &Method,
    path: &str,
    authorization: Option<&str>,
    tokens: &BTreeMap<String, SecretString>,
    snapshot: &(dyn Fn() -> DiagnosticsSnapshot + Send + Sync),
) -> Response<Full<Bytes>> {
    if method != Method::GET {
        return response(
            StatusCode::METHOD_NOT_ALLOWED,
            "text/plain; charset=utf-8",
            "method not allowed",
        );
    }

    if path == "/server/healthz" {
        let diagnostics = snapshot();
        let status = health_status(&diagnostics);
        let timestamp = time::OffsetDateTime::now_utc()
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string());
        return json_response(
            health_http_status(status),
            json!({
                "status": status,
                "version": crate::support::version::VERSION,
                "uptime": format!("{}s", diagnostics.uptime_seconds),
                "timestamp": timestamp,
            }),
        );
    }

    let Some(service) = path.strip_prefix("/server/metrics/") else {
        return not_found();
    };
    if !SERVICES.contains(&service) {
        return not_found();
    }
    let Some(expected) = tokens.get(service) else {
        return not_found();
    };
    let authorized = bearer_token(authorization).is_some_and(|provided| {
        aws_lc_rs::constant_time::verify_slices_are_equal(
            expected.expose_secret().as_bytes(),
            provided.as_bytes(),
        )
        .is_ok()
    });
    if !authorized {
        let mut response = response(
            StatusCode::UNAUTHORIZED,
            "application/json; charset=utf-8",
            r#"{"error":"unauthorized"}"#,
        );
        response.headers_mut().insert(
            WWW_AUTHENTICATE,
            hyper::header::HeaderValue::from_static("Bearer"),
        );
        return response;
    }

    let diagnostics = snapshot();
    match service {
        "prometheus" => response(
            StatusCode::OK,
            "text/plain; version=0.0.4; charset=utf-8",
            prometheus_metrics(&diagnostics),
        ),
        "grafana" => json_response(StatusCode::OK, grafana_dashboard()),
        "loki" => json_response(
            StatusCode::OK,
            json!({
                "enabled": false,
                "last_success": Value::Null,
                "last_error": Value::Null,
            }),
        ),
        _ => not_found(),
    }
}

fn health_status(snapshot: &DiagnosticsSnapshot) -> &'static str {
    if snapshot
        .proxy
        .as_ref()
        .is_some_and(|proxy| proxy.child_pid.is_none_or(|pid| pid == 0))
    {
        "degraded"
    } else {
        "healthy"
    }
}

fn health_http_status(status: &str) -> StatusCode {
    if status == "unhealthy" {
        StatusCode::SERVICE_UNAVAILABLE
    } else {
        StatusCode::OK
    }
}

fn bearer_token(authorization: Option<&str>) -> Option<&str> {
    let (scheme, token) = authorization?.split_once(' ')?;
    if scheme.eq_ignore_ascii_case("Bearer") && !token.is_empty() {
        Some(token)
    } else {
        None
    }
}

fn response(
    status: StatusCode,
    content_type: &'static str,
    body: impl Into<Bytes>,
) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header(CONTENT_TYPE, content_type)
        .body(Full::new(body.into()))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
}

fn json_response(status: StatusCode, value: Value) -> Response<Full<Bytes>> {
    response(
        status,
        "application/json; charset=utf-8",
        serde_json::to_vec(&value).unwrap_or_else(|_| b"{}".to_vec()),
    )
}

fn not_found() -> Response<Full<Bytes>> {
    response(
        StatusCode::NOT_FOUND,
        "application/json; charset=utf-8",
        r#"{"error":"not found"}"#,
    )
}

fn prometheus_metrics(snapshot: &DiagnosticsSnapshot) -> String {
    let mut output = String::new();
    push_counter(
        &mut output,
        "cashttpd_requests_total",
        snapshot.total_requests,
    );
    push_gauge(
        &mut output,
        "cashttpd_requests_in_flight",
        snapshot.in_flight,
    );
    push_gauge(
        &mut output,
        "cashttpd_active_upstream_connections",
        snapshot.active_upstream,
    );
    push_gauge(
        &mut output,
        "cashttpd_requests_per_second",
        snapshot.requests_per_second,
    );
    push_counter(
        &mut output,
        "cashttpd_bytes_sent_total",
        snapshot.bytes_sent,
    );
    push_counter(
        &mut output,
        "cashttpd_bytes_received_total",
        snapshot.bytes_received,
    );
    push_gauge(
        &mut output,
        "cashttpd_process_uptime_seconds",
        snapshot.uptime_seconds,
    );
    for (metric, counts, label_name) in [
        ("cashttpd_requests_by_method", &snapshot.by_method, "method"),
        (
            "cashttpd_responses_by_status",
            &snapshot.by_status,
            "status",
        ),
        (
            "cashttpd_responses_by_status_class",
            &snapshot.by_status_class,
            "class",
        ),
    ] {
        for count in counts {
            push_labeled_counter(&mut output, metric, label_name, &count.label, count.count);
        }
    }
    for handler in &snapshot.handlers {
        let label = escape_label(&handler.handler);
        push_counter_type(&mut output, "cashttpd_handler_requests_total");
        output.push_str(&format!(
            "cashttpd_handler_requests_total{{handler=\"{label}\"}} {}\n",
            handler.count
        ));
        for (metric, value) in [
            ("cashttpd_handler_latency_min_milliseconds", handler.min_ms),
            (
                "cashttpd_handler_latency_average_milliseconds",
                handler.avg_ms,
            ),
            ("cashttpd_handler_latency_max_milliseconds", handler.max_ms),
            ("cashttpd_handler_latency_p50_milliseconds", handler.p50_ms),
            ("cashttpd_handler_latency_p95_milliseconds", handler.p95_ms),
        ] {
            push_gauge_type(&mut output, metric);
            output.push_str(&format!("{metric}{{handler=\"{label}\"}} {value}\n"));
        }
    }
    for path in &snapshot.hot_paths {
        push_labeled_counter(
            &mut output,
            "cashttpd_hot_path_requests_total",
            "path",
            &path.path,
            path.count,
        );
    }
    for path in &snapshot.error_paths {
        push_labeled_counter(
            &mut output,
            "cashttpd_error_path_requests_total",
            "path",
            &path.path,
            path.count,
        );
    }
    push_gauge_type(&mut output, "cashttpd_issue_last_seen_timestamp_seconds");
    for issue in &snapshot.issues {
        push_labeled_counter(
            &mut output,
            "cashttpd_issue_occurrences_total",
            "kind",
            &issue.kind,
            issue.count,
        );
        output.push_str(&format!(
            "cashttpd_issue_last_seen_timestamp_seconds{{kind=\"{}\"}} {}\n",
            escape_label(&issue.kind),
            issue.last_seen
        ));
    }
    push_gauge_type(&mut output, "cashttpd_server_info");
    output.push_str(&format!(
        "cashttpd_server_info{{listen=\"{}\",port=\"{}\",tls_enabled=\"{}\"}} 1\n",
        escape_label(&snapshot.listen),
        snapshot.port,
        snapshot.tls_enabled
    ));
    if let Some(proxy) = &snapshot.proxy {
        push_gauge_type(&mut output, "cashttpd_proxy_child_pid");
        if let Some(pid) = proxy.child_pid {
            output.push_str(&format!(
                "cashttpd_proxy_child_pid{{kind=\"{}\"}} {}\n",
                escape_label(&proxy.kind),
                pid
            ));
        }
        push_gauge_type(&mut output, "cashttpd_proxy_info");
        output.push_str(&format!(
            "cashttpd_proxy_info{{kind=\"{}\",upstream=\"{}\",path_prefix=\"{}\"}} 1\n",
            escape_label(&proxy.kind),
            escape_label(&proxy.upstream),
            escape_label(&proxy.path_prefix)
        ));
    }
    output
}

fn push_counter(output: &mut String, name: &str, value: impl std::fmt::Display) {
    output.push_str(&format!("# TYPE {name} counter\n{name} {value}\n"));
}

fn push_gauge(output: &mut String, name: &str, value: impl std::fmt::Display) {
    output.push_str(&format!("# TYPE {name} gauge\n{name} {value}\n"));
}

fn push_labeled_counter(output: &mut String, name: &str, key: &str, label: &str, value: u64) {
    push_counter_type(output, name);
    output.push_str(&format!(
        "{name}{{{key}=\"{}\"}} {value}\n",
        escape_label(label)
    ));
}

fn push_counter_type(output: &mut String, name: &str) {
    let declaration = format!("# TYPE {name} counter\n");
    if !output.contains(&declaration) {
        output.push_str(&declaration);
    }
}

fn push_gauge_type(output: &mut String, name: &str) {
    let declaration = format!("# TYPE {name} gauge\n");
    if !output.contains(&declaration) {
        output.push_str(&declaration);
    }
}

fn escape_label(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('\n', "\\n")
        .replace('"', "\\\"")
}

fn grafana_dashboard() -> Value {
    let queries = [
        ("Total requests", "cashttpd_requests_total"),
        ("Requests in flight", "cashttpd_requests_in_flight"),
        (
            "Active upstream connections",
            "cashttpd_active_upstream_connections",
        ),
        ("Requests per second", "cashttpd_requests_per_second"),
        ("Bytes sent", "cashttpd_bytes_sent_total"),
        ("Bytes received", "cashttpd_bytes_received_total"),
        ("Uptime seconds", "cashttpd_process_uptime_seconds"),
        ("Requests by method", "cashttpd_requests_by_method"),
        ("Responses by status", "cashttpd_responses_by_status"),
        (
            "Responses by status class",
            "cashttpd_responses_by_status_class",
        ),
        ("Handler requests", "cashttpd_handler_requests_total"),
        (
            "Handler latency minimum",
            "cashttpd_handler_latency_min_milliseconds",
        ),
        (
            "Handler latency average",
            "cashttpd_handler_latency_average_milliseconds",
        ),
        (
            "Handler latency maximum",
            "cashttpd_handler_latency_max_milliseconds",
        ),
        (
            "Handler latency p50",
            "cashttpd_handler_latency_p50_milliseconds",
        ),
        (
            "Handler latency p95",
            "cashttpd_handler_latency_p95_milliseconds",
        ),
        ("Hot paths", "cashttpd_hot_path_requests_total"),
        ("Error paths", "cashttpd_error_path_requests_total"),
        ("Issue occurrences", "cashttpd_issue_occurrences_total"),
        (
            "Issue last seen",
            "cashttpd_issue_last_seen_timestamp_seconds",
        ),
        ("Server information", "cashttpd_server_info"),
        ("Proxy child process", "cashttpd_proxy_child_pid"),
        ("Proxy information", "cashttpd_proxy_info"),
    ];
    let panels: Vec<Value> = queries
        .iter()
        .enumerate()
        .map(|(index, (title, expression))| {
            json!({
                "id": index + 1,
                "type": "timeseries",
                "title": title,
                "gridPos": {"h": 8, "w": 12, "x": (index % 2) * 12, "y": (index / 2) * 8},
                "targets": [{"refId": "A", "expr": expression, "legendFormat": "{{instance}}", "datasource": {"type": "prometheus", "uid": "${DS_PROMETHEUS}"}}],
                "fieldConfig": {"defaults": {}, "overrides": []},
                "options": {"legend": {"displayMode": "list", "placement": "bottom"}, "tooltip": {"mode": "single"}}
            })
        })
        .collect();
    json!({
        "__inputs": [{"name": "DS_PROMETHEUS", "label": "Prometheus", "description": "", "type": "datasource", "pluginId": "prometheus", "pluginName": "Prometheus"}],
        "__requires": [{"type": "grafana", "id": "grafana", "name": "Grafana", "version": "10.0.0"}],
        "annotations": {"list": []},
        "editable": true,
        "fiscalYearStartMonth": 0,
        "graphTooltip": 0,
        "id": null,
        "links": [],
        "panels": panels,
        "refresh": "30s",
        "schemaVersion": 39,
        "style": "dark",
        "tags": ["cashttpd"],
        "templating": {"list": []},
        "time": {"from": "now-1h", "to": "now"},
        "timepicker": {},
        "timezone": "browser",
        "title": "cashttpd",
        "version": 1,
        "weekStart": ""
    })
}

fn load_tokens(
    base_dir: &Path,
    configured: &BTreeMap<String, SecretString>,
) -> io::Result<BTreeMap<String, SecretString>> {
    let project = crate::config::derived_name(base_dir);
    let directory = crate::platform::paths::data_dir()
        .join("sidecar")
        .join(project);
    fs_create_private_dir(&directory)?;
    let mut tokens = BTreeMap::new();
    for service in SERVICES {
        let path = directory.join(format!("{service}.token"));
        let token = match configured.get(service) {
            Some(token) if !token.expose_secret().is_empty() => {
                store_token(&path, token.expose_secret())?;
                token.expose_secret().to_string()
            }
            Some(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    crate::common::i18n::message(
                        "config.error.sidecar_token_empty",
                        &[("service", service)],
                    ),
                ));
            }
            None => load_or_create_token(&path)?,
        };
        tokens.insert(service.to_string(), SecretString::from(token));
    }
    Ok(tokens)
}

fn load_or_create_token(path: &Path) -> io::Result<String> {
    crate::config::with_file_lock(path, || load_or_create_token_locked(path))
}

fn load_or_create_token_locked(path: &Path) -> io::Result<String> {
    match std::fs::read_to_string(path) {
        Ok(value) if !value.trim().is_empty() => {
            set_private_file_permissions(path)?;
            return Ok(value.trim().to_string());
        }
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }

    let mut random = [0_u8; 32];
    aws_lc_rs::rand::fill(&mut random)
        .map_err(|_| io::Error::other("cryptographic token generation failed"))?;
    let token = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(random);
    match create_private_file(path, &token) {
        Ok(()) => Ok(token),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            let stored = std::fs::read_to_string(path)?;
            if stored.trim().is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "sidecar token file is empty",
                ));
            }
            set_private_file_permissions(path)?;
            Ok(stored.trim().to_string())
        }
        Err(error) => Err(error),
    }
}

fn store_token(path: &Path, token: &str) -> io::Result<()> {
    crate::config::with_file_lock(path, || store_token_locked(path, token))
}

fn store_token_locked(path: &Path, token: &str) -> io::Result<()> {
    crate::config::write_atomic_owner_only(path, token)?;
    set_private_file_permissions(path)
}

fn create_private_file(path: &Path, token: &str) -> io::Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => return Err(io::Error::from(io::ErrorKind::AlreadyExists)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    crate::config::write_atomic_owner_only(path, token)
}

fn fs_create_private_dir(path: &Path) -> io::Result<()> {
    std::fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn set_private_file_permissions(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt as _;
    use std::path::PathBuf;

    fn diagnostics() -> DiagnosticsSnapshot {
        DiagnosticsSnapshot {
            started_at: "2026-12-27T10:00:00Z".to_string(),
            uptime_seconds: 42,
            listen: "127.0.0.1".to_string(),
            port: 8080,
            tls_enabled: false,
            base_dir: "/tmp/site".to_string(),
            sandboxing_posture: "none".to_string(),
            proxy: None,
            total_requests: 3,
            in_flight: 1,
            active_upstream: 0,
            requests_per_second: 1.5,
            bytes_sent: 128,
            bytes_received: 12,
            by_method: vec![crate::server::info::CountSnapshot {
                label: "GET".to_string(),
                count: 3,
            }],
            by_status: vec![crate::server::info::CountSnapshot {
                label: "200".to_string(),
                count: 3,
            }],
            by_status_class: vec![crate::server::info::CountSnapshot {
                label: "2xx".to_string(),
                count: 3,
            }],
            handlers: vec![crate::server::info::HandlerSnapshot {
                handler: "static file".to_string(),
                count: 3,
                min_ms: 1,
                avg_ms: 2,
                max_ms: 3,
                p50_ms: 2,
                p95_ms: 3,
            }],
            hot_paths: vec![crate::server::info::PathCountSnapshot {
                path: "/".to_string(),
                count: 3,
            }],
            error_paths: Vec::new(),
            issues: Vec::new(),
        }
    }

    fn snapshot_fn() -> impl Fn() -> DiagnosticsSnapshot + Send + Sync {
        diagnostics
    }

    fn tokens() -> BTreeMap<String, SecretString> {
        BTreeMap::from([
            ("prometheus".to_string(), SecretString::from("prom-token")),
            ("grafana".to_string(), SecretString::from("graf-token")),
            ("loki".to_string(), SecretString::from("loki-token")),
        ])
    }

    #[test]
    fn label_escaping_protects_prometheus_exposition() {
        assert_eq!(escape_label("a\\b\"c\nd"), "a\\\\b\\\"c\\nd");
    }

    #[test]
    fn dashboard_covers_the_prometheus_metrics() {
        let dashboard = grafana_dashboard();
        let serialized = serde_json::to_string(&dashboard).unwrap();
        for metric in METRIC_NAMES {
            assert!(serialized.contains(metric), "Grafana omits {metric}");
        }
    }

    #[test]
    fn health_route_is_unauthenticated_and_returns_contract_fields() {
        let snapshot = diagnostics();
        assert_eq!(health_status(&snapshot), "healthy");
        assert_eq!(health_http_status("healthy"), StatusCode::OK);
        assert_eq!(health_http_status("degraded"), StatusCode::OK);
        assert_eq!(
            health_http_status("unhealthy"),
            StatusCode::SERVICE_UNAVAILABLE
        );
        let response = route_request(
            &Method::GET,
            "/server/healthz",
            None,
            &tokens(),
            &snapshot_fn(),
        );
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers().get(CONTENT_TYPE).unwrap(),
            "application/json; charset=utf-8"
        );
        let body = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(response.into_body().collect())
            .unwrap()
            .to_bytes();
        let value: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(value["status"], "healthy");
        assert_eq!(value["version"], crate::support::version::VERSION);
        assert_eq!(value["uptime"], "42s");
        assert!(value["timestamp"].as_str().unwrap().ends_with('Z'));
    }

    #[test]
    fn health_is_degraded_when_proxy_child_is_missing() {
        let mut proxy_snapshot = diagnostics();
        let proxy = crate::server::info::ProxySnapshot {
            kind: "framework".to_string(),
            upstream: "127.0.0.1:3000".to_string(),
            path_prefix: "/".to_string(),
            child_pid: None,
        };
        assert!(proxy.child_pid.is_none());
        proxy_snapshot.proxy = Some(proxy);
        let status = health_status(&proxy_snapshot);
        assert_eq!(status, "degraded");
        assert_eq!(health_http_status(status), StatusCode::OK);
    }

    #[test]
    fn metrics_route_requires_its_service_token_and_unknown_services_are_404() {
        let service_tokens = tokens();
        let snapshot = snapshot_fn();
        let missing = route_request(
            &Method::GET,
            "/server/metrics/prometheus",
            None,
            &service_tokens,
            &snapshot,
        );
        assert_eq!(missing.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(missing.headers().get(WWW_AUTHENTICATE).unwrap(), "Bearer");

        let wrong = route_request(
            &Method::GET,
            "/server/metrics/prometheus",
            Some("Bearer wrong-token"),
            &service_tokens,
            &snapshot,
        );
        assert_eq!(wrong.status(), StatusCode::UNAUTHORIZED);

        let correct = route_request(
            &Method::GET,
            "/server/metrics/prometheus",
            Some("Bearer prom-token"),
            &service_tokens,
            &snapshot,
        );
        assert_eq!(correct.status(), StatusCode::OK);

        for (service, token) in [("grafana", "graf-token"), ("loki", "loki-token")] {
            let authorized = route_request(
                &Method::GET,
                &format!("/server/metrics/{service}"),
                Some(&format!("bearer {token}")),
                &service_tokens,
                &snapshot,
            );
            assert_eq!(authorized.status(), StatusCode::OK, "{service} token");
        }

        let unknown = route_request(
            &Method::GET,
            "/server/metrics/unknown",
            None,
            &service_tokens,
            &snapshot,
        );
        assert_eq!(unknown.status(), StatusCode::NOT_FOUND);
    }

    #[test]
    fn loki_route_reports_only_local_sink_delivery_state() {
        let response = route_request(
            &Method::GET,
            "/server/metrics/loki",
            Some("Bearer loki-token"),
            &tokens(),
            &snapshot_fn(),
        );
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers().get(CONTENT_TYPE).unwrap(),
            "application/json; charset=utf-8"
        );
    }

    #[test]
    fn sidecar_service_tokens_can_be_replaced_without_rebinding_listener() {
        let bound = BoundSidecar {
            listener: TcpListener::bind("127.0.0.1:0").unwrap(),
            tokens: Arc::new(RwLock::new(tokens())),
        };
        let updated = BTreeMap::from([
            (
                "prometheus".to_string(),
                SecretString::from("new-prom-token"),
            ),
            ("grafana".to_string(), SecretString::from("new-graf-token")),
            ("loki".to_string(), SecretString::from("new-loki-token")),
        ]);

        bound.replace_tokens(updated.clone());

        let replaced = bound
            .tokens
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for (service, token) in updated {
            assert_eq!(replaced[&service].expose_secret(), token.expose_secret());
        }
    }

    #[test]
    fn generated_service_tokens_are_distinct_and_private() {
        let directory = crate::common::test_support::unique_dir("sidecar-token");
        fs_create_private_dir(&directory).unwrap();
        let paths: Vec<PathBuf> = SERVICES
            .iter()
            .map(|service| directory.join(format!("{service}.token")))
            .collect();
        let tokens: Vec<String> = paths
            .iter()
            .map(|path| load_or_create_token(path).unwrap())
            .collect();
        assert!(tokens.iter().all(|token| token.len() >= 40));
        assert_ne!(tokens[0], tokens[1]);
        assert_eq!(load_or_create_token(&paths[0]).unwrap(), tokens[0]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&paths[0]).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        for path in paths {
            std::fs::remove_file(path).unwrap();
        }
        std::fs::remove_dir(directory).unwrap();
    }

    #[test]
    fn configured_service_token_updates_replace_the_file_atomically() {
        let directory = crate::common::test_support::unique_dir("sidecar-token-update");
        fs_create_private_dir(&directory).unwrap();
        let path = directory.join("prometheus.token");
        std::fs::write(&path, "old-token").unwrap();
        store_token(&path, "replacement-token").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "replacement-token");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        std::fs::remove_file(path).unwrap();
        std::fs::remove_dir(directory).unwrap();
    }
}
