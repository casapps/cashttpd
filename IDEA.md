## Project description

cashttpd is a local-development HTTP/HTTPS protocol server for developers who
want to preview a project directory without installing or configuring a
production web-server stack. It serves static content and common web behavior,
supports Apache-style access and rewrite files, can run project scripts through
available interpreters, and can proxy development frameworks.

## Project variables

project_name: cashttpd
project_org: casapps
internal_name: cashttpd
internal_org: casapps

## Business logic

**Target users:** Developers running and previewing local projects.

**Surfaces:**
- GUI: no
- TUI: yes, for an interactive foreground launch
- CLI: yes, for server control, automation, and plain output
- The TUI Settings screen cycles the persisted `theme` preference through
  `dark`, `light`, and `auto`. Auto reads the freedesktop settings portal on
  Linux/BSD, the user theme registry setting on Windows, or the system
  appearance preference on macOS; it falls back to dark when unavailable.

**Instance model:** Many independent instances. Each launch runs as its own
process; instances share the user's config and data directories, with atomic
writes and file locks around read-modify-write operations.

**Protocol server declaration:** cashttpd is a foreground HTTP protocol
server. It implements HTTP/1.1 (RFC 9110, RFC 9111, and RFC 9112), HTTP/2
(RFC 9113), and, when TLS is enabled, HTTP/3 (RFC 9114) over QUIC (RFC 9000).
TLS uses RFC 8446. It does not define a proprietary wire protocol.

| Protocol | RFCs | Extensions |
|----------|------|------------|
| HTTP/1.1 | RFC 9110, RFC 9111, RFC 9112 | Standard HTTP methods, conditional and range requests, and standard response headers |
| HTTP/2 | RFC 9113 | Negotiated over TLS or prior-knowledge cleartext HTTP/2 |
| HTTP/3 | RFC 9114, RFC 9000 | Available with TLS; advertised through the standard `Alt-Svc` header |
| TLS | RFC 8446 | HTTPS and HTTP/3 transport security |

**Features:**
- **Static files:** Serve content from the selected project directory,
  including directory indexes, optional listings, MIME types, conditional
  requests, and byte ranges including multi-range `multipart/byteranges`.
  Multipart responses are bounded to 16 ranges and 16 MiB of selected file
  data; larger sets are ignored and served as full responses.
- **Apache compatibility:** Read `.htaccess` rules for access control,
  authentication, redirects, rewrites, directory indexes, and error documents;
  access rules match `all`, IP addresses, and CIDR ranges; hostname-based
  `Allow`/`Deny` sources are ignored. Read `.htpasswd` credentials with bcrypt,
  Apache `apr1`/MD5-crypt, or `{SHA}` hashes; legacy Unix crypt-DES hashes are
  not supported.
- **Scripts:** Dispatch CGI and configured file extensions through interpreters
  available to the running process.
- **Server-Side Includes:** Process `.shtml` files by default with
  `#include virtual=` / `#include file=`, `#echo var=`, `#set var= value=`,
  and `#if` / `#elif` / `#else` / `#endif`. Includes must stay inside the
  configured project root and nesting is limited to 16. `#exec` directives
  are unsupported. `ssi_extensions: []` disables SSI; a non-empty list adds
  extensions to the built-in `.shtml` extension.
- **TLS:** Resolve configured certificates, request ACME certificates when
  configured, and use a generated self-signed certificate as the local
  development fallback.
- **Development proxy:** Detect or configure a project's framework development
  server and proxy requests to it.
- **Response compression:** Negotiate Brotli or gzip for eligible text
  responses. Unknown-length streamed upstream responses remain uncompressed
  to preserve bounded memory; cashttpd marks this fallback with the
  `X-Cashttpd-Compression: skipped-unknown-length` response header.
- **Diagnostics:** Show live local request, handler, and issue diagnostics in
  the interactive TUI. Diagnostics are never served on an HTTP protocol
  listener; supervised `serve` processes use their local access and error
  logs. The optional health and metrics sidecar uses its own HTTP listener,
  disabled by default, with a required explicit port when enabled. Configure
  it with `daemon.sidecar.enabled`, `daemon.sidecar.address`,
  `daemon.sidecar.port`, and per-service bearer tokens under
  `daemon.sidecar.token.prometheus`, `daemon.sidecar.token.grafana`, and
  `daemon.sidecar.token.loki`. Its listener and token checks are separate
  from the HTTP protocol listener; health is unauthenticated and each metrics
  service has its own bearer token.
- **Configuration:** Combine built-in defaults, global configuration,
  project-specific configuration, environment variables, and CLI overrides.
  A running server reloads supported configuration changes. Configuration
  files record the current AI.md specification version as `spec_version`.
  Unknown keys are removed with a sibling `.bak` file and an atomic rewrite
  that preserves comments.
  This build resets an existing install with a missing `spec_version` or one
  older than cutoff `202612312214`; a true first run receives the current
  version directly. Users must reconfigure after a reset.
  It deletes the contents of standard app config, data, and log directories,
  including generated TLS certificates and config backup files. It keeps
  `ssl/`, `tor/`, and `i2p/` directories and any audit log if present. There
  is no separate cache or audit log in cashttpd. Configured paths outside app
  directories are left untouched, named in the reset warning, and external
  config files keep their contents while only `spec_version` is updated.
  There is no backup to restore. A migration runner and empty migration list
  are kept for fixture coverage; no production migration or legacy-key
  conversion runs.
- **Logging:** Keep separate HTTP access and error logs locally. Configure
  each stream's safe filename and record format through
  `logging.protocol.http.access` and `logging.protocol.http.error`. General
  application events and errors use `logging.app_log` and
  `logging.error_log`. Shared level, rotation, retention, and compression
  settings live under `logging`; rotated files move to `log_dir/old/`.
  General application and error logs use the constant `text` record format.

**Data models:**
- **Server configuration:** Listener address and port, project root, logging,
  TLS, static-file behavior, script handlers, security headers, proxy
  settings, `daemon.shutdown_timeout`, and optional `daemon.sidecar` settings
  (`enabled`, `address`, required `port`, and service tokens). Configuration
  is local YAML and records the AI.md `spec_version` at its root.
- **Request records:** Timestamp, method, path, handler, status, and applicable
  request metadata are kept in bounded in-memory aggregates. HTTP access logs
  include the peer IP, request method and path, status, response size,
  Referer, and User-Agent; sensitive query values are redacted. They exclude
  credentials, cookies, request bodies, and arbitrary headers. TUI diagnostics
  redact request-derived values before serialization, including addresses,
  paths, Referer, and User-Agent. The redacted snapshot is passed to the parent
  TUI over the managed child's standard-output pipe.
- **TLS material:** Certificates and private keys used by the listener. Private
  keys are local files and are not logged or transmitted except as required by
  the ACME protocol.

**User flows:**
- **Preview a project:** Start cashttpd in a project directory or name a root
  with `--dir`; it binds a local development port and serves the content.
- **Run as a service process:** Use `cashttpd serve`; it stays in the
  foreground for an external supervisor, reloads config and TLS certificates
  on SIGHUP, reopens logs on SIGUSR1, and drains active requests on SIGTERM or
  SIGINT.
- **Configure a project:** Supply CLI, environment, global YAML, or project YAML
  settings; higher-precedence sources override lower-precedence sources.
- **Inspect behavior:** Press `d` in the interactive TUI to open live server
  diagnostics, or review local access and error logs for a supervised `serve`
  process.
- **Proxy a framework:** Start with a project containing a supported framework
  or configure an upstream; requests for the configured project are relayed to
  that development server.

**Business rules:**
- The default is a dual-stack listener on the IANA HTTP port 80, or HTTPS
  port 443 when TLS is enabled. An explicit address or port can be configured.
- The server runs in the foreground and never daemonizes itself.
- HTTP/3 is available only when TLS is enabled.
- Filesystem paths requested by clients must remain within the configured
  project root, subject to the project's explicit symlink rules.
- Script execution runs project-controlled code with the privileges and
  environment of the server process.
- cashttpd is intended for local development and preview, not production
  hosting.

**Platform constraints:**
- CLI and TUI are supported on the project's Linux, Windows, and macOS release
  targets. The TUI requires an interactive capable terminal; otherwise the
  application uses CLI output.
- The default listener accepts IPv4 and IPv6. An explicit address can narrow
  the bind; the default dual-stack wildcard is intended for local development
  and preview, not production hosting.
- Script execution depends on interpreters installed in the runtime
  environment.

**Trust boundaries & abuse cases:**
- HTTP request targets, headers, bodies, and remote peers are untrusted. The
  server validates protocol input, rejects unsafe paths and malformed headers,
  and applies configured request limits.
- Project files and `.htaccess` / `.htpasswd` contents are controlled by the
  project owner. A hostile project can change served content or access rules.
- CGI and extension handlers execute project-controlled code. Anyone able to
  write the served project or invoke an exposed script can cause that code to
  run as the server process; users must only expose trusted project content.
- Framework proxy destinations are project configuration. A malicious or
  compromised project can direct the server to an upstream chosen by that
  configuration.
- TLS private keys are sensitive local data and must be protected by filesystem
  permissions; they are not included in diagnostics or normal logs.
- Abuse case: traversal, symlink escape, or encoded path tricks attempt to read
  outside the project root. Resolution and checks must refuse the escape.
- Abuse case: a malformed or oversized request attempts resource exhaustion or
  parser failure. Request limits and protocol error handling must bound work
  and keep the server process running.

**Security exceptions:** Running project scripts is an intentional feature.
Those scripts execute with the server process's local permissions; this tool is
for trusted local development projects and is not a sandbox.

**Outbound network use:**
- ACME directory, account, and certificate exchanges when automatic TLS
  certificate acquisition is enabled. No telemetry or analytics.
- Configured development-framework upstreams for request proxying.

**Stored data location (per-user):**
- Configuration: the platform configuration directory under
  `{internal_org}/{internal_name}`; project-specific YAML remains in the chosen
  project location.
- Logs and generated TLS data: platform state/data directories under
  `{internal_org}/{internal_name}`, unless explicitly configured elsewhere.
- No user database or cloud-synced application state.

**License exceptions:** none.
