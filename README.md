# cashttpd

[![CI](https://github.com/casapps/cashttpd/actions/workflows/ci.yml/badge.svg)](https://github.com/casapps/cashttpd/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/casapps/cashttpd)](https://github.com/casapps/cashttpd/releases)
[![License](https://img.shields.io/badge/license-MIT%20source%20%7C%20GPL--3.0%20binaries-blue.svg)](LICENSE.md)

## About

`cashttpd` is a local-development HTTP/HTTPS web server — the same niche as
`php -S`, Python's `http.server`, or `busybox httpd`, but RFC-compliant and
closer to Apache `httpd` in behavior. Point it at a directory and get a real
HTTP/1.1-and-newer server with `.htaccess`/`.htpasswd` compatibility, CGI
support, multi-language script execution, and dev-framework reverse
proxying — no Apache/Nginx install or configuration required. It is a
developer convenience tool, not a production server.

## Features

- Single statically linked binary, zero configuration required to start
- RFC-compliant HTTP/1.1 (status codes, conditional/range requests, headers)
- Multi-range `multipart/byteranges` support, bounded to 16 ranges and 16 MiB
  of selected data per response
- `.htaccess` / `.htpasswd` compatibility for supported directives; access
  rules match IP addresses and CIDR ranges (hostname rules are ignored)
- `.htpasswd` supports bcrypt, Apache `apr1`/MD5-crypt, and `{SHA}` hashes;
  legacy Unix crypt-DES hashes are not supported
- CGI (`cgi-bin/`) and extension-based script execution through interpreters
  available in the runtime environment
- Optional TLS with automatic certificate resolution
  (Let's Encrypt live certs → request a new one → self-signed fallback)
- Dev-framework reverse-proxying
- Server-Side Includes for `.shtml` files (`#include`, `#echo`, `#set`, and
  conditional directives); shell execution directives are not supported
- Brotli and gzip compression for eligible text responses
- live server diagnostics in the interactive TUI (`d`)
- TUI (foreground) and CLI (`serve` or `--daemon`) presentation, no GUI
- Localized TUI, CLI, help, and human-readable values in English, Spanish,
  French, German, Italian, and Arabic

## Installation

Download the appropriate binary for your platform from the
[releases page](https://github.com/casapps/cashttpd/releases) and run it —
no installer, no runtime dependencies beyond the kernel.

## Usage

```bash
cashttpd serve --dir ./my-project
```

By default this binds a dual-stack wildcard listener on HTTP port 80, or HTTPS
port 443 when TLS is enabled. Set `listen` or `--listen` to narrow the bind.
See `cashttpd serve --help` for the server options.

Each launch runs as an independent process. Instances share the user's config
and data directories; shared-file updates are atomic, and read-modify-write
operations use file locks.

## Shell completions

Install completions for the current shell with:

```bash
eval "$(cashttpd --shell init)"
```

To print a completion script directly, use
`cashttpd --shell completions bash` (also supports zsh, fish, and PowerShell).

## TUI/CLI-style mode behavior

- Foreground on a capable terminal → TUI (default)
- `--daemon` → CLI-style output, always; the server stays in the foreground
- Non-interactive/piped/`TERM=dumb`/`CI` contexts → automatic CLI-style
  fallback
- Press `s` in the TUI to open Settings; cycle Dark, Light, or Auto with the
  arrow keys and press Enter to save the preference in the active YAML config
- Auto follows the operating-system theme when available and falls back to
  dark; true-color styling is used when `COLORTERM` is `truecolor` or `24bit`,
  with the 16-color palette used in other terminals

## Configuration

Settings resolve in this order, highest wins: CLI flag > environment
variable > per-project config (`--config {file}`) > global config >
built-in default. `CASHTTPD_THEME` accepts `dark`, `light`, or `auto`;
`auto` follows the host preference through the freedesktop settings portal
on Linux/BSD, the user theme registry setting on Windows, or the system
appearance preference on macOS; it falls back to dark when unavailable.
`CASHTTPD_OUTPUT_COLOR` and `CASHTTPD_OUTPUT_EMOJI` accept the shared
truthy/falsey values in `AI.md` PART 7. The corresponding config keys are
`theme`, `terminal.color`, and `terminal.emoji`. `NO_COLOR` disables color and
emoji regardless of config or `--color`. HTTP access and error logs are
configured independently with `logging.protocol.http.access` and
`logging.protocol.http.error`. Each stream accepts a safe basename in `file`,
a record format in `format`, and inherits shared rotation, retention, and
compression settings unless it overrides rotation. Access formats are
`combined`, `common`, `nginx`, or `json`; error formats are `standard` or
`json`. General events and application errors use `logging.app_log` and
`logging.error_log`, with `app.log` and `error.log` defaults. `logging.level`,
`logging.rotate`, `logging.retention`, and `logging.compress` define the shared
policies. General application and error logs use the constant `text` format.
Rotated files move to `log_dir/old/`; retention accepts a file count,
duration, or `forever`, and defaults to `0` (delete rotated files at once).
Configuration files record the AI.md specification version in `spec_version`.
Unknown keys are removed with a sibling `.bak` file and an atomic rewrite that
keeps comments.
This build resets an existing install with a missing version or one older than
cutoff `202612312214`; a true first run receives the current version directly.
Reconfigure cashttpd after a reset. The reset deletes contents of the standard
app config, data, and log directories,
including saved settings, generated TLS certificates, and config backup files.
It keeps `ssl/`, `tor/`, and `i2p/` directories and any audit log if present.
cashttpd currently has no separate cache or audit log. Configured paths
outside the app directories are left untouched and named in the reset warning;
external config files keep their contents while only `spec_version` is updated.
There is no backup to restore after a reset. Configuration migrations are not
performed; a migration runner remains with an empty production list.
Protocol files are derived from the served project directory and use
`combined` access and `standard` error records. HTTP access records include
the peer IP, method, sanitized path, status,
response size, Referer, and User-Agent. Sensitive query values are redacted;
credentials, cookies, bodies, and arbitrary headers are excluded. TUI
diagnostics use redacted request snapshots. An unknown-length streamed proxy response is
passed through uncompressed and marked with
`X-Cashttpd-Compression: skipped-unknown-length`. See `cashttpd serve --help`
for the available server options. `daemon.shutdown_timeout` controls how many
seconds active requests get to drain after SIGTERM or SIGINT; it defaults to
30. SIGHUP reloads config and TLS certificates, and SIGUSR1 reopens the logs.

The optional health and metrics sidecar is disabled by default and always
uses a separate HTTP listener from the server's HTTP protocol socket. When
enabled, `daemon.sidecar.port` is required; `daemon.sidecar.address` defaults
to `127.0.0.1`. Metrics routes require separate bearer tokens for Prometheus,
Grafana, and Loki. Health checks do not require a token. Configure these
settings in local YAML:

```yaml
daemon:
  sidecar:
    enabled: true
    address: 127.0.0.1
    port: 8123
    token: {}
```

The service token keys are `daemon.sidecar.token.prometheus`,
`daemon.sidecar.token.grafana`, and `daemon.sidecar.token.loki`. Omit a token
to have it generated on first start and stored with owner-only permissions.
Sidecar authentication is independent for each service and does not change
authentication or request handling on the protocol listener.

The unauthenticated health route is `GET /server/healthz`; it returns JSON
with `status`, `version`, `uptime`, and an RFC 3339 `timestamp`. Prometheus
metrics are available at `GET /server/metrics/prometheus`, an importable
Grafana dashboard at `/server/metrics/grafana`, and local Loki sink delivery
status at `/server/metrics/loki`. Every metrics route requires its matching
service token in `Authorization: Bearer <token>`; missing or invalid tokens
return `401`, and unknown services return `404`. The Loki status response
contains only `enabled`, `last_success`, and `last_error` fields, never log
content or credentials.

The server configuration also reads these optional environment variables:

| Variable | Setting |
| --- | --- |
| `CASHTTPD_BASE_DIR` | Project directory (`base_dir`) |
| `CASHTTPD_LISTEN` | Listener address (`listen`) |
| `CASHTTPD_PORT` | Listener port (`port`) |
| `CASHTTPD_LOG_DIR` | Log directory (`log_dir`) |
| `CASHTTPD_DEBUG` | Debug mode (`debug`) |
| `CASHTTPD_FQDN` | TLS certificate name (`fqdn`) |
| `CASHTTPD_TLS_ENABLED` | TLS enablement (`tls.enabled`) |
| `CASHTTPD_DIRECTORY_LISTING` | Directory listings (`directory_listing`) |
| `CASHTTPD_SERVER_TOKENS` | Server header detail (`server_tokens`) |
| `CASHTTPD_TUI_STATUS` | Internal TUI child status feed; set automatically by the interactive TUI |

Per-user paths follow the platform path rules: `HOME` or `USERPROFILE` is
the fallback home directory; `XDG_CONFIG_HOME`, `XDG_DATA_HOME`, and
`XDG_STATE_HOME` select Linux/BSD config, data, and log roots; Windows uses
`AppData` for config and `LocalAppData` for data and logs.

Server-Side Includes run on `.shtml` files by default. Supported directives
are `#include virtual=` / `#include file=`, `#echo var=`, `#set var= value=`,
and `#if` / `#elif` / `#else` / `#endif`. Include paths remain inside the
configured project directory, and nested includes stop at depth 16. `#exec`
is not available. Set `ssi_extensions: []` to disable SSI; a non-empty list
adds file extensions to the built-in `.shtml` extension.

## Development

All toolchain commands run inside Docker — never on the host.

```bash
make lint
make test
make build
```

`make lint` checks Rust formatting, Clippy, and shell scripts in Docker.
`make test` runs that lint target, the workspace suite with a 60% line-coverage
floor, and the Docker Compose interoperability smoke tests.
The debug binary and Cargo output stay in the project-scoped temporary
directory. `make build` is the supported local build command.

## Testing

```bash
make test
./tests/run-interop.sh
```

`make test` runs the Rust workspace suite with a 60% line-coverage floor and
then calls `tests/run-interop.sh`. The script builds the runtime image and
runs HTTP and sidecar smoke tests, checks TLS reload after privilege drop,
and exercises Bash, Zsh, Fish, and PowerShell completion adapters. Run the
script directly when only these interoperability checks are needed.

Build the local runtime image with `make docker`, then run a server smoke test:

```bash
set -eu
PROJECT_NAME="$(sed -n 's/^project_name:[[:space:]]*//p' IDEA.md | head -n1)"
PROJECT_IMAGE="${PROJECT_NAME}:latest"

SERVER_CONTAINER_ID="$(docker run --rm --detach \
  --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
  --memory=8g --cpus=4 --cpu-shares=1024 \
  -p 172.17.0.1:59123:8080 \
  -v "$PWD":/srv/www:ro \
  "$PROJECT_IMAGE" serve --listen 0.0.0.0 --port 8080 --dir /srv/www)"
trap 'docker stop "$SERVER_CONTAINER_ID" >/dev/null' EXIT

curl -v http://172.17.0.1:59123/
```

## License

MIT — see [LICENSE.md](LICENSE.md).

## Original content

The shipped default configuration and locale catalogs are project-owned content created for this project.
