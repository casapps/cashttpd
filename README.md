# cashttpd

[![CI](https://github.com/casapps/cashttpd/actions/workflows/ci.yml/badge.svg)](https://github.com/casapps/cashttpd/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/casapps/cashttpd)](https://github.com/casapps/cashttpd/releases)
[![License](https://img.shields.io/github/license/casapps/cashttpd)](LICENSE.md)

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
- `/server-info` diagnostics dashboard
- TUI (foreground) and CLI (`serve` or `--daemon`) presentation, no GUI

## Installation

Download the appropriate binary for your platform from the
[releases page](https://github.com/casapps/cashttpd/releases) and run it —
no installer, no runtime dependencies beyond the kernel.

## Usage

```bash
cashttpd serve --dir ./my-project
```

By default this binds to a loopback address on a random unused port in
59000–59999. See `cashttpd serve --help` for the server options.

## TUI/CLI-style mode behavior

- Foreground on a capable terminal → TUI (default)
- `--daemon` → CLI-style output, always
- Non-interactive/piped/`TERM=dumb`/`CI` contexts → automatic CLI-style
  fallback

## Configuration

Settings resolve in this order, highest wins: CLI flag > environment
variable > per-project config (`--config {file}`) > global config >
built-in default. `CASHTTPD_THEME` accepts `dark`, `light`, or `auto`;
`CASHTTPD_OUTPUT_COLOR` and `CASHTTPD_OUTPUT_EMOJI` accept the shared
truthy/falsey values in `AI.md` PART 7. The corresponding config keys are
`theme`, `output.color`, and `output.emoji`. `NO_COLOR` disables color and
emoji regardless of config or `--color`. Access and error logs accept
`logging.access.format` / `logging.error.format` values `combined` or
`standard` for text, or `json`. An unknown-length streamed proxy response is
passed through uncompressed and marked with
`X-Cashttpd-Compression: skipped-unknown-length`. See `cashttpd serve --help`
for the available server options.

## Development

All toolchain commands run inside Docker — never on the host.

```bash
make test
make build
```

The debug binary and Cargo output stay in the project-scoped temporary
directory. `make build` is the supported local build command.

## Testing

```bash
make test
```

Build the local runtime image with `make docker`, then run a server smoke test:

```bash
PROJECT_NAME="$(sed -n 's/^project_name:[[:space:]]*//p' IDEA.md | head -n1)"
PROJECT_IMAGE="${PROJECT_NAME}:latest"

docker run --rm \
  --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
  --memory=8g --cpus=4 --cpu-shares=1024 \
  -p 127.0.0.1:59123:8080 \
  -v "$PWD":/srv/www:ro \
  "$PROJECT_IMAGE" serve --listen 0.0.0.0 --port 8080 --dir /srv/www

curl -v http://localhost:59123/
```

## License

MIT — see [LICENSE.md](LICENSE.md).
