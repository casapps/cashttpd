# Docker

`cashttpd` is built and run exclusively inside Docker — never on the host
(AI.md PART 0 "No Host Toolchain or Binary Execution").

## Build the toolchain image

The toolchain image is `casjaysdev/rust:latest` — pulled directly for every
day-to-day command.

```bash
docker pull casjaysdev/rust:latest
```

That image already ships `cargo-about` and `cargo-cyclonedx`, so the CI
license-compliance and SBOM steps run straight against it. There is no
`docker/Dockerfile.build` in this repo and there must never be one — AI.md
PART 5 "Toolchain Image" forbids a local toolchain extension image for Rust
projects.

## Build the runtime image

Run from the repository root. This builds the host-platform image into the
local Docker image store without publishing it.

```bash
make docker
```

## CI image publication

Provider workflows publish `linux/amd64` and `linux/arm64` images. Main pushes
publish the short commit tag and, when `docker/Dockerfile.dev` exists, `devel`.
Stable version tags publish the version, `latest`, and UTC `YYMM` tags; beta
tags publish `beta`. Set `DOCKER_USERNAME` and `DOCKER_TOKEN` to mirror the
same tags to another registry; `DOCKER_REGISTRY` defaults to `docker.io` and
`DOCKER_ORG` defaults to the username. GitHub, Gitea, and Forgejo use the
byte-identical `.github/.gitea/.forgejo/workflows/docker.yml` provider files;
GitLab uses the `docker` stage job and Jenkins uses the `Docker` stage.

## Run the server with the port published

```bash
PROJECT_NAME="$(sed -n 's/^project_name:[[:space:]]*//p' IDEA.md | head -n1)"
PROJECT_IMAGE="cashttpd:latest"

docker run --rm \
  --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
  --memory=8g --cpus=4 --cpu-shares=1024 \
  -p 127.0.0.1:59123:8080 \
  -v "$PWD":/srv/www:ro \
  "$PROJECT_IMAGE" serve --listen 0.0.0.0 --port 8080 --dir /srv/www
```

Then from the host:

```bash
curl -v http://localhost:59123/
```

The image healthcheck probes the HTTP listener directly. Any response below
500 counts as healthy, so an empty site that returns `403` does not fail the
container healthcheck. Connection failures and server errors fail it.

## Base-dir auto-detection

`docker/rootfs/usr/local/bin/entrypoint.sh` picks a `--dir` automatically
when the caller doesn't pass one explicitly, checking these mount points in
priority order and using the first one that exists: `/site`, `/app`,
`/root/site`, `/data/htdocs`. If none exist, `/site` is created and used.
Mount your project at whichever of those four paths you prefer:

```bash
docker run --rm \
  --name "${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
  --memory=8g --cpus=4 --cpu-shares=1024 \
  -p 127.0.0.1:59123:8080 \
  -v "$PWD":/site:ro \
  "$PROJECT_IMAGE" serve --listen 0.0.0.0 --port 8080
```

This is a container-only convenience — it does not change cashttpd's own
`--dir` default of `.` (current working directory) when run directly
outside a container (IDEA.md "Core behavior"). Passing `--dir` explicitly,
as in the previous example, always overrides auto-detection.

## Installed interpreters and tools

The runtime image ships PHP (`php-cgi`), Python 3 (`python3`), Perl
(`perl`), Lua (`lua`), and Ruby (`ruby`) so multi-language script execution
(IDEA.md "Multi-language script execution") works with zero extra setup —
`php-cgi` and `lua` are symlinks to Alpine's versioned package binaries
(`php-cgi84`, `lua5.4`) so the built-in `script_handlers` table resolves
them by their unversioned names. `tor` is also installed for local
proxy/onion-service testing; cashttpd never starts it automatically.

## Development image

Compose reads the project identity from `IDEA.md` values. Set those values
before running either Compose file; `PROJECT_REGISTRY` may override the
provider-default registry host.

```bash
PROJECT_NAME="$(sed -n 's/^project_name:[[:space:]]*//p' IDEA.md | head -n1)"
PROJECT_ORG="$(sed -n 's/^project_org:[[:space:]]*//p' IDEA.md | head -n1)"
PROJECT_REGISTRY="${PROJECT_REGISTRY:-ghcr.io}"
export PROJECT_NAME PROJECT_ORG PROJECT_REGISTRY
docker compose -f docker/docker-compose.dev.yml up --build
```

## Publish the runtime image

Publishing is CI-driven. A non-documentation push to `main` publishes the
production image as `:{commit}`; when `docker/Dockerfile.dev` exists, it also
publishes the development image as `:devel`. A stable `MAJOR.MINOR.PATCH`
tag, with an optional `v` or `V` prefix, publishes `:{version}`, `:latest`,
and `:{YYMM}`. A `*-beta` tag publishes `:beta`. CI derives the version from
the pushed tag, never from `release.txt`.

Both are multi-arch (`linux/amd64,linux/arm64`) manifest lists built with
`docker buildx`. The whole builder stage is QEMU-emulated for a foreign
target platform — `casjaysdev/rust:latest` has no cross-compile linker
installed, so the Rust compile itself runs emulated too, same as the small
Alpine runtime stage.

The registry and image name are never hardcoded — they are derived from the
provider context, so a fork publishes to the fork's own registry:
`ghcr.io/{owner}/{repo}` on GitHub, `{instance-host}/{owner}/{repo}` on
Gitea and Forgejo, `$CI_REGISTRY_IMAGE` on GitLab, and the host parsed out
of `${GIT_URL}` on Jenkins.

OCI metadata is attached as manifest annotations only — the images carry no
`LABEL` instructions.

GitHub uses `GITHUB_TOKEN`. Gitea and Forgejo require the package-scoped
`PKG_REGISTRY_TOKEN` secret and `PKG_REGISTRY_USER` variable. GitLab uses
`CI_REGISTRY_USER` and `CI_REGISTRY_PASSWORD`. Jenkins uses the secret-text
credential selected by `JENKINS_PACKAGE_CREDENTIAL_ID` (set to
`github-package-token` here) and logs in as `PROJECT_ORG`. Release publication
uses the separate `JENKINS_RELEASE_CREDENTIAL_ID` credential
(`github-release-token` here).

To copy the same image tags to another registry, set `DOCKER_USERNAME`,
`DOCKER_TOKEN`, and optionally `DOCKER_REGISTRY` (default `docker.io`) and
`DOCKER_ORG` (default `DOCKER_USERNAME`). On Jenkins, configure the secret-text
credential ID selected by `JENKINS_EXTERNAL_REGISTRY_CREDENTIAL_ID` (set to
`dockerhub-token` here); its secret is bound to `DOCKER_TOKEN` only while the
publish stage runs.

## Tests

Prefer the `tests/` scripts over running `docker/docker-compose.test.yml`
directly.

Run the HTTP, sidecar, and TLS interoperability checks, plus Bash, Zsh, Fish,
and PowerShell completion tests, with `./tests/run-interop.sh` from the
project root.
