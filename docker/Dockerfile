# syntax=docker/dockerfile:1
# Production runtime image — two-stage build.
# Builder stage uses the maintained casjaysdev/rust:latest toolchain image;
# no docker/Dockerfile.build is used (AI.md PART 5 "Toolchain Image").

ARG PROJECT_ORG
ARG PROJECT_NAME
ARG VERSION=devel
ARG COMMIT_ID=N/A
ARG BUILD_EPOCH=0

# The builder runs under the target platform itself (QEMU-emulated for a
# foreign arch, same as the runtime stage) rather than cross-compiling: the
# casjaysdev/rust:latest image has no aarch64-linux-musl-cross linker
# installed, so `FROM --platform=$BUILDPLATFORM` + `--target
# aarch64-unknown-linux-musl` fails building `aws-lc-rs`'s C dependencies. Native
# per-platform build with an explicit `--target` (below) keeps this correct
# even though it is slower than a genuine cross-compile.
# hadolint ignore=DL3007
FROM casjaysdev/rust:latest AS builder
SHELL ["/bin/ash", "-o", "pipefail", "-c"]
ARG PROJECT_NAME
# Build metadata is embedded by build.rs. BUILD_DATE is for image metadata
# only and is never passed to Cargo.
ARG VERSION
ARG COMMIT_ID
ARG BUILD_EPOCH
ENV VERSION=${VERSION}
ENV BUILD_EPOCH=${BUILD_EPOCH}
ENV COMMIT_ID=${COMMIT_ID}
WORKDIR /work
COPY . .
# aarch64-unknown-linux-musl's self-contained rustup sysroot is less complete
# than x86_64-unknown-linux-musl's: linking the proc-macro crates this
# project depends on (tokio-macros, futures-macro, thiserror-impl — always
# built for the host, as a dynamically-loaded .so, regardless of
# `-C target-feature=+crt-static` for the target) fails with "rust-lld:
# error: unable to find library -lgcc_s" / "-lc" on aarch64 because
# casjaysdev/rust:latest ships neither package (confirmed via a real CI
# run: the identical x86_64 build succeeds without them). `gcc`+`musl-dev`
# install those two libraries into /usr/lib (confirmed via `apk info -L`),
# but a RUSTFLAGS="-L /usr/lib" env var does NOT reach this link step:
# proc-macro/build-script (host) compilations are never given RUSTFLAGS or
# target.<triple>.rustflags, by design, even when host==target as it does
# here (confirmed empirically: `cargo build -v` with a RUSTFLAGS marker
# never shows it on any --crate-type proc-macro invocation). The only path
# rust-lld actually searches unconditionally is the target's rustlib
# sysroot dir, so symlink the libraries there instead. The libgcc_s.so
# symlink alone was not enough (confirmed via a real CI run): it is a
# GNU ld linker script ("GROUP ( libgcc_s.so.1 -lgcc )"), not a real ELF
# file, so its indirect targets (libgcc_s.so.1, libgcc.a) must also be
# reachable from the same searched directory, hence the extra symlinks
# below.
# hadolint ignore=DL3018
RUN apk add --no-cache gcc musl-dev
RUN set -eu; \
    case "$(uname -m)" in \
      x86_64) RUST_TARGET="x86_64-unknown-linux-musl" ;; \
      aarch64) RUST_TARGET="aarch64-unknown-linux-musl" ;; \
      *) echo "unsupported host arch: $(uname -m)" >&2; exit 1 ;; \
    esac; \
    if [ "${RUST_TARGET}" = "aarch64-unknown-linux-musl" ]; then \
      SYSROOT_LIB="$(rustc --print sysroot)/lib/rustlib/${RUST_TARGET}/lib"; \
      ln -sf /usr/lib/libgcc_s.so "${SYSROOT_LIB}/libgcc_s.so"; \
      ln -sf /usr/lib/libgcc_s.so.1 "${SYSROOT_LIB}/libgcc_s.so.1"; \
      ln -sf /usr/lib/libc.so "${SYSROOT_LIB}/libc.so"; \
      LIBGCC_A="$(find /usr/lib/gcc -name libgcc.a | head -1)"; \
      [ -n "${LIBGCC_A}" ] && ln -sf "${LIBGCC_A}" "${SYSROOT_LIB}/libgcc.a"; \
    fi; \
    cargo --config .cargo/release-paths.toml build --release --target "${RUST_TARGET}"; \
    mkdir -p /out; \
    cp "target/${RUST_TARGET}/release/${PROJECT_NAME}" "/out/${PROJECT_NAME}"

# hadolint ignore=DL3007
FROM alpine@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e AS runtime
SHELL ["/bin/ash", "-o", "pipefail", "-c"]
ARG PROJECT_ORG
ARG PROJECT_NAME
ENV PROJECT_NAME=${PROJECT_NAME}
ENV XDG_DATA_HOME=/tmp/data
ENV XDG_STATE_HOME=/tmp/state
ENV XDG_CONFIG_HOME=/tmp/config

# hadolint ignore=DL3018
RUN apk add --no-cache tini ca-certificates \
    php84 php84-cgi python3 perl lua5.4 ruby tor \
 && apk upgrade --no-cache \
 && ln -s /usr/bin/php-cgi84 /usr/local/bin/php-cgi \
 && ln -s /usr/bin/lua5.4 /usr/local/bin/lua
# Alpine only ships versioned php/php-cgi and lua binaries (php84/php-cgi84,
# lua5.4) — symlinked to the unversioned names IDEA.md's built-in
# `script_handlers` table expects (`php-cgi`, `lua`) so multi-language
# script execution works with zero config, matching the "first run works
# with zero configuration" requirement. python3/perl/ruby already match the
# built-in table's command names as installed, no symlink needed. `tor` is
# installed for local dev use (e.g. onion-service/proxy testing) but is not
# started automatically — the application never launches it.

COPY --from=builder /out/ /out/
COPY docker/rootfs/usr/local/bin/entrypoint.sh /usr/local/bin/entrypoint.sh
RUN cp "/out/${PROJECT_NAME}" "/usr/local/bin/${PROJECT_NAME}" \
 && chmod +x /usr/local/bin/entrypoint.sh "/usr/local/bin/${PROJECT_NAME}" \
 && rm -r /out

# No USER directive and no group/user creation here (AI.md PART 5
# "Container Runtime Rules" -> "Privilege drop, not Dockerfile users").
# The container starts as root; the application creates its own dedicated
# user/group, sets directory permissions, then drops privileges once
# initialization completes.

EXPOSE 8080

STOPSIGNAL SIGTERM

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD ["python3", "-c", "import http.client; c=http.client.HTTPConnection('127.0.0.1',8080,timeout=2); c.request('GET','/'); r=c.getresponse(); raise SystemExit(r.status >= 500)"]

ENTRYPOINT [ "tini", "-p", "SIGTERM", "--", "/usr/local/bin/entrypoint.sh" ]
CMD [ "serve", "--listen", "0.0.0.0", "--port", "8080" ]
