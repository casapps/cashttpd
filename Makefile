PROJECT_NAME      ?= $(shell sed -n 's/^project_name:[[:space:]]*//p' IDEA.md | head -n1 | tr -d '[:space:]')
PROJECT_ORG       ?= $(shell sed -n 's/^project_org:[[:space:]]*//p' IDEA.md | head -n1 | tr -d '[:space:]')
INTERNAL_NAME     ?= $(shell sed -n 's/^internal_name:[[:space:]]*//p' IDEA.md | head -n1 | tr -d '[:space:]')
INTERNAL_ORG      ?= $(shell sed -n 's/^internal_org:[[:space:]]*//p' IDEA.md | head -n1 | tr -d '[:space:]')
PROJECT_IMAGE     ?= casjaysdev/rust:latest
PROJECT_TMP_DIR   ?= $(shell printf '%s/%s/%s' "$${TMPDIR:-$(HOME)/.local/tmp}" "$(INTERNAL_ORG)" "$(INTERNAL_NAME)")
CARGO_CACHE       ?= $(PROJECT_TMP_DIR)/rust/cargo
CARGO_TARGET      ?= $(PROJECT_TMP_DIR)/rust/target
BINDIR            ?= $(PROJECT_TMP_DIR)/rust/bin
RELDIR            ?= $(PROJECT_TMP_DIR)/rust/release
DOCKER_MEM        ?= 8g
DOCKER_CPUS       ?= 2
DOCKER_CPU_SHARES ?= 256
DOCKER_TIMEOUT    ?= 3600
CARGO_TARGET_MAX_MB ?= 40960
COVERAGE_MINIMUM     ?= 60
TARGET              ?= x86_64-unknown-linux-musl
VERSION             ?= $(shell v=; [ -r release.txt ] && v=$$(tr -d '[:space:]' < release.txt); if [ -n "$$v" ]; then echo "$$v"; else git rev-parse --short=7 HEAD 2>/dev/null || date -u +%Y%m%d%H%M; fi)
VERSION             := $(VERSION)
COMMIT_ID         := $(shell git rev-parse --short=7 HEAD 2>/dev/null || echo N/A)
BUILD_EPOCH       := $(shell date -u +%s)
BUILD_DATE        := $(shell date -u -d '@$(BUILD_EPOCH)' +%Y-%m-%dT%H:%M:%SZ)
SOURCE_URL        := $(shell git remote get-url origin | sed -E 's#^git@([^:]+):#https://\1/#; s#\.git$$##')
TRIM_CARGO_TARGET = { [ $$(du -sm target | cut -f1) -lt $(CARGO_TARGET_MAX_MB) ] || find target -mindepth 1 -delete; }

CARGO_DOCKER := timeout -k 30 $(DOCKER_TIMEOUT) docker run --rm --no-healthcheck \
	--name "$(PROJECT_NAME)-$$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
	--user "$(shell id -u):$(shell id -g)" \
	--memory=$(DOCKER_MEM) --cpus=$(DOCKER_CPUS) --cpu-shares=$(DOCKER_CPU_SHARES) \
	-v "$(PWD):/app" -v "$(PROJECT_TMP_DIR):$(PROJECT_TMP_DIR)" \
	-v "$(CARGO_CACHE)/registry:/usr/local/share/cargo/registry" \
	-v "$(CARGO_CACHE)/git:/usr/local/share/cargo/git" \
	-v "$(CARGO_TARGET):/app/target" \
	-w /app -e CARGO_HOME=/usr/local/share/cargo \
	-e CARGO_TARGET_DIR=/app/target -e VERSION=$(VERSION) \
	-e COMMIT_ID=$(COMMIT_ID) -e BUILD_EPOCH=$(BUILD_EPOCH) \
	$(PROJECT_IMAGE)

.DEFAULT_GOAL := help
.PHONY: build test lint release docker clean help

build:
	@mkdir -p "$(CARGO_CACHE)/registry" "$(CARGO_CACHE)/git" "$(CARGO_TARGET)" "$(BINDIR)"
	$(CARGO_DOCKER) sh -c '$(TRIM_CARGO_TARGET) && cargo build --target $(TARGET) && cp "/app/target/$(TARGET)/debug/$(PROJECT_NAME)" "$(BINDIR)/$(PROJECT_NAME)"'

release:
	@mkdir -p "$(CARGO_CACHE)/registry" "$(CARGO_CACHE)/git" "$(CARGO_TARGET)" "$(RELDIR)"
	@set -eu; for target in x86_64-unknown-linux-musl aarch64-unknown-linux-musl x86_64-pc-windows-gnu aarch64-pc-windows-gnullvm x86_64-apple-darwin aarch64-apple-darwin; do \
		case "$$target" in \
			x86_64-unknown-linux-musl) out="$(PROJECT_NAME)-linux-amd64"; bin="$(PROJECT_NAME)" ;; \
			aarch64-unknown-linux-musl) out="$(PROJECT_NAME)-linux-arm64"; bin="$(PROJECT_NAME)" ;; \
			x86_64-pc-windows-gnu) out="$(PROJECT_NAME)-windows-amd64.exe"; bin="$(PROJECT_NAME).exe" ;; \
			aarch64-pc-windows-gnullvm) out="$(PROJECT_NAME)-windows-arm64.exe"; bin="$(PROJECT_NAME).exe" ;; \
			x86_64-apple-darwin) out="$(PROJECT_NAME)-darwin-amd64"; bin="$(PROJECT_NAME)" ;; \
			aarch64-apple-darwin) out="$(PROJECT_NAME)-darwin-arm64"; bin="$(PROJECT_NAME)" ;; \
		esac; \
		$(CARGO_DOCKER) sh -c 'set -eu; target="$$1"; artifact="$$2"; bin="$$3"; { [ "$$(du -sm "$(CARGO_TARGET)" | cut -f1)" -lt $(CARGO_TARGET_MAX_MB) ] || find "$(CARGO_TARGET)" -mindepth 1 -delete; }; case "$$target" in x86_64-unknown-linux-musl) cargo --config .cargo/release-paths.toml build --release --target "$$target" ;; *) cargo --config .cargo/release-paths.toml zigbuild --release --target "$$target" ;; esac; cp "$(CARGO_TARGET)/$$target/release/$$bin" "$$artifact"; case "$$target" in *-unknown-linux-musl) file "$$artifact" | grep -qE "static-pie linked|statically linked"; if readelf -d "$$artifact" | grep -q "(NEEDED)"; then exit 1; fi; if readelf -l "$$artifact" | grep -q "INTERP"; then exit 1; fi ;; *-apple-darwin) llvm23-otool -L "$$artifact" | tail -n +2 | sed "s/^[[:space:]]*//" | while IFS= read -r dependency; do dependency=$${dependency%% *}; case "$$dependency" in /System/Library/*|/usr/lib/*) ;; /*.dylib*) exit 1 ;; esac; done ;; *-pc-windows-*) llvm23-objdump -p "$$artifact" | sed -n "s/^[[:space:]]*DLL Name: //p" | tr "[:upper:]" "[:lower:]" | while IFS= read -r dependency; do case "$$dependency" in kernel32.dll|advapi32.dll|bcrypt.dll|bcryptprimitives.dll|ntdll.dll|ws2_32.dll|user32.dll|api-ms-win-*.dll) ;; *) exit 1 ;; esac; done ;; esac' release "$$target" "$(RELDIR)/$$out" "$$bin"; \
	done
	@printf "%s\n" "$(VERSION)" > "$(RELDIR)/version.txt"
	@cd "$(RELDIR)" && files="$$(find . -maxdepth 1 -type f ! -name sha256.txt ! -name sha512.txt -printf "%f\n" | sort)" && printf "%s\n" "$$files" | xargs sha256sum > sha256.txt && printf "%s\n" "$$files" | xargs sha512sum > sha512.txt

docker:
	docker buildx build --load -f docker/Dockerfile \
		--provenance=false \
		--build-arg PROJECT_ORG=$(PROJECT_ORG) --build-arg PROJECT_NAME=$(PROJECT_NAME) \
		--build-arg VERSION=$(VERSION) --build-arg COMMIT_ID=$(COMMIT_ID) \
		--build-arg BUILD_EPOCH=$(BUILD_EPOCH) \
		--annotation "manifest:org.opencontainers.image.title=$(PROJECT_NAME)" \
		--annotation "manifest:org.opencontainers.image.description=Containerized version of $(PROJECT_NAME)" \
		--annotation "manifest:org.opencontainers.image.vendor=$(PROJECT_ORG)" \
		--annotation "manifest:org.opencontainers.image.authors=$(PROJECT_ORG)" \
		--annotation "manifest:org.opencontainers.image.url=$(SOURCE_URL)" \
		--annotation "manifest:org.opencontainers.image.source=$(SOURCE_URL)" \
		--annotation "manifest:org.opencontainers.image.documentation=$(SOURCE_URL)" \
		--annotation "manifest:org.opencontainers.image.vcs-type=Git" \
		--annotation "manifest:org.opencontainers.image.licenses=MIT" \
		--annotation "manifest:org.opencontainers.image.created=$(BUILD_DATE)" \
		--annotation "manifest:org.opencontainers.image.version=$(VERSION)" \
		--annotation "manifest:org.opencontainers.image.revision=$(COMMIT_ID)" \
		-t $(PROJECT_NAME):$(VERSION) -t $(PROJECT_NAME):latest .

lint:
	@mkdir -p "$(CARGO_CACHE)/registry" "$(CARGO_CACHE)/git" "$(CARGO_TARGET)"
	@$(CARGO_DOCKER) sh -c 'cargo fmt --check && cargo clippy -- -D warnings && if ls tests/*.sh >/dev/null 2>&1; then shellcheck tests/*.sh && shfmt -d -i 2 -ci tests/*.sh; fi'

test: lint
	@mkdir -p "$(CARGO_CACHE)/registry" "$(CARGO_CACHE)/git" "$(CARGO_TARGET)"
	$(CARGO_DOCKER) sh -c 'python3 -B tests/test_ci_tools.py && { [ "$$(du -sm /app/target | cut -f1)" -lt $(CARGO_TARGET_MAX_MB) ] || find /app/target -mindepth 1 -delete; } && RUST_TEST_THREADS=1 cargo llvm-cov --workspace --all-features --fail-under-lines $(COVERAGE_MINIMUM)'
	bash "$(PWD)/tests/run-interop.sh"

clean:
	@mkdir -p "$(CARGO_CACHE)/registry" "$(CARGO_CACHE)/git" "$(CARGO_TARGET)"
	$(CARGO_DOCKER) cargo clean

help:
	@echo "Targets:"
	@echo "  build   Build the debug binary into the project temp directory"
	@echo "  release Build static release binaries and aggregate checksums"
	@echo "  docker  Build the local production image"
	@echo "  test    Lint, run workspace coverage, and execute Docker interoperability tests"
	@echo "  lint    Static analysis and format checks, no tests"
	@echo "  clean   Remove this project's Cargo target artifacts"
	@echo "  help    Show this list"
