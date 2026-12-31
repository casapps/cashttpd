pipeline {
    agent any

    options {
        disableConcurrentBuilds()
        timestamps()
    }

    environment {
        RUST_IMAGE = 'casjaysdev/rust:latest'
        PROJECT_NAME = "${env.JOB_NAME.tokenize('/').last()}"
        CARGO_TARGET_DIR = "/root/.local/tmp/${env.JOB_NAME}/rust/target"
        JENKINS_RELEASE_CREDENTIAL_ID = 'github-release-token'
        JENKINS_PACKAGE_CREDENTIAL_ID = 'github-package-token'
        JENKINS_EXTERNAL_REGISTRY_CREDENTIAL_ID = 'dockerhub-token'
    }

    stages {
        stage('Build') {
            parallel {
                stage('Lint') {
                    agent {
                        docker { image "${RUST_IMAGE}"; reuseNode true }
                    }
                    steps {
                        sh 'cargo fmt --all --check'
                        sh 'cargo clippy --workspace --all-targets --all-features -- -D warnings'
                    }
                }
                stage('Compile') {
                    agent {
                        docker { image "${RUST_IMAGE}"; reuseNode true }
                    }
                    steps {
                        sh 'cargo --config .cargo/release-paths.toml build --release --target x86_64-unknown-linux-musl'
                    }
                }
            }
        }

        stage('Test') {
            parallel {
                stage('Unit Tests') {
                    agent {
                        docker { image "${RUST_IMAGE}"; reuseNode true }
                    }
                    steps {
                        sh 'RUST_TEST_THREADS=1 cargo test --workspace --all-features'
                        sh 'cargo llvm-cov --workspace --all-features --fail-under-lines 60'
                    }
                }
                stage('Interop') {
                    steps {
                        sh 'bash tests/run-interop.sh'
                    }
                }
                stage('Docs') {
                    agent {
                        docker { image "${RUST_IMAGE}"; reuseNode true }
                    }
                    steps {
                        sh 'cargo doc --workspace --no-deps'
                    }
                }
                stage('License Compliance') {
                    agent {
                        docker { image "${RUST_IMAGE}"; reuseNode true }
                    }
                    steps {
                        // `cargo-about` is part of casjaysdev/rust:latest
                        // (verified directly against the image:
                        // /usr/local/bin/cargo-about is present). Keep generated
                        // files under project temp, not in the checkout; Jenkins
                        // `sh` uses `/bin/sh`, so compare temporary files.
                        sh '''
                            set -eu
                            INTERNAL_ORG="$(sed -n 's/^internal_org:[[:space:]]*//p' IDEA.md | head -n1 | tr -d '[:space:]')"
                            INTERNAL_NAME="$(sed -n 's/^internal_name:[[:space:]]*//p' IDEA.md | head -n1 | tr -d '[:space:]')"
                            PROJECT_TMP_DIR="${TMPDIR:-$HOME/.local/tmp}/${INTERNAL_ORG:?internal_org is required}/${INTERNAL_NAME:?internal_name is required}"
                            mkdir -p "$PROJECT_TMP_DIR/runs"
                            LICENSE_CHECK_DIR="$(mktemp -d "$PROJECT_TMP_DIR/runs/${INTERNAL_NAME}-XXXXXX")"
                            trap 'rm -r -- "$LICENSE_CHECK_DIR"' EXIT INT TERM
                            export HOME=/tmp CARGO_HOME=/tmp/cargo
                            cargo deny check licenses advisories bans sources
                            cargo about generate --all-features about.hbs > "$LICENSE_CHECK_DIR/LICENSE.generated.md"
                            sed -n '/<!-- GENERATED:/,$p' LICENSE.md > "$LICENSE_CHECK_DIR/LICENSE.committed-generated.md"
                            python3 -B scripts/normalize-license.py < "$LICENSE_CHECK_DIR/LICENSE.committed-generated.md" > "$LICENSE_CHECK_DIR/LICENSE.committed-generated.normalized.md"
                            python3 -B scripts/normalize-license.py < "$LICENSE_CHECK_DIR/LICENSE.generated.md" > "$LICENSE_CHECK_DIR/LICENSE.generated.normalized.md"
                            LC_ALL=C sort "$LICENSE_CHECK_DIR/LICENSE.committed-generated.normalized.md" > "$LICENSE_CHECK_DIR/committed-generated.sorted"
                            LC_ALL=C sort "$LICENSE_CHECK_DIR/LICENSE.generated.normalized.md" > "$LICENSE_CHECK_DIR/generated.sorted"
                            diff "$LICENSE_CHECK_DIR/committed-generated.sorted" "$LICENSE_CHECK_DIR/generated.sorted"
                        '''
                    }
                }
            }
        }

        stage('Security') {
            parallel {
                stage('Secret Scan') {
                    steps {
                        script {
                            docker.image('trufflesecurity/trufflehog@sha256:690ced359cf0dbb746e191ec3e418e0624aeb7af919944128137ce5220e0bdbf').inside('--entrypoint=""') {
                                sh '''
                                    set -eu
                                    if [ -n "${GIT_PREVIOUS_COMMIT:-}" ]; then
                                      trufflehog git file://. --since-commit "$GIT_PREVIOUS_COMMIT" --to-commit "$GIT_COMMIT" --results=verified,unknown --exclude-paths=.github/trufflehog-exclude.txt --fail
                                    else
                                      trufflehog git file://. --results=verified --exclude-paths=.github/trufflehog-exclude.txt --fail
                                    fi
                                '''
                            }
                        }
                    }
                }
                stage('Workflow Policy') {
                    agent {
                        docker { image 'docker@sha256:2e5afaf0dca61bfd7da2939d4d446772b9fdcd2f9da0d18a4613d4a454dfb30c'; reuseNode true }
                    }
                    steps {
                        sh 'apk add --no-cache python3'
                        sh 'python3 -B scripts/check-workflow-pins.py'
                        sh 'python3 -B tests/test_ci_tools.py'
                    }
                }
                stage('Vuln Scan') {
                    when {
                        expression { fileExists('Cargo.lock') }
                    }
                    steps {
                        script {
                            docker.image(env.RUST_IMAGE).inside {
                                sh 'cargo audit'
                            }
                        }
                    }
                }
                stage('Image Scan') {
                    when {
                        expression { fileExists('docker/Dockerfile') }
                    }
                    steps {
                        sh '''
                            BUILD_EPOCH="$(date -u +%s)"
                            PROJECT_ORG="${JOB_NAME%/*}"
                            DOCKER_BUILDKIT=1 docker build --pull --no-cache -f docker/Dockerfile \
                                -t "${PROJECT_NAME}-scan:${BUILD_NUMBER}" \
                                --build-arg "PROJECT_ORG=${PROJECT_ORG}" \
                                --build-arg "PROJECT_NAME=${PROJECT_NAME}" \
                                --build-arg "VERSION=$(printf %.7s "$GIT_COMMIT")" \
                                --build-arg "COMMIT_ID=${GIT_COMMIT}" \
                                --build-arg "BUILD_EPOCH=${BUILD_EPOCH}" .
                        '''
                        script {
                            docker.image('aquasec/trivy@sha256:be1190afcb28352bfddc4ddeb71470835d16462af68d310f9f4bca710961a41e').inside('--entrypoint="" -v /var/run/docker.sock:/var/run/docker.sock') {
                                sh 'trivy image --severity CRITICAL,HIGH --exit-code 1 ${PROJECT_NAME}-scan:${BUILD_NUMBER}'
                            }
                        }
                    }
                }
            }
        }

        stage('Docker') {
            when {
                anyOf {
                    branch 'main'
                    tag pattern: '^[vV]?[0-9]+\\.[0-9]+\\.[0-9]+(-beta)?$', comparator: 'REGEXP'
                }
            }
            steps {
                script {
                    def runPublish = {
                        withCredentials([string(credentialsId: env.JENKINS_PACKAGE_CREDENTIAL_ID, variable: 'REGISTRY_TOKEN')]) {
                    sh '''
                        set -eu
                        url="${GIT_URL%.git}"
                        host="$(printf '%s' "$url" | sed -E 's#^[a-z]+://##; s#^[^@]*@##; s#[:/].*$##')"
                        path="$(printf '%s' "$url" | sed -E 's#^[a-z]+://[^/]+/##; s#^[^:]+:##')"
                        org="$(printf '%s' "${path%/*}" | tr '[:upper:]' '[:lower:]')"
                        name="$(printf '%s' "${path##*/}" | tr '[:upper:]' '[:lower:]')"
                        case "$host" in
                          github.com) registry="ghcr.io" ;;
                          *) registry="$host" ;;
                        esac
                        image="$registry/$org/$name"
                        COMMIT_ID="$GIT_COMMIT"
                        VERSION="$(printf %.7s "$COMMIT_ID")"
                        tag_kind=main
                        if [ -n "${TAG_NAME:-}" ]; then
                          case "$TAG_NAME" in
                            *-beta)
                              if ! printf '%s\n' "$TAG_NAME" | grep -Eq '^[vV]?[0-9]+\.[0-9]+\.[0-9]+-beta$'; then
                                echo "Invalid beta release tag: $TAG_NAME" >&2
                                exit 1
                              fi
                              VERSION="${TAG_NAME#[vV]}"
                              TAGS="$image:beta"
                              tag_kind=beta
                              ;;
                            *)
                              if ! printf '%s\n' "$TAG_NAME" | grep -Eq '^[vV]?[0-9]+\.[0-9]+\.[0-9]+$'; then
                                echo "Invalid stable release tag: $TAG_NAME" >&2
                                exit 1
                              fi
                              VERSION="${TAG_NAME#[vV]}"
                              BUILD_EPOCH="$(date -u +%s)"
                              YYMM="$(date -u -d "@$BUILD_EPOCH" +%y%m)"
                              TAGS="$image:$VERSION,$image:latest,$image:$YYMM"
                              tag_kind=stable
                              ;;
                          esac
                        else
                          TAGS="$image:$VERSION"
                        fi
                        BUILD_EPOCH="${BUILD_EPOCH:-$(date -u +%s)}"
                        BUILD_DATE="$(date -u -d "@$BUILD_EPOCH" +%Y-%m-%dT%H:%M:%SZ)"
                        printf '%s' "$REGISTRY_TOKEN" | docker login -u "$org" --password-stdin "$registry"
                        docker run --rm --no-healthcheck --privileged \
                          --name "${name}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)" \
                          --memory=8g --cpus=4 --cpu-shares=1024 \
                          tonistiigi/binfmt:latest --install all
                        docker buildx create --use --name "$name-builder" 2>/dev/null || docker buildx use "$name-builder"
                        set --
                        old_ifs="$IFS"
                        IFS=,
                        for image_tag in $TAGS; do
                          set -- "$@" --tag "$image_tag"
                        done
                        IFS="$old_ifs"
                        set -- "$@" \
                          --annotation "index,manifest:org.opencontainers.image.vendor=$org" \
                          --annotation "index,manifest:org.opencontainers.image.title=$name" \
                          --annotation "index,manifest:org.opencontainers.image.source=$url" \
                          --annotation "index,manifest:org.opencontainers.image.licenses=MIT" \
                          --annotation "index,manifest:org.opencontainers.image.created=$BUILD_DATE" \
                          --annotation "index,manifest:org.opencontainers.image.version=$VERSION" \
                          --annotation "index,manifest:org.opencontainers.image.revision=$COMMIT_ID"
                        docker buildx build --push -f docker/Dockerfile \
                          --platform linux/amd64,linux/arm64 --provenance=false \
                          --build-arg "VERSION=$VERSION" \
                          --build-arg "BUILD_DATE=$BUILD_DATE" \
                          --build-arg "BUILD_EPOCH=$BUILD_EPOCH" \
                          --build-arg "COMMIT_ID=$COMMIT_ID" \
                          --build-arg "PROJECT_ORG=$org" \
                          --build-arg "PROJECT_NAME=$name" \
                          "$@" .
                        if [ -n "${DOCKER_USERNAME:-}" ]; then
                          registry_third="${DOCKER_REGISTRY:-docker.io}"
                          org_third="${DOCKER_ORG:-$DOCKER_USERNAME}"
                          docker login -u "$DOCKER_USERNAME" --password-stdin "$registry_third" <<EOF
                        $DOCKER_TOKEN
                        EOF
                          destination="$(printf '%s' "$registry_third/$org_third/$name" | tr '[:upper:]' '[:lower:]')"
                          old_ifs="$IFS"
                          IFS=,
                          for image_tag in $TAGS; do
                            docker buildx imagetools create -t "$destination:${image_tag##*:}" "$image_tag"
                          done
                          IFS="$old_ifs"
                        fi
                        if [ "$tag_kind" = main ] && [ -f docker/Dockerfile.dev ]; then
                          docker buildx build --push -f docker/Dockerfile.dev \
                            --platform linux/amd64,linux/arm64 --provenance=false \
                            --build-arg "VERSION=$VERSION" \
                            --build-arg "BUILD_DATE=$BUILD_DATE" \
                            --build-arg "BUILD_EPOCH=$BUILD_EPOCH" \
                            --build-arg "COMMIT_ID=$COMMIT_ID" \
                            --build-arg "PROJECT_ORG=$org" \
                            --build-arg "PROJECT_NAME=$name" \
                            --tag "$image:devel" .
                          if [ -n "${DOCKER_USERNAME:-}" ]; then
                            destination="$(printf '%s' "${DOCKER_REGISTRY:-docker.io}/${DOCKER_ORG:-$DOCKER_USERNAME}/$name" | tr '[:upper:]' '[:lower:]')"
                            docker buildx imagetools create -t "$destination:devel" "$image:devel"
                          fi
                        fi
                    '''
                        }
                    }
                    if (env.DOCKER_USERNAME?.trim()) {
                        withCredentials([string(credentialsId: env.JENKINS_EXTERNAL_REGISTRY_CREDENTIAL_ID, variable: 'DOCKER_TOKEN')]) {
                            runPublish()
                        }
                    } else {
                        runPublish()
                    }
                }
            }
        }

        stage('Release') {
            when {
                tag pattern: '^[vV]?[0-9]+\\.[0-9]+\\.[0-9]+$', comparator: 'REGEXP'
            }
            stages {
                stage('Build Targets') {
                    matrix {
                        axes {
                            axis {
                                name 'TARGET'
                                values 'x86_64-unknown-linux-musl', 'aarch64-unknown-linux-musl', \
                                       'x86_64-pc-windows-gnu', 'aarch64-pc-windows-gnullvm', \
                                       'x86_64-apple-darwin', 'aarch64-apple-darwin'
                            }
                        }
                        stages {
                            stage('Package') {
                                agent {
                                    docker { image "${RUST_IMAGE}"; reuseNode true }
                                }
                                steps {
                                    // Single captured time source (AI.md PART 6 "Build
                                    // Metadata") — BUILD_EPOCH is captured once per stage
                                    // and, with COMMIT_ID, exported for build.rs to embed
                                    // via APP_BUILD_EPOCH/APP_COMMIT_ID.
                                    sh '''
                                        set -euo pipefail
                                        BUILD_EPOCH="$(date -u +%s)"
                                        export BUILD_EPOCH
                                        export COMMIT_ID="${GIT_COMMIT}"
                                        VERSION="${TAG_NAME:-devel}"
                                        case "$VERSION" in v*|V*) VERSION="${VERSION#?}" ;; esac
                                        export VERSION
                                        case "$TARGET" in
                                          x86_64-unknown-linux-musl) cargo --config .cargo/release-paths.toml build --release --target "$TARGET" ;;
                                          *) cargo --config .cargo/release-paths.toml zigbuild --release --target "$TARGET" ;;
                                        esac
                                    '''
                                    sh '''
                                        set -euo pipefail
                                        PROJECT_NAME="${JOB_NAME##*/}"
                                        mkdir -p binaries
                                        case "$TARGET" in
                                          x86_64-unknown-linux-musl)  ARTIFACT="${PROJECT_NAME}-linux-amd64" ;;
                                          aarch64-unknown-linux-musl) ARTIFACT="${PROJECT_NAME}-linux-arm64" ;;
                                          x86_64-pc-windows-gnu)      ARTIFACT="${PROJECT_NAME}-windows-amd64.exe" ;;
                                          aarch64-pc-windows-gnullvm) ARTIFACT="${PROJECT_NAME}-windows-arm64.exe" ;;
                                          x86_64-apple-darwin)        ARTIFACT="${PROJECT_NAME}-darwin-amd64" ;;
                                          aarch64-apple-darwin)       ARTIFACT="${PROJECT_NAME}-darwin-arm64" ;;
                                        esac
                                        case "$TARGET" in
                                          *-pc-windows-*) BIN="${PROJECT_NAME}.exe" ;;
                                          *)              BIN="$PROJECT_NAME" ;;
                                        esac
                                        cp "$CARGO_TARGET_DIR/$TARGET/release/$BIN" "binaries/$ARTIFACT"
                                        case "$TARGET" in
                                          *-unknown-linux-musl)
                                            # musl static-pie binaries self-reference their own
                                            # musl loader stub in `ldd` output even though they
                                            # have no external dynamic dependency — `file` is the
                                            # authoritative static-linkage check.
                                            ldd "$CARGO_TARGET_DIR/$TARGET/release/$PROJECT_NAME" 2>&1 || true
                                            file "$CARGO_TARGET_DIR/$TARGET/release/$PROJECT_NAME" | grep -qE 'static-pie linked|statically linked'
                                            ;;
                                          *-apple-darwin)
                                            dylibs="$(llvm23-otool -L "$CARGO_TARGET_DIR/$TARGET/release/$PROJECT_NAME")"
                                            printf '%s\n' "$dylibs"
                                            printf '%s\n' "$dylibs" | awk '
                                              /^[[:space:]]*\/(System\/Library|usr\/lib)\// { next }
                                              /^[[:space:]]*\/.*\.dylib/ { print "non-Apple dynamic library: " $1; failed=1 }
                                              END { exit failed }
                                            '
                                            ;;
                                          *-pc-windows-*)
                                            dependencies="$(llvm23-objdump -p "$CARGO_TARGET_DIR/$TARGET/release/${PROJECT_NAME}.exe")"
                                            printf '%s\n' "$dependencies"
                                            printf '%s\n' "$dependencies" | awk '
                                              /DLL Name:/ {
                                                name=tolower($3)
                                                if (name ~ /^(kernel32|advapi32|bcrypt|bcryptprimitives|ntdll|ws2_32|user32)\.dll$/) next
                                                if (name ~ /^api-ms-win-.*\.dll$/) next
                                                print "non-Windows system DLL: " $3
                                                failed=1
                                              }
                                              END { exit failed }
                                            '
                                            ;;
                                        esac
                                    '''
                                    archiveArtifacts artifacts: 'binaries/*', fingerprint: true
                                }
                                post {
                                    always {
                                        sh '''
                                            set -euo pipefail
                                            if [ -d binaries ]; then
                                                workspace_owner="$(stat -c '%u:%g' .)"
                                                chown "$workspace_owner" -- binaries
                                                case "$TARGET" in
                                                  x86_64-unknown-linux-musl) ARTIFACT="${PROJECT_NAME}-linux-amd64" ;;
                                                  aarch64-unknown-linux-musl) ARTIFACT="${PROJECT_NAME}-linux-arm64" ;;
                                                  x86_64-pc-windows-gnu) ARTIFACT="${PROJECT_NAME}-windows-amd64.exe" ;;
                                                  aarch64-pc-windows-gnullvm) ARTIFACT="${PROJECT_NAME}-windows-arm64.exe" ;;
                                                  x86_64-apple-darwin) ARTIFACT="${PROJECT_NAME}-darwin-amd64" ;;
                                                  aarch64-apple-darwin) ARTIFACT="${PROJECT_NAME}-darwin-arm64" ;;
                                                  *) echo "Unsupported release target: $TARGET" >&2; exit 1 ;;
                                                esac
                                                if [ -e "binaries/$ARTIFACT" ]; then
                                                    chown "$workspace_owner" -- "binaries/$ARTIFACT"
                                                fi
                                            fi
                                        '''
                                    }
                                }
                            }
                        }
                    }
                }
                stage('SBOM and Publish') {
                    agent {
                        docker { image "${RUST_IMAGE}"; reuseNode true }
                    }
                    steps {
                        // `cargo-cyclonedx` is part of casjaysdev/rust:latest
                        // (verified directly against the image:
                        // /usr/local/bin/cargo-cyclonedx is present) - no local
                        // extension image needed (AI.md "Toolchain Image":
                        // never create docker/Dockerfile.build for Rust). Same
                        sh 'cargo cyclonedx --format json --override-filename bom.cdx'
                        sh 'cp bom.cdx.json "binaries/${PROJECT_NAME}-bom.json"'
                        // Two aggregate checksum files covering every published
                        // artifact (AI.md PART 2 "Binary Model" / PART 5 "Release
                        // Artifacts") — never per-artifact sidecar files.
                        sh '''
                            set -euo pipefail
                            cd binaries
                            sha256sum * > sha256.txt
                            sha512sum * > sha512.txt
                        '''
                        withCredentials([string(credentialsId: env.JENKINS_RELEASE_CREDENTIAL_ID, variable: 'GH_TOKEN')]) {
                            sh '''
                                set -euo pipefail
                                remote_url="$(git remote get-url origin)"
                                case "$remote_url" in
                                  https://github.com/*) repository="${remote_url#https://github.com/}" ;;
                                  http://github.com/*) repository="${remote_url#http://github.com/}" ;;
                                  git@github.com:*) repository="${remote_url#git@github.com:}" ;;
                                  ssh://git@github.com/*) repository="${remote_url#ssh://git@github.com/}" ;;
                                  *) echo "Jenkins release publisher requires a GitHub checkout URL" >&2; exit 1 ;;
                                esac
                                repository="${repository%.git}"
                                tag="${TAG_NAME:-}"
                                [ -n "$tag" ] || { echo "Jenkins tag name is missing" >&2; exit 1; }
                                notes="$(git log -n 20 --pretty=format:'- %s (%h)' "$tag")"
                                api="https://api.github.com/repos/$repository/releases"
                                release_id="$(curl -fsS -X POST "$api" \
                                  -H "Authorization: Bearer $GH_TOKEN" \
                                  -H 'Accept: application/vnd.github+json' \
                                  -H 'X-GitHub-Api-Version: 2022-11-28' \
                                  -H 'Content-Type: application/json' \
                                  --data "$(jq -n --arg tag "$tag" --arg notes "$notes" '{tag_name:$tag,name:$tag,body:$notes,draft:false,prerelease:false}')" \
                                  | jq -er '.id')"
                                for asset in binaries/*; do
                                    name="$(basename "$asset")"
                                    curl -fsS -X POST \
                                      -H "Authorization: Bearer $GH_TOKEN" \
                                      -H 'Accept: application/vnd.github+json' \
                                      -H 'X-GitHub-Api-Version: 2022-11-28' \
                                      -H 'Content-Type: application/octet-stream' \
                                      --data-binary "@$asset" \
                                      "https://uploads.github.com/repos/$repository/releases/$release_id/assets?name=$name" >/dev/null
                                done
                            '''
                        }
                        archiveArtifacts artifacts: "binaries/${PROJECT_NAME}-bom.json,binaries/sha256.txt,binaries/sha512.txt", fingerprint: true
                    }
                    post {
                        always {
                            sh '''
                                set -euo pipefail
                                if [ -d binaries ]; then
                                    workspace_owner="$(stat -c '%u:%g' .)"
                                    chown -R "$workspace_owner" -- binaries
                                fi
                                if [ -f bom.cdx.json ]; then
                                    rm -- bom.cdx.json
                                fi
                            '''
                        }
                    }
                }

            }
        }
    }
}
