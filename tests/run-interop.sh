#!/usr/bin/env bash
set -Eeuo pipefail

script_dir="$(cd -- "$(dirname -- "$0")" && pwd)"
project_dir="$(cd -- "${script_dir}/.." && pwd)"
compose_file="${project_dir}/docker/docker-compose.test.yml"
read_idea_value() {
  local key="$1"
  sed -n "s/^${key}:[[:space:]]*//p" "${project_dir}/IDEA.md" | head -n1 | tr -d '[:space:]'
}
PROJECT_NAME="${PROJECT_NAME:-$(read_idea_value project_name)}"
PROJECT_ORG="${PROJECT_ORG:-$(read_idea_value project_org)}"
INTERNAL_NAME="${INTERNAL_NAME:-$(read_idea_value internal_name)}"
INTERNAL_ORG="${INTERNAL_ORG:-$(read_idea_value internal_org)}"
if [[ -z "$PROJECT_NAME" || -z "$PROJECT_ORG" || -z "$INTERNAL_NAME" || -z "$INTERNAL_ORG" ]]; then
  printf 'Project identity values must be defined in IDEA.md or the environment\n' >&2
  exit 1
fi
export PROJECT_NAME PROJECT_ORG INTERNAL_NAME INTERNAL_ORG
compose_project="${PROJECT_NAME}-interop-$$"
temp_base="${TMPDIR:-$HOME/.local/tmp}"
if [[ "$temp_base" != /* ]]; then
  printf 'TMPDIR must be an absolute path: %s\n' "$temp_base" >&2
  exit 1
fi
project_dir_real="$(realpath "$project_dir")"
project_tmp_root="$(realpath -m -- "${temp_base}/${INTERNAL_ORG}/${INTERNAL_NAME}")"
case "${project_tmp_root}/" in
  "${project_dir_real}/"*)
    printf 'project temp root cannot be inside the checkout: %s\n' "$project_tmp_root" >&2
    exit 1
    ;;
esac
task_tmp=""

__compose() {
  docker compose --project-name "$compose_project" --file "$compose_file" "$@"
}

__cleanup() {
  local status=$?
  local cleanup_status=0
  trap - EXIT
  __compose down --rmi local --remove-orphans || cleanup_status=$?
  if [[ -n "$task_tmp" ]]; then
    rm -r -- "$task_tmp" || cleanup_status=$?
  fi
  if [[ "$status" -ne 0 ]]; then
    exit "$status"
  fi
  exit "$cleanup_status"
}

trap __cleanup EXIT

__compose up --build --detach --wait --wait-timeout 90 cashttpd-test cashttpd-tls-test
__compose exec --user 8877 cashttpd-tls-test /bin/sh -ec \
  "test -r '/tmp/data/${INTERNAL_ORG}/${INTERNAL_NAME}/certs/srv_www/privkey.pem'"
__compose run --rm curl-test
__compose run --rm tls-test
__compose run --rm completion-test

runs_root="${project_tmp_root}/runs"
mkdir -p "$runs_root"
project_tmp_real="$(realpath "$project_tmp_root")"
runs_root_real="$(realpath "$runs_root")"
case "${runs_root_real}/" in
  "${project_tmp_real}/runs/"*) ;;
  *)
    printf 'test temp root escaped the project temp tree: %s\n' "$runs_root_real" >&2
    exit 1
    ;;
esac
task_tmp="$(mktemp -d "${runs_root_real}/${INTERNAL_NAME}-XXXXXX")"
task_tmp_real="$(realpath "$task_tmp")"
case "${task_tmp_real}/" in
  "${runs_root_real}/"*) ;;
  *)
    printf 'test temp directory escaped the project temp tree: %s\n' "$task_tmp_real" >&2
    exit 1
    ;;
esac

binary_path="${task_tmp_real}/cashttpd"
__compose cp cashttpd-test:/usr/local/bin/cashttpd "$binary_path"
docker run --rm --pull=missing \
  --volume "${binary_path}:/usr/local/bin/cashttpd:ro" \
  mcr.microsoft.com/powershell@sha256:810c4f1e0c9d23022c3ec18c50a6205ee4b60766f1739d329b2948df1fd7d5b0 pwsh -NoLogo -NoProfile -Command '
    $ErrorActionPreference = "Stop"
    $script = & cashttpd --shell completions powershell
    Invoke-Expression ($script -join "`n")
    $commandOrder = TabExpansion2 -inputScript "cashttpd --debug ser" -cursorColumn 20
    if (-not ($commandOrder.CompletionMatches | Where-Object CompletionText -eq "serve")) {
      throw "PowerShell completion omitted serve after a global flag"
    }
    $flagOrder = TabExpansion2 -inputScript "cashttpd serve --" -cursorColumn 17
    if (-not ($flagOrder.CompletionMatches | Where-Object CompletionText -eq "--listen")) {
      throw "PowerShell completion omitted --listen after the command"
    }
  '
