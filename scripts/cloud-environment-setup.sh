#!/usr/bin/env bash
# CLOUD AGENTS ONLY: local agents and developers must not execute this script.
#
# Paste this file into the manual setup field for a Codex or Claude Code cloud
# environment. Both services run setup with network access before the agent
# starts; Claude currently runs it as root on Ubuntu 24.04 and caches the
# resulting filesystem. Keep installs pinned, noninteractive, and idempotent.

set -Eeuo pipefail

# Keep these pins aligned with go.mod, CI's Node version and justfile.
readonly GO_VERSION="1.27.5"
readonly NODE_VERSION="26.10.0"
readonly JUST_VERSION="1.58.0"
readonly GOLANGCI_LINT_VERSION="v2.16.0"
readonly SQLC_VERSION="v1.32.0"
readonly ARBITRE_VERSION="3.2.0"

export DEBIAN_FRONTEND=noninteractive
export PATH="/usr/local/go/bin:/usr/local/bin:${PATH}"

log() {
  printf '[cloud-setup] %s\n' "$*"
}

repo_root="$(git rev-parse --show-toplevel 2>/dev/null || pwd)"
cd "$repo_root"

if [[ "$(id -u)" -eq 0 ]]; then
  sudo=()
elif command -v sudo >/dev/null 2>&1; then
  sudo=(sudo)
else
  printf 'cloud setup requires root or sudo\n' >&2
  exit 1
fi

log "installing operating-system build and validation dependencies"
"${sudo[@]}" apt-get update -qq
"${sudo[@]}" apt-get install -y --no-install-recommends \
  ca-certificates curl gh git gcc libc6-dev jq shellcheck

# Docker is included in both vendors' standard cloud images. Retain that newer
# installation when present, but make a bare Ubuntu cloud image gate-capable.
if ! command -v docker >/dev/null 2>&1; then
  "${sudo[@]}" apt-get install -y --no-install-recommends docker.io
fi

case "$(uname -m)" in
  x86_64) go_arch=amd64; node_arch=x64; just_arch=x86_64 ;;
  aarch64 | arm64) go_arch=arm64; node_arch=arm64; just_arch=aarch64 ;;
  *) printf 'unsupported cloud architecture: %s\n' "$(uname -m)" >&2; exit 1 ;;
esac

install_go() {
  if command -v go >/dev/null 2>&1 && [[ "$(GOTOOLCHAIN=local go env GOVERSION)" == "go${GO_VERSION}" ]]; then
    return
  fi

  local archive="go${GO_VERSION}.linux-${go_arch}.tar.gz"
  local temporary checksum
  temporary="$(mktemp -d)"
  curl --fail --location --retry 3 --output "$temporary/go-releases.json" \
    'https://go.dev/dl/?mode=json&include=all'
  checksum="$(jq -er --arg archive "$archive" \
    '.[] | .files[] | select(.filename == $archive) | .sha256' "$temporary/go-releases.json")"
  curl --fail --location --retry 3 --output "$temporary/$archive" \
    "https://go.dev/dl/$archive"
  (cd "$temporary" && printf '%s  %s\n' "$checksum" "$archive" | sha256sum --check --strict -)
  "${sudo[@]}" rm -rf /usr/local/go
  "${sudo[@]}" tar -C /usr/local -xzf "$temporary/$archive"
  rm -rf "$temporary"
}

install_node() {
  if command -v node >/dev/null 2>&1 && [[ "$(node --version)" == "v${NODE_VERSION}" ]]; then
    return
  fi

  local directory="node-v${NODE_VERSION}-linux-${node_arch}"
  local archive="${directory}.tar.xz"
  local temporary
  temporary="$(mktemp -d)"
  curl --fail --location --retry 3 --output "$temporary/$archive" \
    "https://nodejs.org/dist/v${NODE_VERSION}/$archive"
  curl --fail --location --retry 3 --output "$temporary/SHASUMS256.txt" \
    "https://nodejs.org/dist/v${NODE_VERSION}/SHASUMS256.txt"
  (cd "$temporary" && grep "  ${archive}$" SHASUMS256.txt | sha256sum --check -)
  "${sudo[@]}" rm -rf "/usr/local/lib/$directory"
  "${sudo[@]}" mkdir -p /usr/local/lib
  "${sudo[@]}" tar -C /usr/local/lib -xJf "$temporary/$archive"
  for executable in node npm npx corepack; do
    "${sudo[@]}" ln -sfn "/usr/local/lib/$directory/bin/$executable" \
      "/usr/local/bin/$executable"
  done
  rm -rf "$temporary"
}

install_just() (
  if command -v just >/dev/null 2>&1 && [[ "$(just --version)" == "just ${JUST_VERSION}" ]]; then
    return
  fi

  local archive="just-${JUST_VERSION}-${just_arch}-unknown-linux-musl.tar.gz"
  local url="https://github.com/casey/just/releases/download/${JUST_VERSION}"
  local temporary
  temporary="$(mktemp -d)"
  trap 'rm -rf "$temporary"' EXIT
  curl --fail --location --retry 3 --output "$temporary/$archive" "$url/$archive"
  curl --fail --location --retry 3 --output "$temporary/SHA256SUMS" "$url/SHA256SUMS"
  cd "$temporary"
  awk -v archive="$archive" '$2 == archive || $2 == "*" archive' SHA256SUMS | sha256sum --check --strict -
  tar -xzf "$archive" -- just
  "${sudo[@]}" install -m 0755 just /usr/local/bin/just
)

log "installing pinned Go, Node.js and just toolchains"
install_go
install_node
install_just

log "installing pinned repository validation tools"

# web/ and workers/email-inbound use pnpm. The version is the one web/package.json
# pins in "packageManager", so there is no second copy to drift.
pnpm_version="$(node -p "require('./web/package.json').packageManager.split('@')[1]")"
"${sudo[@]}" npm install --global "pnpm@${pnpm_version}"

install_go_tool() {
  local command_name="$1"
  local package="$2"
  local version="$3"
  if command -v "$command_name" >/dev/null 2>&1 && \
    go version -m "$(command -v "$command_name")" 2>/dev/null | grep -F "$package" | grep -Fq "$version"; then
    return
  fi
  local temporary
  temporary="$(mktemp -d)"
  GOBIN="$temporary" go install "${package}@${version}"
  "${sudo[@]}" install -m 0755 "$temporary/$command_name" "/usr/local/bin/$command_name"
  rm -rf "$temporary"
}

install_arbitre() (
  if command -v arbitre >/dev/null 2>&1 && [[ "$(arbitre --version | sed -n '1{s/^v//;p}')" == "$ARBITRE_VERSION" ]]; then
    return
  fi

  local tar_sha256 bin_sha256
  case "$go_arch" in
    amd64)
      tar_sha256="6773f6aa86ec80d1a613f2b5e27e93ba54100581e36499bdffa4df9325d055f3"
      bin_sha256="8426d63c5c2cb69fbe6409685f76f45595321d6850953b9fdd15175c10517065"
      ;;
    arm64)
      tar_sha256="3e2674a588bcec47047b0a722b144e0712b04f93f629ad6ee4b0234356c37894"
      bin_sha256="b29687d486680c60fbd9157bacdbd12ceef3e4d36011541faefd18908561b64a"
      ;;
    *)
      printf 'unsupported cloud architecture for arbitre: %s\n' "$go_arch" >&2
      exit 1
      ;;
  esac

  local archive="arbitre_${ARBITRE_VERSION}_linux_${go_arch}.tar.gz"
  local temporary
  temporary="$(mktemp -d)"
  trap 'rm -rf "$temporary"' EXIT
  curl --proto '=https' --proto-redir '=https' --fail --location --retry 3 --output "$temporary/$archive" \
    "https://github.com/jdx/arbitre/releases/download/v${ARBITRE_VERSION}/${archive}"
  printf '%s  %s\n' "$tar_sha256" "$temporary/$archive" | sha256sum --check --strict -
  tar -xzf "$temporary/$archive" -C "$temporary" arbitre
  printf '%s  %s\n' "$bin_sha256" "$temporary/arbitre" | sha256sum --check --strict -
  "${sudo[@]}" install -m 0755 "$temporary/arbitre" /usr/local/bin/arbitre
)

install_go_tool golangci-lint github.com/golangci/golangci-lint/v2/cmd/golangci-lint "$GOLANGCI_LINT_VERSION" &
golangci_pid=$!
install_go_tool sqlc github.com/sqlc-dev/sqlc/cmd/sqlc "$SQLC_VERSION" &
sqlc_pid=$!
install_arbitre &
arbitre_pid=$!

# Install lockfile-resolved JavaScript dependencies while the Go tools build.
(cd web && pnpm install --frozen-lockfile) &
web_pid=$!
(cd workers/email-inbound && pnpm install --frozen-lockfile) &
worker_pid=$!

install_failed=0
for pid in "$golangci_pid" "$sqlc_pid" "$arbitre_pid" "$web_pid" "$worker_pid"; do
  if ! wait "$pid"; then
    install_failed=1
  fi
done

if (( install_failed )); then
  exit 1
fi

log "installing Chromium and its system libraries for Playwright accessibility tests"
(cd web && pnpm exec playwright install --with-deps chromium)

# Warm public caches without making private-repository credentials a setup-time
# requirement. A cloud agent with access can retry naturally during its task.
if ! go mod download; then
  log "warning: Go module cache warm-up was incomplete (a dependency may require task credentials)"
fi

log "verifying installed tools"
go version
node --version
npm --version
pnpm --version
just --version
golangci-lint --version
sqlc version
arbitre --version
shellcheck --version | head -n 1
docker --version

log "cloud environment setup complete"
