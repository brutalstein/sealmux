#!/usr/bin/env bash
set -euo pipefail

# SealMux POSIX Installer (macOS / Linux / WSL2)
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/brutalstein/sealmux/main/scripts/install.sh | bash

REPO="${SEALMUX_REPO:-brutalstein/sealmux}"
VERSION="${SEALMUX_VERSION:-latest}"
INSTALL_DIR="${SEALMUX_INSTALL_DIR:-$HOME/.local/bin}"
RUN_INIT="${SEALMUX_SKIP_INIT:-0}"

log() {
  printf '[sealmux-install] %s\n' "$*"
}

err() {
  printf '[sealmux-install] ERROR: %s\n' "$*" >&2
  exit 1
}

detect_target() {
  local os arch
  os="$(uname -s)"
  arch="$(uname -m)"

  case "$os" in
    Linux)   os_tag="unknown-linux-gnu" ;;
    Darwin)  os_tag="apple-darwin" ;;
    *)       err "Unsupported OS: $os" ;;
  esac

  case "$arch" in
    x86_64|amd64)   arch_tag="x86_64" ;;
    arm64|aarch64)  arch_tag="aarch64" ;;
    *)              err "Unsupported architecture: $arch" ;;
  esac

  printf '%s-%s' "$arch_tag" "$os_tag"
}

verify_sha256() {
  local file="$1"
  local expected="$2"
  local actual=""
  if command -v sha256sum >/dev/null 2>&1; then
    actual="$(sha256sum "$file" | awk '{print $1}')"
  elif command -v shasum >/dev/null 2>&1; then
    actual="$(shasum -a 256 "$file" | awk '{print $1}')"
  else
    err "Neither sha256sum nor shasum found for archive verification."
  fi
  if [ "$actual" != "$expected" ]; then
    err "SHA-256 verification failed: expected $expected, got $actual"
  fi
}

main() {
  local target archive_name base_url
  target="$(detect_target)"
  # Not local: the EXIT trap runs after main returns.
  tmpdir="$(mktemp -d)"
  trap 'rm -rf "$tmpdir"' EXIT

  mkdir -p "$INSTALL_DIR"
  archive_name="sealmux-${target}.tar.gz"

  if [ -f "./Cargo.toml" ] && grep -q 'name = "sealmux-cli"' ./crates/sealmux-cli/Cargo.toml 2>/dev/null; then
    log "Detected local SealMux workspace; building release binary from source..."
    if [ -d "./web-ui" ] && [ ! -f "./web-ui/dist/index.html" ] && command -v npm >/dev/null 2>&1; then
      (cd web-ui && npm ci && npm run build)
    fi
    cargo build --release --locked -p sealmux-cli --bin sealmux
    install -m 0755 ./target/release/sealmux "$INSTALL_DIR/sealmux"
  else
    command -v curl >/dev/null 2>&1 || err "curl is required"
    command -v tar >/dev/null 2>&1 || err "tar is required"

    if [ "$VERSION" = "latest" ]; then
      base_url="https://github.com/${REPO}/releases/latest/download"
    else
      base_url="https://github.com/${REPO}/releases/download/${VERSION}"
    fi

    log "Downloading ${archive_name} from ${base_url}..."
    if curl -fsSL "${base_url}/${archive_name}" -o "${tmpdir}/${archive_name}" && \
       curl -fsSL "${base_url}/SHA256SUMS" -o "${tmpdir}/SHA256SUMS"; then
      local expected
      expected="$(grep -E "[[:space:]]${archive_name}$" "${tmpdir}/SHA256SUMS" | awk '{print $1}' | head -n1 || true)"
      [ -n "$expected" ] || err "Checksum entry missing for ${archive_name}"
      verify_sha256 "${tmpdir}/${archive_name}" "$expected"
      log "Verified SHA-256 checksum for ${archive_name}."
      tar -xzf "${tmpdir}/${archive_name}" -C "$tmpdir"
      install -m 0755 "${tmpdir}/sealmux" "$INSTALL_DIR/sealmux"
    elif command -v git >/dev/null 2>&1 && command -v cargo >/dev/null 2>&1; then
      log "Release archive unavailable at ${base_url}; cloning https://github.com/${REPO}.git and building from source..."
      git clone --depth 1 "https://github.com/${REPO}.git" "${tmpdir}/src"
      if [ -d "${tmpdir}/src/web-ui" ] && [ ! -f "${tmpdir}/src/web-ui/dist/index.html" ] && command -v npm >/dev/null 2>&1; then
        (cd "${tmpdir}/src/web-ui" && npm ci && npm run build)
      fi
      (cd "${tmpdir}/src" && cargo build --release --locked -p sealmux-cli --bin sealmux)
      install -m 0755 "${tmpdir}/src/target/release/sealmux" "$INSTALL_DIR/sealmux"
    else
      err "Failed to download release archive from ${base_url}, and git/cargo are not available for source build."
    fi
  fi

  case ":$PATH:" in
    *":${INSTALL_DIR}:"*) ;;
    *)
      log "Adding ${INSTALL_DIR} to shell profile PATH..."
      for rc in "$HOME/.bashrc" "$HOME/.zshrc" "$HOME/.profile"; do
        if [ -f "$rc" ] && ! grep -q "${INSTALL_DIR}" "$rc"; then
          printf '\nexport PATH="%s:$PATH"\n' "$INSTALL_DIR" >> "$rc"
        fi
      done
      export PATH="${INSTALL_DIR}:$PATH"
      ;;
  esac

  log "Installed sealmux at ${INSTALL_DIR}/sealmux ($("${INSTALL_DIR}/sealmux" --version))"

  # An update must also reach the background service that is already registered.
  if [ -f "$HOME/.config/systemd/user/sealmux.service" ] || [ -f "$HOME/Library/LaunchAgents/io.sealmux.daemon.plist" ]; then
    log "Restarting the background service with the new version..."
    "${INSTALL_DIR}/sealmux" service restart || log "Could not restart it; run: sealmux service restart"
  fi

  if [ "$RUN_INIT" = "0" ]; then
    if grep -qiE 'microsoft|wsl' /proc/version 2>/dev/null; then
      log "WSL2 detected; initializing SealMux with --headless fallback..."
      "${INSTALL_DIR}/sealmux" init --headless --no-service || true
    else
      log "Next steps:"
      log "  1. ${INSTALL_DIR}/sealmux init"
      log "  2. ${INSTALL_DIR}/sealmux add"
    fi
  fi
}

main "$@"
