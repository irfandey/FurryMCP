#!/usr/bin/env bash
# FurryMCP user-local installer. No sudo is used unless --install-deps needs it.
set -Eeuo pipefail

CLIENT="opencode"
INSTALL_DEPS=0
RUN_TESTS=1
INSTALL_DIR="${FURRYMCP_INSTALL_DIR:-$HOME/.local/bin}"
ROOTS=()

usage() {
  cat <<'EOF'
FurryMCP easy installer

Usage:
  bash install.sh --root /full/path/to/authorized-audit [options]

Options:
  --root PATH          Allowed audit folder. Repeat for more folders. Required.
  --client NAME        opencode (default), generic, or none.
  --install-deps       Install missing Git/curl/Python/compiler prerequisites and rustup.
                       May ask for sudo on Debian/ZIION or Arch Linux.
  --skip-tests         Build without running the Rust test suite.
  --install-dir PATH   Binary directory. Default: ~/.local/bin.
  -h, --help           Show this help.

Examples:
  bash install.sh --root "$HOME/audits/VaultAudit"
  bash install.sh --root "$HOME/audits/VaultAudit" --install-deps
  bash install.sh --root "$HOME/audits/VaultAudit" --client generic
  bash install.sh --root "$HOME/audits/VaultAudit" --client none --skip-tests

The installer never asks for wallet keys, mnemonics, RPC credentials, or private reports.
EOF
}

log() { printf '\n[FurryMCP] %s\n' "$*"; }
fail() { printf '\n[FurryMCP] ERROR: %s\n' "$*" >&2; exit 1; }

while (($#)); do
  case "$1" in
    --root)
      (($# >= 2)) || fail "--root needs a path"
      ROOTS+=("$2")
      shift 2
      ;;
    --client)
      (($# >= 2)) || fail "--client needs opencode, generic, or none"
      CLIENT="$2"
      shift 2
      ;;
    --install-deps) INSTALL_DEPS=1; shift ;;
    --skip-tests) RUN_TESTS=0; shift ;;
    --install-dir)
      (($# >= 2)) || fail "--install-dir needs a path"
      INSTALL_DIR="$2"
      shift 2
      ;;
    -h|--help) usage; exit 0 ;;
    *) fail "unknown option: $1. Run bash install.sh --help" ;;
  esac
done

case "$CLIENT" in opencode|generic|none) ;; *) fail "unsupported client: $CLIENT" ;; esac
((${#ROOTS[@]} > 0)) || { usage; fail "add at least one --root"; }
[[ "$(uname -s)" == "Linux" || "$(uname -s)" == "Darwin" ]] || \
  fail "this installer supports Linux and macOS; use the Windows steps in README.md"

PROJECT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
for index in "${!ROOTS[@]}"; do
  [[ -d "${ROOTS[$index]}" ]] || fail "allowed root is not a directory: ${ROOTS[$index]}"
  ROOTS[$index]="$(cd -- "${ROOTS[$index]}" && pwd -P)"
done

as_root() {
  if [[ "$(id -u)" -eq 0 ]]; then "$@"; elif command -v sudo >/dev/null 2>&1; then sudo "$@"; else
    fail "administrator access is needed for: $*. Install prerequisites manually or use sudo."
  fi
}

install_system_deps() {
  log "Installing basic build prerequisites"
  if command -v apt-get >/dev/null 2>&1; then
    as_root apt-get update
    as_root apt-get install -y git curl python3 build-essential pkg-config ca-certificates
  elif command -v pacman >/dev/null 2>&1; then
    as_root pacman -Syu --needed --noconfirm git curl python base-devel ca-certificates
  elif command -v dnf >/dev/null 2>&1; then
    as_root dnf install -y git curl python3 gcc gcc-c++ make pkgconf-pkg-config ca-certificates
  elif [[ "$(uname -s)" == "Darwin" ]]; then
    xcode-select -p >/dev/null 2>&1 || xcode-select --install || true
    command -v git >/dev/null 2>&1 && command -v curl >/dev/null 2>&1 && \
      command -v python3 >/dev/null 2>&1 || \
      fail "finish the Xcode Command Line Tools installation, then rerun this installer"
  else
    fail "install Git, curl, Python 3, a C linker, and CA certificates with your package manager"
  fi
}

if ((INSTALL_DEPS)); then install_system_deps; fi
for command_name in git curl python3; do
  command -v "$command_name" >/dev/null 2>&1 || \
    fail "$command_name is missing. Rerun with --install-deps or install it manually."
done
command -v cc >/dev/null 2>&1 || command -v clang >/dev/null 2>&1 || \
  fail "a C linker is missing. Rerun with --install-deps or install your system build tools."

version_at_least() {
  # Portable numeric comparison; BSD/macOS sort has no -V option.
  awk -v actual="$1" -v required="$2" 'BEGIN {
    split(actual, a, "."); split(required, r, ".");
    for (i = 1; i <= 3; i++) {
      av = (a[i] == "" ? 0 : a[i]) + 0; rv = (r[i] == "" ? 0 : r[i]) + 0;
      if (av > rv) exit 0; if (av < rv) exit 1;
    }
    exit 0;
  }'
}

install_rustup() {
  if command -v rustup >/dev/null 2>&1; then
    [[ -f "$HOME/.cargo/env" ]] && source "$HOME/.cargo/env"
    return 0
  fi
  log "Installing Rust stable with the official rustup installer"
  local temporary_dir installer
  temporary_dir="$(mktemp -d)"
  installer="$temporary_dir/rustup-init.sh"
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs -o "$installer"
  sh "$installer" -y --profile minimal --default-toolchain stable
  rm -rf -- "$temporary_dir"
  [[ -f "$HOME/.cargo/env" ]] && source "$HOME/.cargo/env"
}

if command -v cargo >/dev/null 2>&1 && command -v rustc >/dev/null 2>&1; then
  EXISTING_RUST_VERSION="$(rustc --version | awk '{print $2}')"
  if ! version_at_least "$EXISTING_RUST_VERSION" "1.89.0" && ((INSTALL_DEPS)); then
    install_rustup
  fi
else
  ((INSTALL_DEPS)) || fail "Rust/Cargo is missing. Rerun with --install-deps or install Rust 1.89+ from https://rustup.rs/"
  install_rustup
fi
if command -v rustup >/dev/null 2>&1 && ((INSTALL_DEPS)); then
  rustup update stable
  rustup default stable >/dev/null
fi
RUST_VERSION="$(rustc --version | awk '{print $2}')"
version_at_least "$RUST_VERSION" "1.89.0" || \
  fail "Rust $RUST_VERSION is too old; FurryMCP needs 1.89 or newer. Run rustup update stable."
log "Using $(rustc --version) and $(cargo --version)"

cd -- "$PROJECT_DIR"
BUILD_TARGET_DIR="${CARGO_TARGET_DIR:-$PROJECT_DIR/target}"
log "Building FurryMCP release binary"
cargo build --release --locked
if ((RUN_TESTS)); then
  log "Running Rust tests"
  cargo test --locked --all-targets
fi

mkdir -p -- "$INSTALL_DIR"
INSTALLED_BINARY="$INSTALL_DIR/furry-mcp"
install -m 0755 "$BUILD_TARGET_DIR/release/furry-mcp" "$INSTALLED_BINARY"
"$INSTALLED_BINARY" --help >/dev/null
log "Installed $INSTALLED_BINARY"

CONFIG_ARGS=(--client "$CLIENT" --binary "$INSTALLED_BINARY")
for root in "${ROOTS[@]}"; do CONFIG_ARGS+=(--root "$root"); done
if [[ "$CLIENT" != "none" ]]; then
  python3 "$PROJECT_DIR/scripts/configure_client.py" "${CONFIG_ARGS[@]}"
fi

cat <<EOF

[FurryMCP] Installation finished.

Binary: $INSTALLED_BINARY
Allowed root(s): ${ROOTS[*]}
MCP tools: 31
ZIION catalog: 143 official entries in 14 categories

Next steps:
EOF
if [[ "$CLIENT" == "opencode" ]]; then
  cat <<'EOF'
  1. Restart OpenCode.
  2. Start a new session in your authorized audit project.
  3. Ask: "Call workspace_status, then ziion_doctor. Do not scan anything yet."
  4. Browse tools with: "Call ziion_inventory with limit 200."
EOF
elif [[ "$CLIENT" == "generic" ]]; then
  cat <<'EOF'
  1. Merge the printed generic mcpServers object into your MCP client.
  2. Restart the client.
  3. Ask it to call workspace_status and ziion_doctor.
EOF
else
  printf '  Binary path for your MCP client: %s\n' "$INSTALLED_BINARY"
  printf '  Add --allowed-root before each audit folder. See README.md for JSON examples.\n'
fi
cat <<'EOF'

Use a disposable VM for unknown project code. Keep validation local and reports private.
EOF
