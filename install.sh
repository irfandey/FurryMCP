#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
FurryMCP easy installer

Usage:
  bash install.sh --root /full/path/to/authorized-audit [options]

Options:
  --root PATH          Authorized audit workspace (required)
  --client NAME        opencode (default), generic, or none
  --config PATH        Custom OpenCode JSON/JSONC configuration path
  --prefix PATH        Installation prefix (default: ~/.local)
  --install-deps       Opt in to system packages and rustup toolchain setup
  -h, --help           Show this help

Examples:
  bash install.sh --root /full/path/to/audit
  bash install.sh --root /full/path/to/audit --install-deps
  bash install.sh --root "/path with spaces/audit" --client generic
  bash install.sh --root /full/path/to/audit --client none
EOF
}

ROOT=""
CLIENT="opencode"
CONFIG=""
PREFIX="$HOME/.local"
INSTALL_DEPS=0
while [ "$#" -gt 0 ]; do
  case "$1" in
    --root) ROOT="${2:-}"; shift 2 ;;
    --client) CLIENT="${2:-}"; shift 2 ;;
    --config) CONFIG="${2:-}"; shift 2 ;;
    --prefix) PREFIX="${2:-}"; shift 2 ;;
    --install-deps) INSTALL_DEPS=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown option: $1" >&2; usage >&2; exit 2 ;;
  esac
done
if [ -z "$ROOT" ]; then
  echo "--root is required" >&2; usage >&2; exit 2
fi
case "$CLIENT" in opencode|generic|none) ;; *) echo "Unsupported client: $CLIENT" >&2; exit 2 ;; esac
SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"

if ! command -v python3 >/dev/null 2>&1; then
  if [ "$INSTALL_DEPS" -ne 1 ]; then
    echo "Python 3 is required. Install it or rerun with --install-deps." >&2; exit 1
  fi
fi

install_system_deps() {
  if command -v pacman >/dev/null 2>&1; then
    sudo pacman -Syu --needed --noconfirm base-devel git curl python
  elif command -v apt-get >/dev/null 2>&1; then
    sudo apt-get update
    sudo apt-get install -y build-essential git curl python3 pkg-config
  elif command -v dnf >/dev/null 2>&1; then
    sudo dnf install -y gcc gcc-c++ make git curl python3 pkgconf-pkg-config
  elif command -v yum >/dev/null 2>&1; then
    sudo yum install -y gcc gcc-c++ make git curl python3 pkgconfig
  elif command -v apk >/dev/null 2>&1; then
    sudo apk add build-base git curl python3 pkgconf
  elif command -v brew >/dev/null 2>&1; then
    brew install git curl python3
  else
    echo "No supported package manager found. Install Git, curl, Python 3, and a C linker." >&2
    return 1
  fi
}
if [ "$INSTALL_DEPS" -eq 1 ]; then
  install_system_deps
fi
command -v python3 >/dev/null 2>&1 || { echo "Python 3 is still unavailable" >&2; exit 1; }
ROOT="$(python3 -c 'import pathlib,sys; print(pathlib.Path(sys.argv[1]).expanduser().resolve(strict=True))' "$ROOT")"
[ -d "$ROOT" ] || { echo "Audit root is not a directory: $ROOT" >&2; exit 1; }

version_supported() {
  python3 - "$1" <<'PY'
import re, sys
match = re.search(r"rustc\s+(\d+)\.(\d+)\.(\d+)", sys.argv[1])
if not match:
    raise SystemExit(1)
version = tuple(map(int, match.groups()))
raise SystemExit(0 if version >= (1, 89, 0) else 1)
PY
}

install_rust() {
  if command -v rustup >/dev/null 2>&1; then
    rustup toolchain install 1.89.0 --profile minimal
    rustup default 1.89.0
  else
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs -o /tmp/furrymcp-rustup-init.sh
    sh /tmp/furrymcp-rustup-init.sh -y --profile minimal --default-toolchain 1.89.0
  fi
  [ ! -f "$HOME/.cargo/env" ] || . "$HOME/.cargo/env"
}
[ ! -f "$HOME/.cargo/env" ] || . "$HOME/.cargo/env"
if ! command -v cargo >/dev/null 2>&1 || ! command -v rustc >/dev/null 2>&1 || ! version_supported "$(rustc --version 2>/dev/null || true)"; then
  if [ "$INSTALL_DEPS" -eq 1 ]; then
    install_rust
  else
    echo "Rust 1.89+ is required. See README.md or rerun with --install-deps." >&2
    exit 1
  fi
fi
version_supported "$(rustc --version)" || { echo "Rust 1.89+ is still required" >&2; exit 1; }

cd "$SCRIPT_DIR"
echo "==> Running tests"
cargo test --locked --all-targets
echo "==> Building release"
cargo build --locked --release
TARGET_DIR="${CARGO_TARGET_DIR:-$SCRIPT_DIR/target}"
case "$TARGET_DIR" in /*) ;; *) TARGET_DIR="$SCRIPT_DIR/$TARGET_DIR" ;; esac
BINARY="$TARGET_DIR/release/furry-mcp"
[ -f "$BINARY" ] || { echo "Release binary not found: $BINARY" >&2; exit 1; }
BIN_DIR="$PREFIX/bin"
mkdir -p "$BIN_DIR"
INSTALLED="$BIN_DIR/furry-mcp"
cp "$BINARY" "$INSTALLED"
chmod 0755 "$INSTALLED"
echo "==> Installed $INSTALLED"

if [ "$CLIENT" != "none" ]; then
  ARGS=(--client "$CLIENT" --binary "$INSTALLED" --root "$ROOT")
  if [ -n "$CONFIG" ]; then ARGS+=(--config "$CONFIG"); fi
  python3 "$SCRIPT_DIR/scripts/configure_client.py" "${ARGS[@]}"
fi

cat <<EOF

FurryMCP is ready.
Binary: $INSTALLED
Allowed audit root: $ROOT
Client: $CLIENT

Restart/reload your MCP client, then ask:
  Call workspace_status and knowledge_status. Do not scan anything yet.

Local RAG/graph/management state will be stored privately under:
  $ROOT/.furrymcp/state/

Use a disposable VM/container for unknown project code. Do not ingest secrets.
EOF
