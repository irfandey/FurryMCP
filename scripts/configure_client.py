#!/usr/bin/env python3
"""Configure an MCP client without replacing unrelated settings."""

import argparse
import datetime as dt
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile


def strip_jsonc(text: str) -> str:
    """Remove JSONC comments/trailing commas while preserving string contents."""
    output = []
    in_string = False
    escaped = False
    index = 0
    while index < len(text):
        char = text[index]
        nxt = text[index + 1] if index + 1 < len(text) else ""
        if in_string:
            output.append(char)
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
            index += 1
            continue
        if char == '"':
            in_string = True
            output.append(char)
            index += 1
        elif char == "/" and nxt == "/":
            index += 2
            while index < len(text) and text[index] not in "\r\n":
                index += 1
        elif char == "/" and nxt == "*":
            end = text.find("*/", index + 2)
            if end < 0:
                raise ValueError("unterminated JSONC block comment")
            index = end + 2
        else:
            output.append(char)
            index += 1
    cleaned = "".join(output)
    # A comma is trailing only when the next non-whitespace character closes a container.
    return re.sub(r",(?=\s*[}\]])", "", cleaned)


def load_config(path: Path):
    if not path.exists():
        return {}
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"configuration must be a real file, not a symlink: {path}")
    text = path.read_text(encoding="utf-8")
    if not text.strip():
        return {}
    value = json.loads(strip_jsonc(text))
    if not isinstance(value, dict):
        raise ValueError("OpenCode configuration root must be a JSON object")
    return value


def opencode_server(binary: Path, root: Path):
    return {
        "command": [str(binary), "--allowed-root", str(root)],
        "environment": {"RUST_LOG": "warn"},
        "protocol": "legacy",
        "codemode": False,
    }


def configure_opencode(config_path: Path, binary: Path, root: Path):
    config = load_config(config_path)
    mcp = config.setdefault("mcp", {})
    if not isinstance(mcp, dict):
        raise ValueError("existing 'mcp' setting must be an object")
    servers = mcp.setdefault("servers", {})
    if not isinstance(servers, dict):
        raise ValueError("existing 'mcp.servers' setting must be an object")
    servers["FurryMCP"] = opencode_server(binary, root)

    config_path.parent.mkdir(parents=True, exist_ok=True)
    backup = None
    if config_path.exists():
        stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
        backup = config_path.with_name(f"{config_path.name}.bak-{stamp}-{os.getpid()}")
        shutil.copy2(config_path, backup)
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{config_path.name}.", suffix=".tmp", dir=config_path.parent
    )
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            json.dump(config, handle, indent=2, ensure_ascii=False)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, 0o600)
        os.replace(temporary, config_path)
    except Exception:
        temporary.unlink(missing_ok=True)
        raise
    return config_path, backup


def generic_config(binary: Path, root: Path):
    return {
        "mcpServers": {
            "FurryMCP": {
                "command": str(binary),
                "args": ["--allowed-root", str(root)],
                "env": {"RUST_LOG": "warn"},
            }
        }
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--client", choices=["opencode", "generic", "none"], required=True)
    parser.add_argument("--binary", type=Path, required=True)
    parser.add_argument("--root", type=Path, required=True)
    parser.add_argument("--config", type=Path)
    args = parser.parse_args()
    binary = args.binary.expanduser().resolve(strict=True)
    root = args.root.expanduser().resolve(strict=True)
    if not binary.is_file() or not root.is_dir():
        parser.error("binary must be a file and root must be a directory")
    if args.client == "none":
        return
    if args.client == "generic":
        print(json.dumps(generic_config(binary, root), indent=2))
        return
    default = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")) / "opencode" / "opencode.json"
    config_path = (args.config or default).expanduser()
    try:
        configured, backup = configure_opencode(config_path, binary, root)
    except (ValueError, json.JSONDecodeError, OSError) as error:
        raise SystemExit(f"Refusing to replace invalid or unsupported configuration: {error}")
    print(f"OpenCode configuration written: {configured}")
    if backup:
        print(f"Previous configuration backed up: {backup}")
    print("JSONC comments are not preserved; unrelated settings are retained. Restart OpenCode.")


if __name__ == "__main__":
    main()
