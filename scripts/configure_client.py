#!/usr/bin/env python3
"""Merge FurryMCP into an MCP client configuration without shell interpolation."""

import argparse
import datetime
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile


def parse_args():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--client", choices=("opencode", "generic"), required=True)
    parser.add_argument("--binary", required=True)
    parser.add_argument("--root", action="append", required=True)
    return parser.parse_args()


def read_json(path):
    if not path.exists():
        return {}
    try:
        with path.open("r", encoding="utf-8") as handle:
            value = json.load(handle)
    except (OSError, json.JSONDecodeError) as error:
        raise RuntimeError(
            f"Cannot safely merge {path}: {error}. "
            "Back up the file, convert JSONC/comments to valid JSON, or merge the printed "
            "generic configuration manually. The existing file was not changed."
        ) from error
    if not isinstance(value, dict):
        raise RuntimeError(f"Cannot safely merge {path}: the top level must be an object.")
    return value


def atomic_write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    backup = None
    if path.exists():
        stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        backup = path.with_name(f"{path.name}.backup-{stamp}")
        shutil.copy2(path, backup)
    descriptor, temporary_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            json.dump(value, handle, indent=2, ensure_ascii=False)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary_name, path)
    except Exception:
        try:
            os.unlink(temporary_name)
        except FileNotFoundError:
            pass
        raise
    return backup


def main():
    args = parse_args()
    binary = str(Path(args.binary).expanduser().resolve(strict=True))
    roots = [str(Path(root).expanduser().resolve(strict=True)) for root in args.root]
    command = [binary]
    for root in roots:
        command.extend(("--allowed-root", root))
    command.extend(("--command-timeout-secs", "180"))

    if args.client == "generic":
        value = {
            "mcpServers": {
                "FurryMCP": {
                    "command": binary,
                    "args": command[1:],
                    "env": {"RUST_LOG": "warn"},
                }
            }
        }
        print(json.dumps(value, indent=2))
        return

    config_path = Path(
        os.environ.get(
            "OPENCODE_CONFIG", str(Path.home() / ".config" / "opencode" / "opencode.json")
        )
    ).expanduser()
    config = read_json(config_path)
    config.setdefault("$schema", "https://opencode.ai/config.json")
    mcp = config.setdefault("mcp", {})
    if not isinstance(mcp, dict):
        raise RuntimeError(f"Cannot safely merge {config_path}: 'mcp' must be an object.")
    servers = mcp.setdefault("servers", {})
    if not isinstance(servers, dict):
        raise RuntimeError(
            f"Cannot safely merge {config_path}: 'mcp.servers' must be an object."
        )
    servers["furrymcp"] = {
        "type": "local",
        "command": command,
        "environment": {"RUST_LOG": "warn"},
        "protocol": "legacy",
        "codemode": False,
        "enabled": True,
    }
    backup = atomic_write(config_path, config)
    print(f"OpenCode configuration: {config_path}")
    if backup:
        print(f"Previous configuration backup: {backup}")
    print(f"Allowed roots: {', '.join(roots)}")


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError) as error:
        print(f"Configuration error: {error}", file=sys.stderr)
        sys.exit(2)
