#!/usr/bin/env python3
"""Dependency-free installer/configuration and ZIION catalog checks."""

import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

PROJECT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("configure_client", PROJECT / "scripts" / "configure_client.py")
CLIENT = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CLIENT)


class ClientConfigurationTests(unittest.TestCase):
    def test_new_opencode_config_supports_spaces(self):
        with tempfile.TemporaryDirectory(prefix="furry mcp ") as directory:
            base = Path(directory)
            binary = base / "bin with spaces" / "furry-mcp"
            binary.parent.mkdir()
            binary.write_text("fixture")
            root = base / "authorized audit"
            root.mkdir()
            path = base / "opencode.json"
            configured, backup = CLIENT.configure_opencode(path, binary, root)
            self.assertEqual(configured, path)
            self.assertIsNone(backup)
            config = json.loads(path.read_text())
            server = config["mcp"]["servers"]["FurryMCP"]
            self.assertEqual(server["command"][1:], ["--allowed-root", str(root)])
            self.assertEqual(server["protocol"], "legacy")
            self.assertFalse(server["codemode"])
            self.assertIn("environment", server)
            self.assertNotIn("env", server)

    def test_existing_jsonc_settings_are_preserved_and_backed_up(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            binary = base / "furry-mcp"
            binary.write_text("fixture")
            root = base / "audit"
            root.mkdir()
            path = base / "opencode.json"
            path.write_text('{\n // keep this setting\n "theme": "dark",\n "mcp": {"servers": {"Other": {"command": ["other"],},},},\n}')
            _, backup = CLIENT.configure_opencode(path, binary, root)
            self.assertTrue(backup and backup.exists())
            config = json.loads(path.read_text())
            self.assertEqual(config["theme"], "dark")
            self.assertIn("Other", config["mcp"]["servers"])
            self.assertIn("FurryMCP", config["mcp"]["servers"])

    def test_invalid_config_is_not_overwritten(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            binary = base / "furry-mcp"
            binary.write_text("fixture")
            root = base / "audit"
            root.mkdir()
            path = base / "opencode.json"
            original = "{ definitely not valid JSON"
            path.write_text(original)
            with self.assertRaises(Exception):
                CLIENT.configure_opencode(path, binary, root)
            self.assertEqual(path.read_text(), original)


class ZiionCatalogTests(unittest.TestCase):
    def test_catalog_counts_and_boundaries(self):
        catalog = json.loads((PROJECT / "references" / "ziion-inventory.json").read_text())
        tools = catalog["tools"]
        self.assertEqual(catalog["entry_count"], 143)
        self.assertEqual(len(tools), 143)
        counts = {}
        for tool in tools:
            counts[tool["integration"]] = counts.get(tool["integration"], 0) + 1
        self.assertEqual(counts, {"guided": 87, "environment": 13, "safe_cli": 18, "native": 4, "ide_extension": 21})
        safe = [tool for tool in tools if tool["integration"] == "safe_cli"]
        self.assertEqual(len({tool["adapter"] for tool in safe}), 18)
        anchor = next(tool for tool in tools if tool["id"] == "anchor_cli")
        self.assertEqual(anchor["integration"], "guided")
        self.assertIn("Terra Anchor", " ".join(anchor["notes"]))


if __name__ == "__main__":
    unittest.main()
