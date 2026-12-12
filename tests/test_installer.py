import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


PROJECT = Path(__file__).resolve().parents[1]
CONFIGURER = PROJECT / "scripts" / "configure_client.py"


class InstallerTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.binary = self.root / "furry-mcp"
        self.binary.write_text("test binary", encoding="utf-8")
        self.audit = self.root / "audit with spaces"
        self.audit.mkdir()

    def tearDown(self):
        self.temporary.cleanup()

    def run_configurer(self, client, config=None):
        environment = os.environ.copy()
        if config:
            environment["OPENCODE_CONFIG"] = str(config)
        return subprocess.run(
            [
                "python3",
                str(CONFIGURER),
                "--client",
                client,
                "--binary",
                str(self.binary),
                "--root",
                str(self.audit),
            ],
            check=True,
            capture_output=True,
            text=True,
            env=environment,
        )

    def test_generic_json_preserves_spaces_as_argument_data(self):
        result = self.run_configurer("generic")
        config = json.loads(result.stdout)
        server = config["mcpServers"]["FurryMCP"]
        self.assertEqual(server["command"], str(self.binary.resolve()))
        self.assertIn(str(self.audit.resolve()), server["args"])
        self.assertEqual(server["args"].count("--allowed-root"), 1)

    def test_opencode_merge_preserves_existing_settings_and_backs_up(self):
        config_path = self.root / "opencode.json"
        original = {
            "model": "local/model",
            "mcp": {"servers": {"other": {"type": "local", "command": ["other"]}}},
        }
        original_text = json.dumps(original, indent=2) + "\n"
        config_path.write_text(original_text, encoding="utf-8")
        self.run_configurer("opencode", config_path)
        merged = json.loads(config_path.read_text(encoding="utf-8"))
        self.assertEqual(merged["model"], "local/model")
        self.assertIn("other", merged["mcp"]["servers"])
        server = merged["mcp"]["servers"]["furrymcp"]
        self.assertEqual(server["protocol"], "legacy")
        self.assertFalse(server["codemode"])
        self.assertEqual(server["environment"], {"RUST_LOG": "warn"})
        backups = list(self.root.glob("opencode.json.backup-*"))
        self.assertEqual(len(backups), 1)
        self.assertEqual(backups[0].read_text(encoding="utf-8"), original_text)

    def test_invalid_existing_json_is_not_changed(self):
        config_path = self.root / "opencode.json"
        config_path.write_text("{ // JSONC is not silently overwritten\n", encoding="utf-8")
        before = config_path.read_bytes()
        environment = os.environ.copy()
        environment["OPENCODE_CONFIG"] = str(config_path)
        result = subprocess.run(
            [
                "python3",
                str(CONFIGURER),
                "--client",
                "opencode",
                "--binary",
                str(self.binary),
                "--root",
                str(self.audit),
            ],
            capture_output=True,
            env=environment,
        )
        self.assertEqual(result.returncode, 2)
        self.assertEqual(config_path.read_bytes(), before)
        self.assertFalse(list(self.root.glob("opencode.json.backup-*")))

    def test_ziion_catalog_is_complete(self):
        catalog = json.loads(
            (PROJECT / "references" / "ziion-inventory.json").read_text(encoding="utf-8")
        )
        self.assertEqual(catalog["entry_count"], 143)
        self.assertEqual(catalog["category_count"], 14)
        self.assertEqual(len(catalog["tools"]), 143)
        self.assertEqual(len({tool["id"] for tool in catalog["tools"]}), 143)
        self.assertEqual(sum(category["entries"] for category in catalog["categories"]), 143)
        counts = {}
        for tool in catalog["tools"]:
            counts[tool["integration"]] = counts.get(tool["integration"], 0) + 1
        self.assertEqual(
            counts,
            {"guided": 87, "ide_extension": 21, "safe_cli": 18, "environment": 13, "native": 4},
        )


if __name__ == "__main__":
    unittest.main()
