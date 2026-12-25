"""Unit tests for extension manifest validation, i18n metadata, and state storage."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import extensions


class ExtensionManifestTests(unittest.TestCase):
    def test_validate_manifest_mv2_mv3_and_rejections(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Valid MV3 and MV2
            for mv in (2, 3):
                d = root / f"mv{mv}"
                d.mkdir()
                (d / "manifest.json").write_text(
                    json.dumps({"manifest_version": mv, "name": f"Ext {mv}", "version": "1.0"}),
                    encoding="utf-8",
                )
                data = extensions.validate_manifest_dir(d)
                self.assertEqual(data["manifest_version"], mv)

            # Missing manifest
            empty = root / "empty"
            empty.mkdir()
            with self.assertRaises(ValueError):
                extensions.validate_manifest_dir(empty)

            # Invalid manifest version / missing name / bad json
            for idx, content in enumerate((
                '{"manifest_version": 4, "name": "Future"}',
                '{"manifest_version": 3, "name": "   "}',
                'not json',
                '[]',
            )):
                bad = root / f"bad{idx}"
                bad.mkdir()
                (bad / "manifest.json").write_text(content, encoding="utf-8")
                with self.subTest(idx=idx), self.assertRaises(ValueError):
                    extensions.validate_manifest_dir(bad)

    def test_read_manifest_i18n_icon_options_and_path_traversal_guard(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            secret = root / "outside.png"
            secret.write_bytes(b"SECRET")
            ext = root / "ext"
            (ext / "_locales" / "en").mkdir(parents=True)
            (ext / "_locales" / "pt_BR").mkdir(parents=True)
            (ext / "icons").mkdir(parents=True)
            (ext / "icons" / "icon48.png").write_bytes(b"\x89PNG\r\n\x1a\n")
            (ext / "options.html").write_text("<html></html>", encoding="utf-8")
            (ext / "_locales" / "en" / "messages.json").write_text(
                json.dumps({"extName": {"message": "English Name"}, "extDesc": {"message": "EN Desc"}}),
                encoding="utf-8",
            )
            (ext / "_locales" / "pt_BR" / "messages.json").write_text(
                json.dumps({"extName": {"message": "Nome PT-BR"}}),
                encoding="utf-8",
            )
            (ext / "manifest.json").write_text(json.dumps({
                "manifest_version": 3,
                "default_locale": "en",
                "name": "__MSG_extName__",
                "description": "__MSG_extDesc__",
                "version": "2.4.1",
                "icons": {"48": "icons/icon48.png"},
                "options_ui": {"page": "options.html"},
                "permissions": ["storage", "tabs"],
                "host_permissions": ["https://example.org/*"],
            }), encoding="utf-8")

            meta = extensions.read_extension_manifest(ext)
            self.assertEqual(meta["name"], "Nome PT-BR")
            self.assertEqual(meta["description"], "EN Desc")
            self.assertEqual(meta["version"], "2.4.1")
            self.assertEqual(meta["options_rel"], "options.html")
            self.assertTrue(meta["icon_path"].endswith("icons/icon48.png"))
            self.assertEqual(meta["permissions"], ("storage", "tabs", "https://example.org/*"))

            # Path traversal in icon/options must be ignored cleanly
            (ext / "manifest.json").write_text(json.dumps({
                "manifest_version": 3,
                "name": "Evil Paths",
                "icons": {"48": "../outside.png"},
                "options_page": "../outside.png",
            }), encoding="utf-8")
            meta2 = extensions.read_extension_manifest(ext)
            self.assertEqual(meta2["icon_path"], "")
            self.assertEqual(meta2["options_rel"], "")

    def test_state_persistence(self):
        with TemporaryDirectory() as tmp:
            base = Path(tmp)
            mgr = extensions.ExtensionManager(base)
            self.assertFalse(mgr.has_known_extensions())
            mgr._enabled["abc123"] = True
            mgr._enabled["def456"] = False
            mgr._save_state()
            self.assertTrue((base / "extensoes.json").is_file())

            mgr2 = extensions.ExtensionManager(base)
            self.assertTrue(mgr2.has_known_extensions())
            self.assertEqual(mgr2._enabled, {"abc123": True, "def456": False})

            mgr2._enabled.clear()
            mgr2._save_state()
            self.assertFalse((base / "extensoes.json").exists())


if __name__ == "__main__":
    unittest.main()
