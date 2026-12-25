"""Unit tests for Widevine DRM detection, validation, packaging, and Omaha download."""
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import io
import json
import os
from pathlib import Path
import struct
from tempfile import TemporaryDirectory
from threading import Thread
import unittest
import zipfile

from preferences import SYNCABLE_OPTION_KEYS, read_options
import widevine


def _fake_elf64_so(machine: int | None = None, elf_type: int = 3, elf_class: int = 2) -> bytes:
    if machine is None:
        arch = widevine.host_arch_info()
        assert arch is not None
        machine = arch[2]
    hdr = bytearray(64)
    hdr[0:4] = b"\x7fELF"
    hdr[4] = elf_class
    hdr[5] = 1  # little-endian
    hdr[6] = 1  # ELF version
    struct.pack_into("<HH", hdr, 16, elf_type, machine)
    return bytes(hdr) + b"\x00" * 128


def _make_zip_bytes(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, content in files.items():
            zf.writestr(name, content)
    return buf.getvalue()


def _make_crx3_bytes(zip_bytes: bytes) -> bytes:
    fake_header = b"\x0a\x02hi"
    return b"Cr24" + struct.pack("<II", 3, len(fake_header)) + fake_header + zip_bytes


def _make_crx2_bytes(zip_bytes: bytes) -> bytes:
    pk = b"PUBKEY"
    sig = b"SIGN"
    return b"Cr24" + struct.pack("<III", 2, len(pk), len(sig)) + pk + sig + zip_bytes


class ExtractArchiveTests(unittest.TestCase):
    def test_extract_zip_crx2_crx3_and_nested_manifest(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            zbytes = _make_zip_bytes({"sub/manifest.json": b'{"manifest_version":3,"name":"X"}', "sub/a.js": b"1"})
            for name, raw in (
                ("pkg.zip", zbytes),
                ("pkg.crx", _make_crx3_bytes(zbytes)),
                ("pkg2.crx", _make_crx2_bytes(zbytes)),
            ):
                with self.subTest(name=name):
                    arc = root / name
                    arc.write_bytes(raw)
                    out = widevine.extract_crx_or_zip(arc, root / ("out_" + name), require_manifest=True)
                    self.assertTrue((out / "manifest.json").is_file())
                    self.assertEqual((out / "a.js").read_text(), "1")

    def test_rejects_zip_slip_symlinks_and_zip_bomb(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Zip-slip traversal
            bad_slip = root / "slip.zip"
            bad_slip.write_bytes(_make_zip_bytes({"../escape.txt": b"nope"}))
            with self.assertRaises(ValueError):
                widevine.extract_crx_or_zip(bad_slip, root / "o1")

            # Absolute path
            bad_abs = root / "abs.zip"
            bad_abs.write_bytes(_make_zip_bytes({"/etc/evil": b"nope"}))
            with self.assertRaises(ValueError):
                widevine.extract_crx_or_zip(bad_abs, root / "o2")

            # Symlink inside archive
            sym_zip = root / "sym.zip"
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as zf:
                info = zipfile.ZipInfo("link.txt")
                info.external_attr = (0o120777 << 16)
                zf.writestr(info, "/etc/passwd")
            sym_zip.write_bytes(buf.getvalue())
            with self.assertRaises(ValueError):
                widevine.extract_crx_or_zip(sym_zip, root / "o3")

            # Unpacked size limit (zip-bomb guard)
            big = root / "big.zip"
            big.write_bytes(_make_zip_bytes({"huge.bin": b"A" * 4096}))
            with self.assertRaises(ValueError):
                widevine.extract_crx_or_zip(big, root / "o4", max_unpacked_bytes=1024)

            # Corrupt CRX header
            bad_crx = root / "bad.crx"
            bad_crx.write_bytes(b"Cr24" + struct.pack("<II", 99, 0))
            with self.assertRaises(ValueError):
                widevine.extract_crx_or_zip(bad_crx, root / "o5")


class WidevineValidationAndDiscoveryTests(unittest.TestCase):
    def test_validate_path_and_elf_binary(self):
        self.assertEqual(widevine.validate_widevine_path_str(""), "")
        self.assertEqual(widevine.validate_widevine_path_str(" /opt/wv/lib.so "), "/opt/wv/lib.so")
        for bad in ("relative/lib.so", '/tmp/a"b.so', "/tmp/a'b.so", "/tmp/a\\b.so", "/tmp/a\nb.so", 123):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                widevine.validate_widevine_path_str(bad)

        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            # Valid ELF64 shared lib with manifest
            ver_dir = root / "4.10.2999.0"
            plat = widevine.host_arch_info()[1]
            so = ver_dir / "_platform_specific" / plat / "libwidevinecdm.so"
            so.parent.mkdir(parents=True)
            so.write_bytes(_fake_elf64_so())
            (ver_dir / "manifest.json").write_text(
                json.dumps({"version": "4.10.2999.0", "x-cdm-codecs": "vp9,avc1"}), encoding="utf-8"
            )
            ok, err, info = widevine.validate_widevine_binary(so)
            self.assertTrue(ok, err)
            self.assertEqual(info["version"], "4.10.2999.0")
            self.assertEqual(info["codecs"], "vp9,avc1")

            # Reject non-ELF, 32-bit, executable, wrong arch
            for label, payload in (
                ("text", b"not an elf binary at all" * 5),
                ("elf32", _fake_elf64_so(elf_class=1)),
                ("exec", _fake_elf64_so(elf_type=2)),
                ("wrong_arch", _fake_elf64_so(machine=40)),
            ):
                f = root / f"{label}.so"
                f.write_bytes(payload)
                ok, _, _ = widevine.validate_widevine_binary(f)
                self.assertFalse(ok, label)

    def test_detect_resolve_and_startup_configuration(self):
        arch = widevine.host_arch_info()
        self.assertIsNotNone(arch)
        plat = arch[1]
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            data = root / "data"
            data.mkdir()

            # Install older Chrome binary and newer managed Brasa binary
            chrome_dir = home / ".config/google-chrome/WidevineCdm/4.10.2700.0"
            chrome_so = chrome_dir / "_platform_specific" / plat / "libwidevinecdm.so"
            chrome_so.parent.mkdir(parents=True)
            chrome_so.write_bytes(_fake_elf64_so())
            (chrome_dir / "manifest.json").write_text('{"version":"4.10.2700.0"}', encoding="utf-8")

            managed_dir = data / "widevine/4.10.3100.0"
            managed_so = managed_dir / "_platform_specific" / plat / "libwidevinecdm.so"
            managed_so.parent.mkdir(parents=True)
            managed_so.write_bytes(_fake_elf64_so())
            (managed_dir / "manifest.json").write_text('{"version":"4.10.3100.0"}', encoding="utf-8")

            cands = widevine.detect_widevine_candidates(data_dir=data, home=home, include_system=False)
            self.assertEqual(len(cands), 2)
            self.assertTrue(cands[0].managed)
            self.assertEqual(cands[0].version, "4.10.3100.0")
            self.assertEqual(cands[1].source, "Google Chrome")

            # Startup flag stays empty when disabled
            prev_flags = os.environ.pop("QTWEBENGINE_CHROMIUM_FLAGS", None)
            try:
                (data / "preferencias.json").write_text('{"widevine": false}', encoding="utf-8")
                self.assertEqual(widevine.configure_startup_widevine(data, home=home, include_system=False), "")
                self.assertNotIn("QTWEBENGINE_CHROMIUM_FLAGS", os.environ)

                # Enabled -> sets --widevine-path="..."
                (data / "preferencias.json").write_text('{"widevine": true, "widevine_path": ""}', encoding="utf-8")
                active = widevine.configure_startup_widevine(data, home=home, include_system=False)
                self.assertEqual(active, str(managed_so.resolve()))
                self.assertIn(f'--widevine-path="{active}"', os.environ["QTWEBENGINE_CHROMIUM_FLAGS"])
                self.assertEqual(widevine.active_widevine_path(), active)
            finally:
                if prev_flags is None:
                    os.environ.pop("QTWEBENGINE_CHROMIUM_FLAGS", None)
                else:
                    os.environ["QTWEBENGINE_CHROMIUM_FLAGS"] = prev_flags
                widevine._ACTIVE_WIDEVINE_PATH = ""

    def test_install_from_crx_and_download_official_omaha(self):
        plat = widevine.host_arch_info()[1]
        zbytes = _make_zip_bytes({
            "manifest.json": json.dumps({"version": "4.10.3200.0", "x-cdm-codecs": "avc1,vp9"}).encode(),
            f"_platform_specific/{plat}/libwidevinecdm.so": _fake_elf64_so(),
        })
        crx_bytes = _make_crx3_bytes(zbytes)
        good_sha = hashlib.sha256(crx_bytes).hexdigest()

        state = {"sha": good_sha, "status": "ok"}

        class OmahaHandler(BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length") or "0")
                _ = self.rfile.read(length)
                port = self.server.server_address[1]
                payload = {
                    "response": {
                        "apps": [{
                            "status": "ok",
                            "updatecheck": {
                                "status": state["status"],
                                "nextversion": "4.10.3200.0",
                                "pipelines": [{
                                    "operations": [{
                                        "type": "download",
                                        "urls": [{"url": f"http://127.0.0.1:{port}/cdm.crx"}],
                                        "out": {"sha256": state["sha"]},
                                    }]
                                }],
                            },
                        }]
                    }
                }
                body = (")]}'\n" + json.dumps(payload)).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(len(crx_bytes)))
                self.end_headers()
                self.wfile.write(crx_bytes)

            def log_message(self, *_args):
                pass

        srv = HTTPServer(("127.0.0.1", 0), OmahaHandler)
        port = srv.server_address[1]
        Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)

        with TemporaryDirectory() as tmp:
            data = Path(tmp) / "profile"
            data.mkdir()
            # Direct install from local CRX3
            crx_file = Path(tmp) / "wv.crx"
            crx_file.write_bytes(crx_bytes)
            cand = widevine.install_widevine_from_path(crx_file, data)
            self.assertTrue(cand.managed)
            self.assertEqual(cand.version, "4.10.3200.0")
            self.assertTrue(Path(cand.path).is_file())

            # Download via mock Omaha JSON with valid SHA-256
            data2 = Path(tmp) / "profile2"
            data2.mkdir()
            cand2 = widevine.download_official_widevine(
                data2, update_url=f"http://127.0.0.1:{port}/update2/json"
            )
            self.assertTrue(cand2.managed)
            self.assertEqual(cand2.version, "4.10.3200.0")

            # Tampered SHA-256 must fail
            state["sha"] = "0" * 64
            with self.assertRaises(widevine.WidevineError):
                widevine.download_official_widevine(
                    data2, update_url=f"http://127.0.0.1:{port}/update2/json"
                )

            # noupdate must raise a clear error
            state["status"] = "noupdate"
            with self.assertRaises(widevine.WidevineError):
                widevine.download_official_widevine(
                    data2, update_url=f"http://127.0.0.1:{port}/update2/json"
                )

    def test_preferences_trust_boundary_and_sync_exclusion(self):
        self.assertNotIn("widevine_path", SYNCABLE_OPTION_KEYS)
        with TemporaryDirectory() as tmp:
            p = Path(tmp) / "prefs.json"
            for bad in (
                '{"widevine": "yes"}',
                '{"widevine_path": "relative/lib.so"}',
                '{"widevine_path": "/tmp/a\\"b.so"}',
                '{"widevine_path": "/tmp/a\\\\b.so"}',
            ):
                p.write_text(bad, encoding="utf-8")
                with self.subTest(bad=bad), self.assertRaises(RuntimeError):
                    read_options(p)


if __name__ == "__main__":
    unittest.main()
