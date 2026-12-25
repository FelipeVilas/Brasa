"""Testes da sincronização em nuvem E2EE (AES-256-GCM, 3-way merge, Pasta e WebDAV)."""

import base64
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import stat
from tempfile import TemporaryDirectory
from threading import Thread
import unittest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication

from sync import (
    FolderTransport, SyncConflictError, SyncDialog, SyncError, SyncManager,
    WebDAVTransport, decrypt_envelope, encrypt_envelope, generate_passphrase,
    merge_sync_state, validate_webdav_url,
)


class FakeSyncKeyring:
    def __init__(self, enabled=True):
        self.enabled = enabled
        self.store = {}

    def available(self):
        return self.enabled

    def get(self, profile_id, kind):
        return self.store.get((profile_id, kind)) if self.enabled else None

    def set(self, profile_id, kind, value):
        if not self.enabled:
            return False
        self.store[(profile_id, kind)] = value
        return True

    def delete(self, profile_id, kind):
        return self.store.pop((profile_id, kind), None) is not None


class SyncTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self._tmp = TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)

    def test_e2ee_envelope_and_url_validation(self):
        phrase = generate_passphrase()
        self.assertTrue(phrase.startswith("brasa-"))
        self.assertGreaterEqual(len(phrase), 25)
        self.assertNotEqual(phrase, generate_passphrase())

        payload = {
            "v": 1,
            "bookmarks": {"https://github.com/": {"val": "GitHub", "ts": 1000}},
            "passwords": {"entries": {"id1": {"val": {"origin": "https://a.test", "username": "u", "password": "secret"}, "ts": 1000}}},
        }
        with self.assertRaises(SyncError):
            encrypt_envelope(payload, "curta")

        blob, salt = encrypt_envelope(payload, phrase)
        # Zero plaintext leak in encrypted blob
        for secret in (b"github.com", b"GitHub", b"secret", b"a.test"):
            self.assertNotIn(secret, blob)

        decoded, dec_salt = decrypt_envelope(blob, phrase)
        self.assertEqual(decoded, payload)
        self.assertEqual(dec_salt, salt)

        # Wrong passphrase or tampered AAD/ciphertext fails authentication
        with self.assertRaises(SyncError):
            decrypt_envelope(blob, "frase-totalmente-errada")
        meta = json.loads(blob.decode("utf-8"))
        meta["n"] = 16384
        with self.assertRaises(SyncError):
            decrypt_envelope(json.dumps(meta).encode("utf-8"), phrase)
        meta["n"] = 1 << 25
        with self.assertRaises(SyncError):
            decrypt_envelope(json.dumps(meta).encode("utf-8"), phrase)

        # URL trust boundary
        self.assertEqual(validate_webdav_url("https://cloud.example/dav/Brasa/"),
                         "https://cloud.example/dav/Brasa")
        self.assertEqual(validate_webdav_url("http://127.0.0.1:8080/dav"),
                         "http://127.0.0.1:8080/dav")
        for bad in ("http://cloud.example/dav", "file:///tmp/sync", "https://u:p@cloud.example/dav", ""):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                validate_webdav_url(bad)

    def test_three_way_merge_and_tombstones(self):
        cats = {"bookmarks": True, "prefs": True, "rules": True, "passwords": True}
        # Device A initial sync with bookmark u1, accent="Lago", custom adblock rule
        local_a = {
            "bookmarks": {"https://a.test/": {"val": "A", "ts": 1000}},
            "prefs": {"accent": {"val": "Lago", "ts": 0}, "bookmarks_bar": {"val": False, "ts": 0}},
            "zoom": {"a.test": {"val": 1.2, "ts": 0}},
            "never_translate": {"en.test": {"val": True, "ts": 0}},
            "adblock_allowlist": {"ok.test": {"val": True, "ts": 0}},
            "adblock_custom": {"rules": {"val": "||ads.test^", "ts": 0}},
            "passwords": {
                "entries": {"p1": {"val": {"origin": "https://a.test", "username": "alice", "password": "pw1", "created": 1}, "ts": 1000}},
                "never": {"https://bank.test": {"val": True, "ts": 0}},
            },
        }
        state1 = merge_sync_state({}, local_a, None, cats, now_ms=1000)

        # Fresh Device B joins with default accent="Brasa" & empty custom rules, but adds bookmark u2 & bookmarks_bar=True
        local_b = {
            "bookmarks": {"https://b.test/": {"val": "B", "ts": 2000}},
            "prefs": {"accent": {"val": "Brasa", "ts": 0}, "bookmarks_bar": {"val": True, "ts": 0}},
            "zoom": {},
            "never_translate": {},
            "adblock_allowlist": {},
            "adblock_custom": {"rules": {"val": "", "ts": 0}},
            "passwords": {"entries": {}, "never": {}},
        }
        state2 = merge_sync_state({}, local_b, state1, cats, now_ms=2000)
        # Both bookmarks merged; Device A's custom accent="Lago" & adblock_custom preserved over B's untouched defaults!
        self.assertEqual(set(state2["bookmarks"]), {"https://a.test/", "https://b.test/"})
        self.assertEqual(state2["prefs"]["accent"]["val"], "Lago")
        self.assertEqual(state2["prefs"]["bookmarks_bar"]["val"], True)
        self.assertEqual(state2["adblock_custom"]["rules"]["val"], "||ads.test^")
        self.assertIn("p1", state2["passwords"]["entries"])

        # Device B deletes u1 and password p1, then syncs at t=3000
        local_b_del = {
            "bookmarks": {"https://b.test/": {"val": "B", "ts": 2000}},
            "prefs": {"accent": {"val": "Lago", "ts": 0}, "bookmarks_bar": {"val": True, "ts": 0}},
            "zoom": {"a.test": {"val": 1.2, "ts": 0}},
            "never_translate": {"en.test": {"val": True, "ts": 0}},
            "adblock_allowlist": {"ok.test": {"val": True, "ts": 0}},
            "adblock_custom": {"rules": {"val": "||ads.test^", "ts": 0}},
            "passwords": {"entries": {}, "never": {"https://bank.test": {"val": True, "ts": 0}}},
        }
        state3 = merge_sync_state(state2, local_b_del, state2, cats, now_ms=3000)
        self.assertEqual(set(state3["bookmarks"]), {"https://b.test/"})
        self.assertEqual(state3["passwords"]["entries"], {})

        # Device A (still holding u1 & p1 unchanged from state1) syncs against state3 -> deletions propagate!
        state4 = merge_sync_state(state1, local_a, state3, cats, now_ms=4000)
        self.assertEqual(set(state4["bookmarks"]), {"https://b.test/"})
        self.assertEqual(state4["passwords"]["entries"], {})

        # Category disabled on a device preserves remote data untouched
        cats_no_pw = {**cats, "passwords": False}
        state5 = merge_sync_state(state2, local_b_del, state2, cats_no_pw, now_ms=5000)
        self.assertIn("p1", state5["passwords"]["entries"])

    def test_folder_and_webdav_transports_and_dialog(self):
        # 1. FolderTransport round-trip + conflict detection + permissions
        folder = self.root / "cloud-folder"
        ft = FolderTransport(folder)
        self.assertIn("pronta", ft.test())
        self.assertEqual(ft.fetch(), (None, ""))
        etag1 = ft.push(b"blob-1")
        self.assertEqual(stat.S_IMODE(ft.file.stat().st_mode), 0o600)
        data, etag_read = ft.fetch()
        self.assertEqual(data, b"blob-1")
        self.assertEqual(etag_read, etag1)
        with self.assertRaises(SyncConflictError):
            ft.push(b"blob-2", expected_etag="stale-etag")
        ft.push(b"blob-2", expected_etag=etag1)
        self.assertEqual(ft.fetch()[0], b"blob-2")

        # 2. WebDAVTransport against a real local HTTP Basic Auth + ETag/412 server
        store = {"data": None, "etag": '"e0"', "fail_once_412": True}
        expected_auth = "Basic " + base64.b64encode(b"alice:davpass").decode("ascii")

        class _DAV(BaseHTTPRequestHandler):
            def _check_auth(self):
                if self.headers.get("Authorization") != expected_auth:
                    self.send_response(401)
                    self.send_header("WWW-Authenticate", 'Basic realm="DAV"')
                    self.end_headers()
                    return False
                return True

            def do_HEAD(self):
                if not self._check_auth():
                    return
                self.send_response(200 if store["data"] is not None else 404)
                if store["data"] is not None:
                    self.send_header("ETag", store["etag"])
                self.end_headers()

            def do_GET(self):
                if not self._check_auth():
                    return
                if store["data"] is None:
                    self.send_response(404)
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("ETag", store["etag"])
                self.send_header("Content-Length", str(len(store["data"])))
                self.end_headers()
                self.wfile.write(store["data"])

            def do_PUT(self):
                if not self._check_auth():
                    return
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length)
                if_match = self.headers.get("If-Match", "")
                if if_match and if_match != store["etag"]:
                    self.send_response(412)
                    self.end_headers()
                    return
                if store["fail_once_412"] and store["data"] is not None:
                    store["fail_once_412"] = False
                    self.send_response(412)
                    self.end_headers()
                    return
                store["data"] = body
                store["etag"] = f'"e{len(body)}"'
                self.send_response(201)
                self.send_header("ETag", store["etag"])
                self.end_headers()

            def log_message(self, *args):
                pass

        srv = ThreadingHTTPServer(("127.0.0.1", 0), _DAV)
        dav_url = f"http://127.0.0.1:{srv.server_port}/dav/Brasa"
        Thread(target=srv.serve_forever, args=(0.02,), daemon=True).start()
        self.addCleanup(lambda: (srv.shutdown(), srv.server_close()))

        bad_dav = WebDAVTransport(dav_url, "alice", "wrong")
        with self.assertRaises(SyncError):
            bad_dav.test()

        good_dav = WebDAVTransport(dav_url, "alice", "davpass")
        self.assertIn("404" if False else "WebDAV", good_dav.test())
        self.assertEqual(good_dav.fetch(), (None, ""))

        # 3. SyncManager + SyncDialog full async WebDAV sync (including automatic 412 conflict retry!)
        kr = FakeSyncKeyring(enabled=True)
        local_bm = {"https://brasa.test/": {"val": "Brasa", "ts": 1000}}
        applied = []

        def snap():
            return {
                "bookmarks": dict(local_bm),
                "prefs": {}, "zoom": {}, "never_translate": {},
                "adblock_allowlist": {}, "adblock_custom": {"rules": {"val": "", "ts": 0}},
            }

        def apply(merged):
            applied.append(merged)

        mgr = SyncManager(self.root / "p1", keyring=kr, snapshot_fn=snap, apply_fn=apply)
        self.addCleanup(mgr.close)
        mgr.configure(
            {"mode": "WebDAV / Nextcloud", "webdav_url": dav_url, "webdav_user": "alice",
             "sync_bookmarks": True, "sync_prefs": False, "sync_rules": False, "sync_passwords": False},
            passphrase="frase-super-secreta-123",
            webdav_password="davpass",
        )
        # Verify secrets are NEVER written to sync.json in plaintext
        raw_cfg = mgr.config_path.read_text(encoding="utf-8")
        self.assertNotIn("frase-super-secreta-123", raw_cfg)
        self.assertNotIn("davpass", raw_cfg)
        self.assertEqual(stat.S_IMODE(mgr.config_path.stat().st_mode), 0o600)

        # First sync uploads initial blob; second sync hits simulated HTTP 412 and retries cleanly!
        for _ in range(2):
            res = []
            mgr.sync_now(on_done=lambda s: res.append(("ok", s)), on_error=lambda e: res.append(("err", e)))
            for _w in range(150):
                self.app.processEvents()
                if res:
                    break
                QTest.qWait(15)
            self.assertEqual(res[0][0], "ok", res)
        self.assertEqual(len(applied), 2)
        self.assertIsNotNone(store["data"])
        self.assertNotIn(b"brasa.test", store["data"])

        # Dialog shows status, tests connection, and clears secret fields on close
        dlg = SyncDialog(mgr)
        self.addCleanup(dlg.close)
        dlg.present()
        self.app.processEvents()
        self.assertIn("WebDAV", dlg.status_label.text())
        dlg._test_connection()
        for _ in range(100):
            self.app.processEvents()
            if "confirmada" in dlg.feedback.text():
                break
            QTest.qWait(15)
        self.assertIn("confirmada", dlg.feedback.text())
        dlg.pass_edit.setText("temporaria-123456")
        dlg.close()
        self.assertEqual(dlg.pass_edit.text(), "")


if __name__ == "__main__":
    unittest.main()
