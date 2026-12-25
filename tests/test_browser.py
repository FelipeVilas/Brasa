"""End-to-end tests against a local server with isolated Chromium storage."""
import base64
from http.server import BaseHTTPRequestHandler, HTTPServer, ThreadingHTTPServer
import json
import os
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
from tempfile import TemporaryDirectory
from threading import Thread
from time import monotonic, time
import unittest
from unittest.mock import Mock, patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ.setdefault("QT_QUICK_BACKEND", "software")
os.environ.pop("QTWEBENGINE_DISABLE_SANDBOX", None)
os.environ["QTWEBENGINE_CHROMIUM_FLAGS"] = "--disable-gpu"

from PySide6.QtCore import QEvent, QPoint, QStringListModel, QTimer, QUrl, Qt
from PySide6.QtTest import QTest
from PySide6.QtWebEngineCore import QWebEngineFileSystemAccessRequest, QWebEnginePermission
from PySide6.QtWidgets import QApplication, QDialog, QLineEdit, QMessageBox, QPushButton, QTabBar
from shiboken6 import isValid

from app import forward_args, instance_socket, listen_instance, open_args
os.environ["QTWEBENGINE_CHROMIUM_FLAGS"] = "--disable-gpu"
from browser import Browser, _DevToolsWindow, _InspectorWindow
from pages import FREEZE_GRACE, Page, Setting, State
from preferences import ShortcutEditor, read_options, read_session, write_session


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/auth":
            expected = "Basic " + base64.b64encode(b"alice:secret").decode()
            if self.headers.get("Authorization", "") != expected:
                try:
                    self.send_response(401)
                    self.send_header("WWW-Authenticate", 'Basic realm="Area Restrita"')
                    self.send_header("Content-Length", "12")
                    self.end_headers()
                    self.wfile.write(b"Unauthorized")
                except (BrokenPipeError, ConnectionResetError):
                    pass
                return
            html = '<title>/auth</title><h1>Autorizado</h1><link rel="icon" href="data:,">'
        elif self.path == "/frame":
            html = '<input id="f"><div id="fed" contenteditable="true">f0</div>'
        elif self.path == "/rich":
            html = ('<title>/rich</title><link rel="icon" href="data:,">'
                    '<div id="ed" contenteditable="true" style="width:200px;height:40px">inicial</div>'
                    '<iframe id="fr" src="/frame"></iframe>')
        elif self.path == "/fullscreen":
            html = ('<title>/fullscreen</title><link rel="icon" href="data:,">'
                    '<button style="position:fixed;inset:0" '
                    'onclick="document.documentElement.requestFullscreen()">FS</button>')
        elif self.path == "/receita":
            html = '<title>Receita de pão caseiro</title><h1>Pão</h1><link rel="icon" href="data:,">'
        elif self.path == "/login":
            html = (
                '<title>/login</title><link rel="icon" href="data:,">'
                '<form id="f" method="POST" action="/login-done">'
                '<input id="u" name="username" type="text" autocomplete="username">'
                '<input id="p" name="password" type="password" autocomplete="current-password">'
                '<button id="go" type="submit">Entrar</button>'
                '</form>'
                '<script>window._ev = 0; document.getElementById("p").addEventListener("input", () => window._ev++);</script>'
            )
        elif self.path == "/signup":
            html = (
                '<title>/signup</title><link rel="icon" href="data:,">'
                '<form id="sf">'
                '<input id="su" name="email" type="email">'
                '<input id="sp1" name="newpass" type="password">'
                '<input id="sp2" name="confirmpass" type="password">'
                '</form>'
            )
        elif self.path == "/login-done":
            html = '<title>/login-done</title><h1>Bem-vindo</h1><link rel="icon" href="data:,">'
        elif self.path == "/ads/tracker.js":
            body = b"window.__adLoaded = true;"
            try:
                self.send_response(200)
                self.send_header("Content-Type", "application/javascript")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass
            return
        elif self.path == "/ok.js":
            body = b"window.__okLoaded = true;"
            try:
                self.send_response(200)
                self.send_header("Content-Type", "application/javascript")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass
            return
        elif self.path == "/adpage":
            html = (
                '<!doctype html><html><head><meta charset="utf-8"><title>/adpage</title>'
                '<link rel="icon" href="data:,"></head><body>'
                '<div id="adbox" class="adsbygoogle">Anúncio</div>'
                '<div id="custom-ad" class="banner-promo">Promo</div>'
                '<div id="content">Conteúdo real</div>'
                '<script src="/ads/tracker.js"></script>'
                '<script src="/ok.js"></script>'
                '</body></html>'
            )
        elif self.path == "/english":
            html = (
                '<!doctype html><html lang="en"><head><meta charset="utf-8">'
                '<title>Documentation Guide</title><link rel="icon" href="data:,"></head><body>'
                '<h1 id="h">Welcome to Brasa</h1>'
                '<p id="p">Read <b>this guide</b> for more information about the browser and how you can configure it.</p>'
                '<code id="c">const keepCode = true;</code>'
                '<span id="nt1" translate="no">DoNotTranslate</span>'
                '<span id="nt2" class="notranslate">KeepBrand</span>'
                '</body></html>'
            )
        else:
            html = (f"<title>{self.path}</title><h1>Brasa</h1>"
                    '<link rel="icon" href="data:,">'
                    '<a style="position:absolute;inset:0" target="_blank" href="/popup">Abrir link</a>')
        body = html.encode()
        try:
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        if length:
            self.rfile.read(length)
        try:
            self.send_response(303)
            self.send_header("Location", "/login-done")
            self.send_header("Content-Length", "0")
            self.end_headers()
        except (BrokenPipeError, ConnectionResetError):
            pass

    def log_message(self, *args):
        pass


class BrowserTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.base = f"http://127.0.0.1:{cls.server.server_port}"
        Thread(target=cls.server.serve_forever, args=(.05,), daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        env = patch.dict(os.environ, XDG_DATA_HOME=temp.name, XDG_CACHE_HOME=temp.name + "/cache")
        env.start()
        self.addCleanup(env.stop)
        self.window = Browser(Path(temp.name))
        self.window.show()
        QTest.qWait(35)
        self.addCleanup(self.close_window)

    def close_window(self):
        self.window.close()
        self.window.deleteLater()
        self.app.sendPostedEvents(None, QEvent.DeferredDelete)
        QTest.qWait(40)

    def wait_for(self, condition):
        end = monotonic() + 6
        while not condition():
            self.assertLess(monotonic(), end, "Tempo de espera excedido")
            QTest.qWait(15)

    def load(self, path):
        self.window.navigate(self.base + path)
        self.wait_for(lambda: self.window.current.title == path and not self.window.current.page.isLoading())

    def script(self, js):
        result = []
        self.window.current.page.runJavaScript(js, 0, result.append)
        self.wait_for(lambda: bool(result))
        return result[0]

    def test_navigation(self):
        w = self.window
        self.assertIsNone(w.profiles.normal)
        w.home.search.setText(self.base + "/inicio")
        QTest.keyClick(w.home.search, Qt.Key_Return)
        self.wait_for(lambda: w.current.title == "/inicio" and not w.current.page.isLoading())
        self.assertTrue(w.profiles.normal.persistentStoragePath().startswith(os.environ["XDG_DATA_HOME"]))
        self.assertEqual(w.ui.address.text(), self.base + "/inicio")
        w.back()
        self.assertTrue(w.current.home)
        self.assertTrue(w.ui.forward.isEnabled())
        self.assertFalse(w.ui.back.isEnabled())
        w.forward()
        self.assertFalse(w.current.home)
        w.star()
        self.assertTrue(w.library.contains(self.base + "/inicio"))
        self.load("/dois")
        w.back()
        self.wait_for(lambda: w.current.title == "/inicio" and not w.current.page.isLoading())
        w.forward()
        self.wait_for(lambda: w.current.title == "/dois" and not w.current.page.isLoading())
        w.begin_find()
        w.ui.field.setText("Brasa")
        self.wait_for(lambda: w.ui.matches.text() == "1 / 1")
        w.ui.field.setText("")
        self.assertEqual(w.ui.matches.text(), "")
        w.end_find()
        w.go_home()
        self.assertTrue(w.current.home)
        w.back()
        self.assertEqual(w.current.title, "/dois")
        w.remove(w.current)
        self.assertTrue(w.current.home)
        w.reopen()
        self.wait_for(lambda: w.current.title == "/dois")

    def test_private_isolation_and_expiration(self):
        w = self.window
        normal = w.current
        self.load("/comum")
        self.script("document.cookie='sessao=comum'")
        first = w.temporary()
        self.load("/privada")
        profile = first.page.profile()
        self.assertTrue(profile.isOffTheRecord())
        self.assertEqual(self.script("document.cookie"), "")
        self.script("document.cookie='sessao=privada'")
        self.assertEqual(self.script("document.cookie"), "sessao=privada")
        self.assertFalse(w.ui.star.isEnabled())
        other = w.temporary()
        self.load("/outra")
        self.assertEqual(self.script("document.cookie"), "")
        w.remove(other)
        first.expires = time() - 1
        w.tick()
        self.wait_for(lambda: not isValid(profile))
        self.assertIs(w.current, normal)
        self.assertEqual(self.script("document.cookie"), "sessao=comum")
        self.assertEqual([r[1] for r in w.library.entries(True)], [self.base + "/comum"])
        self.assertFalse(w.closed_tabs)

    def test_private_undo(self):
        w = self.window
        normal_url = self.base + "/comum"
        self.load("/comum")
        tab = w.temporary()
        w.home.search.insert("termo privado")
        w.ui.address.insert("endereço privado")
        w.ui.field.insert("trecho privado")
        w.home.search.undo()
        w.remove(tab)
        for field, expected in (
            (w.home.search, ""),
            (w.ui.address, normal_url),
            (w.ui.field, ""),
        ):
            self.assertFalse(field.isUndoAvailable())
            self.assertFalse(field.isRedoAvailable())
            field.undo()
            self.assertEqual(field.text(), expected)
            field.redo()
            self.assertEqual(field.text(), expected)
        # Loaded private tab switching back to the loaded normal tab must also wipe undo/redo.
        private = w.temporary()
        self.load("/privada")
        w.ui.address.insert("?segredo=1")
        w.begin_find()
        w.ui.field.insert("trecho secreto")
        w.strip.setCurrentIndex(0)
        for field, expected in ((w.ui.address, normal_url), (w.ui.field, "")):
            self.assertFalse(field.isUndoAvailable())
            self.assertFalse(field.isRedoAvailable())
            field.undo()
            self.assertEqual(field.text(), expected)
            field.redo()
            self.assertEqual(field.text(), expected)
        w.remove(private)

    def test_new_window_link_and_tab_shortcuts(self):
        w = self.window
        self.load("/origem")
        view = w.current.view
        QTest.qWait(170)
        QTest.mouseClick(view.focusProxy(), Qt.LeftButton)
        self.wait_for(lambda: w.current.title == "/popup")
        self.assertEqual(w.strip.count(), 2)
        QTest.keyClick(w.current.view.focusProxy(), Qt.Key_L, Qt.ControlModifier)
        self.assertTrue(w.ui.address.hasFocus())
        QTest.keyClick(w.ui.address, Qt.Key_W, Qt.ControlModifier)
        self.assertEqual(w.current.title, "/origem")

    def test_suspension_and_wake(self):
        w = self.window
        tab = w.current
        self.load("/aba")
        w.new_tab()
        self.wait_for(lambda: not tab.page.isVisible())
        with patch.object(QMessageBox, "question", return_value=QMessageBox.Yes):
            w.suspend()
        self.assertTrue(tab.sleeping)
        w.strip.setCurrentIndex(0)
        self.wait_for(lambda: not tab.sleeping and not tab.page.isLoading() and tab.title == "/aba")
        self.assertEqual(self.script("document.querySelector('h1').textContent"), "Brasa")

    def test_automatic_suspension_stages_and_protects_opener(self):
        w = self.window
        tab = w.current

        def menu_labels():
            labels = []

            def capture(menu, _anchor):
                labels.extend(a.text() for a in menu.actions() if not a.isSeparator())
                menu.deleteLater()

            with patch.object(w, "show_menu", side_effect=capture):
                w.memory_menu()
            return labels

        self.load("/rascunho")
        tab.view.setFocus()
        self.script("document.body.innerHTML += '<input id=draft>'; document.getElementById('draft').focus();")
        QTest.qWait(150)
        QTest.keyClicks(tab.view.focusProxy(), "nota")
        self.wait_for(lambda: self.script("document.getElementById('draft').value") == "nota")
        w.new_tab()
        self.wait_for(lambda: not tab.page.isVisible())
        self.wait_for(lambda: tab.page.recommendedState() == State.Frozen)
        self.wait_for(lambda: tab.unsaved is True)
        self.assertEqual(w.candidates(True), [tab])
        # First automatic pass freezes while keeping the page and unsaved input in memory.
        w.suspend(automatic=True)
        self.assertTrue(tab.frozen)
        self.assertFalse(tab.sleeping)
        self.assertIsNotNone(tab.frozen_at)
        self.assertIn("Pausada", w.strip.tabToolTip(0))
        labels = menu_labels()
        self.assertIn("Abas pausadas  ·  1", labels)
        self.assertIn("Abas suspensas  ·  0", labels)
        # Even after FREEZE_GRACE, an unsaved form blocks automatic discard (manual still allowed).
        self.wait_for(lambda: tab.page.recommendedState() == State.Discarded)
        tab.frozen_at -= FREEZE_GRACE + 1
        self.assertEqual(w.candidates(True), [])
        self.assertIn(tab, w.candidates(False))
        w.suspend(automatic=True)
        self.assertTrue(tab.frozen)
        self.assertFalse(tab.sleeping)
        # Waking from Frozen preserves unsaved input and clears frozen_at.
        w.strip.setCurrentIndex(0)
        self.wait_for(lambda: tab.page.lifecycleState() == State.Active)
        self.assertIsNone(tab.frozen_at)
        self.assertEqual(self.script("document.getElementById('draft').value"), "nota")
        # Once the form is clean, automatic discard still waits for FREEZE_GRACE in Frozen.
        self.script("document.getElementById('draft').value = ''")
        w.strip.setCurrentIndex(1)
        self.wait_for(lambda: not tab.page.isVisible())
        self.wait_for(lambda: tab.page.recommendedState() == State.Frozen)
        self.wait_for(lambda: tab.unsaved is False)
        w.suspend(automatic=True)
        self.assertTrue(tab.frozen)
        self.wait_for(lambda: tab.page.recommendedState() == State.Discarded)
        self.assertEqual(w.candidates(True), [])
        w.suspend(automatic=True)
        self.assertTrue(tab.frozen)
        self.assertFalse(tab.sleeping)
        tab.frozen_at -= FREEZE_GRACE + 1
        self.assertEqual(w.candidates(True), [tab])
        w.suspend(automatic=True)
        self.assertTrue(tab.sleeping)
        self.assertFalse(tab.frozen)
        self.assertIsNone(tab.frozen_at)
        self.assertIn("Suspensa", w.strip.tabToolTip(0))
        labels = menu_labels()
        self.assertIn("Abas pausadas  ·  0", labels)
        self.assertIn("Abas suspensas  ·  1", labels)
        # Opener-related tab remains recommended Active and is skipped by automatic suspension.
        w.strip.setCurrentIndex(0)
        self.wait_for(lambda: not tab.sleeping and not tab.page.isLoading() and tab.title == "/rascunho")
        self.script("document.querySelector('a').onclick = e => { e.preventDefault(); window.open('/popup', '_blank'); };")
        QTest.qWait(170)
        QTest.mouseClick(tab.view.focusProxy(), Qt.LeftButton)
        self.wait_for(lambda: w.current.title == "/popup")
        self.wait_for(lambda: not tab.page.isVisible())
        QTest.qWait(200)
        self.assertEqual(tab.page.recommendedState(), State.Active)
        self.assertNotIn(tab, w.candidates(True))
        w.suspend(automatic=True)
        self.assertEqual(tab.page.lifecycleState(), State.Active)

    def test_tab_keys_settings_and_order(self):
        w = self.window
        original = w.current
        QTest.keyClick(w.home.search, Qt.Key_T, Qt.ControlModifier)
        new = w.current
        self.assertIsNot(new, original)
        w.strip.moveTab(1, 0)
        self.assertIs(w.current, new)
        self.assertEqual(w.tabs, [new, original])
        w.save({**w.options, "accent": "Lago", "shortcuts": False, "provider": "Bing"})
        self.assertEqual(read_options(w.path)["accent"], "Lago")
        self.assertFalse(w.home.tiles)
        self.assertIn("Bing", w.home.search.placeholderText())
        # Corrupted or unsafe preferences files are rejected cleanly at the trust boundary.
        for bad in ('[]', '{"filter": "false"}', '{"ask_download": "yes"}', '{"bookmarks_bar": "yes"}',
                    '{"passwords": "yes"}', '{"translate_offer": "yes"}',
                    '{"translate_provider": "Desconhecido"}', '{"translate_lang": "xx"}',
                    '{"translate_url": "http://remote.example.com"}',
                    '{"widevine": "yes"}', '{"widevine_path": "relative/lib.so"}',
                    '{"widevine_path": "/tmp/bad\\"path.so"}',
                    '{"download_dir": "relative/path"}', '{"download_dir": "/tmp/bad\\npath"}',
                    '{"links": [["x", "file:///etc/passwd"]]}',
                    '{"links": [["x", "https://u:p@example.com"]]}'):
            bad_path = w.path.with_name("bad.json")
            bad_path.write_text(bad, encoding="utf-8")
            with self.subTest(bad=bad), self.assertRaises(RuntimeError):
                read_options(bad_path)
        w.save({**w.options, "download_dir": str(w.path.parent), "ask_download": True})
        self.assertEqual(w.downloads.download_dir, str(w.path.parent))
        self.assertTrue(w.downloads.ask_always)
        QTest.keyClick(w.home.search, Qt.Key_W, Qt.ControlModifier)
        self.assertIs(w.current, original)

    def test_unsaved_contenteditable_and_same_origin_iframe(self):
        w = self.window
        tab = w.current
        self.load("/rich")
        tab.view.setFocus()
        self.script("document.getElementById('ed').focus()")
        QTest.qWait(100)
        QTest.keyClicks(tab.view.focusProxy(), "!")
        self.wait_for(lambda: "!" in self.script("document.getElementById('ed').textContent"))
        w.new_tab()
        self.wait_for(lambda: not tab.page.isVisible())
        self.wait_for(lambda: tab.page.recommendedState() == State.Frozen)
        self.wait_for(lambda: tab.unsaved is True)
        w.suspend(automatic=True)
        self.assertTrue(tab.frozen)
        self.wait_for(lambda: tab.page.recommendedState() == State.Discarded)
        tab.frozen_at -= FREEZE_GRACE + 1
        self.assertEqual(w.candidates(True), [])
        # Restoring original contenteditable text allows automatic discard, while iframe input blocks it.
        w.strip.setCurrentIndex(0)
        self.wait_for(lambda: tab.page.lifecycleState() == State.Active)
        self.script("document.getElementById('ed').textContent = 'inicial'")
        self.script("document.getElementById('fr').contentDocument.getElementById('f').focus()")
        QTest.qWait(100)
        QTest.keyClicks(tab.view.focusProxy(), "rascunho")
        self.wait_for(lambda: self.script(
            "document.getElementById('fr').contentDocument.getElementById('f').value") == "rascunho")
        w.strip.setCurrentIndex(1)
        self.wait_for(lambda: not tab.page.isVisible())
        self.wait_for(lambda: tab.page.recommendedState() == State.Frozen)
        self.wait_for(lambda: tab.unsaved is True)
        w.suspend(automatic=True)
        self.wait_for(lambda: tab.page.recommendedState() == State.Discarded)
        tab.frozen_at -= FREEZE_GRACE + 1
        self.assertEqual(w.candidates(True), [])
        # Clearing the iframe input makes automatic discard eligible after FREEZE_GRACE.
        w.strip.setCurrentIndex(0)
        self.wait_for(lambda: tab.page.lifecycleState() == State.Active)
        self.script("document.getElementById('fr').contentDocument.getElementById('f').value = ''")
        w.strip.setCurrentIndex(1)
        self.wait_for(lambda: not tab.page.isVisible())
        self.wait_for(lambda: tab.page.recommendedState() == State.Frozen)
        self.wait_for(lambda: tab.unsaved is False)
        w.suspend(automatic=True)
        self.wait_for(lambda: tab.page.recommendedState() == State.Discarded)
        tab.frozen_at -= FREEZE_GRACE + 1
        w.suspend(automatic=True)
        self.assertTrue(tab.sleeping)

    def test_fullscreen_and_crash_recovery(self):
        w = self.window
        w.fullscreen()
        self.assertTrue(w.isFullScreen())
        w.escape()
        self.assertFalse(w.isFullScreen())
        self.load("/fullscreen")
        tab = w.current
        QTest.qWait(150)
        QTest.mouseClick(tab.view.focusProxy(), Qt.LeftButton)
        self.wait_for(lambda: w.video is tab)
        self.assertTrue(w.ui.isHidden())
        w.escape()
        self.assertIsNone(w.video)
        self.assertFalse(w.ui.isHidden())
        # Simulated renderer crash while in HTML5 fullscreen and mid-load restores chrome and reload button.
        QTest.qWait(100)
        QTest.mouseClick(tab.view.focusProxy(), Qt.LeftButton)
        self.wait_for(lambda: w.video is tab)
        tab.progress = 40
        w.sync_nav()
        w.crashed(tab)
        self.assertIsNone(w.video)
        self.assertFalse(w.ui.isHidden())
        self.assertEqual(tab.progress, 100)
        self.assertIn("Recarregar", w.ui.reload.toolTip())

    def test_tab_actions_and_filter_menu(self):
        w = self.window
        first = w.current
        self.load("/um")
        copy = w.duplicate_tab(first)
        self.wait_for(lambda: copy.title == "/um" and not copy.page.isLoading())
        self.assertFalse(copy.private)
        self.wait_for(lambda: not first.page.isVisible())
        w.suspend_tab(first)
        self.assertTrue(first.sleeping)
        priv = w.temporary()
        self.load("/priv")
        priv_copy = w.duplicate_tab(priv)
        self.wait_for(lambda: priv_copy.title == "/priv" and not priv_copy.page.isLoading())
        self.assertTrue(priv_copy.private)
        self.assertEqual(priv_copy.expires, priv.expires)
        self.assertIsNot(priv_copy.page.profile(), priv.page.profile())
        # Context menu lists expected actions for a background loaded tab.
        seen = []

        def capture(menu, _anchor, _point=None):
            seen.extend(a.text() for a in menu.actions() if not a.isSeparator())
            menu.deleteLater()

        with patch.object(w, "show_menu", side_effect=capture):
            w.tab_menu(w.strip.tabRect(1).center())
        self.assertIn("Duplicar aba", seen)
        self.assertIn("Suspender aba", seen)
        self.assertIn("Fechar outras abas", seen)
        # Filter menu reports blocked count strictly for the active profile.
        w.profiles.filters[w.profiles.normal].blocked = 7
        w.profiles.filters[priv_copy.page.profile()].blocked = 2
        seen.clear()
        with patch.object(w, "show_menu", side_effect=capture):
            w.filter_menu()
        self.assertIn("Bloqueados  ·  2", seen)
        w.close_others(copy)
        self.assertEqual(w.tabs, [copy])
        seen.clear()
        with patch.object(w, "show_menu", side_effect=capture):
            w.filter_menu()
        self.assertIn("Bloqueados  ·  7", seen)

    def test_cli_args_and_desktop_installer(self):
        w = self.window
        open_args(w, [self.base + "/a", self.base + "/b"])
        self.assertEqual(len(w.tabs), 2)
        self.wait_for(lambda: w.tabs[0].title == "/a" and w.tabs[1].title == "/b")
        w.close_others(w.tabs[0])
        open_args(w, ["--temporaria", self.base + "/p"])
        self.assertEqual(len(w.tabs), 1)
        self.assertTrue(w.current.private)
        self.wait_for(lambda: w.current.title == "/p")
        brasa_dir = Path(__file__).resolve().parent.parent
        installer = brasa_dir / "instalar-desktop.sh"
        with TemporaryDirectory() as tmp:
            env = {**os.environ, "XDG_DATA_HOME": tmp}
            res = subprocess.run([str(installer)], env=env, capture_output=True, text=True, check=True)
            desktop = Path(tmp) / "applications" / "brasa.desktop"
            icon_file = Path(tmp) / "icons" / "hicolor" / "scalable" / "apps" / "brasa.svg"
            self.assertTrue(desktop.is_file(), res.stdout)
            self.assertTrue(icon_file.is_file())
            content = desktop.read_text(encoding="utf-8")
            self.assertIn(f"Exec={brasa_dir / 'brasa'} %U", content)
            self.assertIn(f"Exec={brasa_dir / 'brasa'} --temporaria", content)
            self.assertIn("MimeType=x-scheme-handler/http;x-scheme-handler/https;", content)
            self.assertNotIn("text/html", content)
            self.assertNotIn("application/xhtml+xml", content)
            if shutil.which("desktop-file-validate"):
                subprocess.run(["desktop-file-validate", str(desktop)], check=True)
            subprocess.run([str(installer), "--desinstalar"], env=env, capture_output=True, text=True, check=True)
            self.assertFalse(desktop.exists())
            self.assertFalse(icon_file.exists())

    def test_single_instance_ipc(self):
        w = self.window
        first = w.current
        self.load("/base")
        with TemporaryDirectory() as tmp:
            deep = Path(tmp) / ("a" * 55) / ("b" * 55)
            deep.mkdir(parents=True)
            sock_name = instance_socket(deep)
            self.assertLess(len(sock_name.encode()), 100)
            server = listen_instance(sock_name, w)
            self.assertIsNotNone(server)
            self.addCleanup(server.close)

            def send(args):
                result = []
                t = Thread(target=lambda: result.append(forward_args(sock_name, args, attempts=1)))
                t.start()
                self.wait_for(lambda: not t.is_alive())
                return result[0]

            # Valid URLs open in new tabs while invalid local files are rejected without blank tabs.
            self.assertTrue(send(["--", self.base + "/ipc1", "file:///etc/passwd", self.base + "/ipc2"]))
            self.wait_for(lambda: len(w.tabs) == 3 and w.tabs[1].title == "/ipc1" and w.tabs[2].title == "/ipc2")
            self.assertIs(w.tabs[0], first)
            self.assertEqual(first.title, "/base")

            # Forwarded --temporaria opens isolated temporary tabs without touching existing ones.
            self.assertTrue(send(["--temporaria", self.base + "/ipc-priv"]))
            self.wait_for(lambda: len(w.tabs) == 4 and w.tabs[3].title == "/ipc-priv")
            self.assertTrue(w.tabs[3].private)
            self.assertTrue(send(["--temporaria"]))
            self.wait_for(lambda: len(w.tabs) == 5)
            self.assertTrue(w.tabs[4].private and w.tabs[4].home)

            # Empty forwarded invocation focuses without opening extra tabs.
            self.assertTrue(send([]))
            self.assertEqual(len(w.tabs), 5)

            # Malformed and oversized raw IPC payloads are dropped cleanly at the trust boundary.
            full = server.fullServerName()
            for bad in (b"not-json\n", b'{"a":1}\n', b'["x"]' + b"a" * 70000 + b"\n"):
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as raw:
                    raw.settimeout(0.5)
                    raw.connect(full)
                    raw.sendall(bad)
                    QTest.qWait(40)
            self.assertEqual(len(w.tabs), 5)

    def test_https_failure_cert_error_and_tab_url(self):
        w = self.window
        tab = w.current
        # Unreachable HTTPS must not display the valid HTTPS padlock.
        w.navigate("https://127.0.0.1:1/fail")
        self.wait_for(lambda: tab.progress == 100 and tab.load_failed)
        self.assertEqual(w.ui.indicator.toolTip(), "Falha ao carregar com HTTPS")
        # about:blank must never leak into Tab.url or closed_tabs.
        tab.view.load(QUrl("about:blank"))
        self.wait_for(lambda: tab.view.url().toString() == "about:blank")
        self.assertEqual(tab.url, "")
        w.remove(tab)
        self.assertFalse(w.closed_tabs)
        # Self-signed TLS certificate is rejected with user feedback and failed indicator.
        if shutil.which("openssl"):
            with TemporaryDirectory() as tmp:
                cert = Path(tmp) / "c.pem"
                key = Path(tmp) / "k.pem"
                subprocess.run(
                    ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-keyout", str(key),
                     "-out", str(cert), "-days", "1", "-nodes", "-subj", "/CN=localhost"],
                    check=True, capture_output=True,
                )
                tsrv = HTTPServer(("127.0.0.1", 0), Handler)
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                ctx.load_cert_chain(str(cert), str(key))
                tsrv.socket = ctx.wrap_socket(tsrv.socket, server_side=True)
                Thread(target=tsrv.serve_forever, args=(0.05,), daemon=True).start()
                self.addCleanup(tsrv.server_close)
                self.addCleanup(tsrv.shutdown)
                cur = w.current
                w.navigate(f"https://127.0.0.1:{tsrv.server_port}/tls")
                self.wait_for(lambda: cur.load_failed and cur.progress == 100)
                self.assertEqual(w.ui.indicator.toolTip(), "Falha ao carregar com HTTPS")
                self.assertIn("Conexão bloqueada:", w.notice.text())

    def test_hover_mute_page_menu_pdf_and_shortcut_editor(self):
        w = self.window
        tab = w.current
        self.load("/pagina")
        # Hover preview shows link URL and hides on empty signal or tab switch.
        w.hover_link(tab, self.base + "/destino")
        self.assertTrue(w.hover.isVisible())
        self.assertIn("/destino", w.hover.text())
        w.hover_link(tab, "")
        self.assertTrue(w.hover.isHidden())

        # Mute toggle updates audio state, tab tooltip, and context menu label.
        w.toggle_mute(tab)
        self.assertTrue(tab.page.isAudioMuted())
        self.assertIn("Sem som", w.strip.tabToolTip(0))
        labels = []

        def capture_tab_menu(menu, _anchor, _point=None):
            labels.extend(a.text() for a in menu.actions() if not a.isSeparator())
            menu.deleteLater()

        with patch.object(w, "show_menu", side_effect=capture_tab_menu):
            w.tab_menu(w.strip.tabRect(0).center())
        self.assertIn("Reativar som", labels)
        w.toggle_mute(tab)
        self.assertFalse(tab.page.isAudioMuted())
        self.assertNotIn("Sem som", w.strip.tabToolTip(0))

        # Web page context menu removes unsupported actions, fixes typo, and offers temporary link tab.
        captured = []

        def capture_page_menu(menu, _anchor, _point=None):
            captured.append([(a.text(), a) for a in menu.actions() if not a.isSeparator()])
            for text, act in captured[-1]:
                if text == "Abrir link em aba temporária":
                    act.trigger()
            menu.deleteLater()

        QTest.qWait(150)
        with patch.object(w, "show_menu", side_effect=capture_page_menu):
            QTest.mouseClick(tab.view.focusProxy(), Qt.RightButton, Qt.NoModifier, QPoint(50, 50))
            self.wait_for(lambda: bool(captured))
        texts = [t for t, _ in captured[0]]
        self.assertIn("Abrir link em aba temporária", texts)
        self.assertFalse(any("linke" in t for t in texts))
        self.assertNotIn(tab.page.action(Page.WebAction.OpenLinkInNewWindow), [a for _, a in captured[0]])
        self.assertNotIn(tab.page.action(Page.WebAction.ViewSource), [a for _, a in captured[0]])
        self.wait_for(lambda: w.current.private and w.current.title == "/popup")

        # Search selection from a private tab stays isolated in a private tab via open_tab.
        priv = w.current
        with patch.object(w, "open_tab") as open_tab:
            w.search_text("termo & busca", priv)
            self.assertEqual(open_tab.call_args.kwargs["expires"], priv.expires)
            self.assertIn("termo%20%26%20busca", open_tab.call_args.args[0])
        w.remove(priv)

        # Print to PDF exports a real PDF file for the current web tab and signals completion cleanly.
        pdf_done = []
        tab.page.pdfPrintingFinished.connect(lambda p, ok: pdf_done.append((p, ok)))
        with TemporaryDirectory() as tmp:
            pdf = Path(tmp) / "pagina.pdf"
            with patch("browser.QFileDialog") as dialog:
                dialog.return_value.exec.return_value = True
                dialog.return_value.selectedFiles.return_value = [str(pdf)]
                w.print_pdf()
            self.wait_for(lambda: bool(pdf_done))
            self.assertEqual(pdf_done, [(str(pdf), True)])
            self.assertFalse(tab.printing)
            self.assertTrue(pdf.read_bytes().startswith(b"%PDF-"))
            self.assertIn("pagina.pdf", w.notice.text())

        # ShortcutEditor accepts duckduckgo.com URLs and caps fallback host name at 36 chars.
        ed = ShortcutEditor(w)
        ed.url.setText("duckduckgo.com/?q=brasa")
        ed.accept()
        self.assertEqual(ed.link, ["duckduckgo.com", "https://duckduckgo.com/?q=brasa"])
        ed2 = ShortcutEditor(w)
        ed2.url.setText("https://um-subdominio-muito-longo-para-teste-de-limite.example.org/")
        ed2.accept()
        self.assertEqual(len(ed2.link[0]), 36)
        ed.deleteLater()
        ed2.deleteLater()

    def test_lazy_init_async_memory_autocomplete_and_mouse_nav(self):
        w = self.window
        # LibraryDialog starts uninstantiated and is created lazily on first access.
        self.assertIsNone(w._library_dialog)
        dlg = w.library_dialog
        self.assertIs(w._library_dialog, dlg)

        # Async RAM measurement populates the toolbar meter without blocking the UI thread.
        self.wait_for(lambda: "MiB" in w.ui.meter.text() or "GiB" in w.ui.meter.text())

        # Local address-bar suggestions prioritize bookmarks, match title + URL (accent-insensitive,
        # multi-word), and stay disabled in temporary tabs to avoid exposing normal history.
        self.load("/hist-one")
        w.star()
        self.load("/hist-two")
        w.navigate(self.base + "/receita")
        self.wait_for(lambda: w.current.title == "Receita de pão caseiro"
                      and any(u.endswith("/receita") for u, _, _ in w.library.suggestions()))
        w.sync_completer()
        self.assertIsNotNone(w._popup)
        self.assertEqual([u for u, _, _, *_ in w._suggestions],
                         [self.base + "/hist-one", self.base + "/receita", self.base + "/hist-two"])
        priv = w.temporary()
        w.filter_suggestions("pao")
        self.assertFalse(w._popup.isVisible())
        w.remove(priv)

        # Mouse back/forward buttons navigate one step at a time over web views (even with BFCache) and Home.
        QTest.mouseClick(w.current.view.focusProxy(), Qt.BackButton)
        self.wait_for(lambda: w.current.title == "/hist-two")
        QTest.mouseClick(w.current.view.focusProxy(), Qt.BackButton)
        self.wait_for(lambda: w.current.title == "/hist-one")
        QTest.mouseClick(w.current.view.focusProxy(), Qt.BackButton)
        self.assertTrue(w.current.home)
        QTest.mouseClick(w.home.search, Qt.ForwardButton)
        self.assertFalse(w.current.home)
        self.assertEqual(w.current.title, "/hist-one")
        w.go_home()
        self.assertTrue(w.current.home)
        QTest.mouseClick(w, Qt.BackButton)
        self.assertFalse(w.current.home)
        self.assertEqual(w.current.title, "/hist-one")

        # Title + multi-word accent-insensitive matching: Enter without selection searches typed text;
        # Down/Up preview and wrap back to typed text; Esc cancels preview keeping focus; Return or click navigates once.
        calls = []
        with patch.object(w, "navigate", side_effect=calls.append):
            w.ui.address.setFocus()
            w.ui.address.setText("")
            QTest.keyClicks(w.ui.address, "caseiro pao")
            self.wait_for(lambda: w._popup.isVisible())
            self.assertEqual(w._popup_model.rowCount(), 1)
            QTest.keyClick(w.ui.address, Qt.Key_Down)
            self.assertEqual(w.ui.address.text(), self.base + "/receita")
            w.escape()
            self.assertFalse(w._popup.isVisible())
            self.assertEqual(w.ui.address.text(), "caseiro pao")
            self.assertTrue(w.ui.address.hasFocus())
            # Enter with popup visible but no row highlighted submits the typed text as-is.
            w.ui.address.setText("")
            QTest.keyClicks(w.ui.address, "caseiro pao")
            self.wait_for(lambda: w._popup.isVisible())
            QTest.keyClick(w.ui.address, Qt.Key_Return)
            QTest.qWait(30)
            self.assertEqual(calls, ["caseiro pao"])
            calls.clear()
            # Selecting a title-matched row with Down + Return on address bar navigates once.
            w.ui.address.setText("")
            QTest.keyClicks(w.ui.address, "caseiro pao")
            self.wait_for(lambda: w._popup.isVisible())
            QTest.keyClick(w.ui.address, Qt.Key_Down)
            self.assertEqual(w.ui.address.text(), self.base + "/receita")
            QTest.keyClick(w.ui.address, Qt.Key_Up)
            self.assertEqual(w.ui.address.text(), "caseiro pao")
            QTest.keyClick(w.ui.address, Qt.Key_Down)
            QTest.keyClick(w.ui.address, Qt.Key_Return)
            QTest.qWait(30)
            self.assertEqual(calls, [self.base + "/receita"])
            calls.clear()
            # Mouse click on a suggestion row navigates once and hides the overlay.
            w.ui.address.setText("")
            QTest.keyClicks(w.ui.address, "caseiro pao")
            self.wait_for(lambda: w._popup.isVisible())
            rect = w._popup.visualRect(w._popup_model.index(0, 0))
            QTest.mouseClick(w._popup.viewport(), Qt.LeftButton, Qt.NoModifier, rect.center())
            QTest.qWait(30)
            self.assertFalse(w._popup.isVisible())
        self.assertEqual(calls, [self.base + "/receita"])

        # Hard reload action does not fail on loaded web tabs.
        w.reload_or_stop(force=True, bypass_cache=True)
        self.wait_for(lambda: not w.current.page.isLoading() and w.current.title == "/hist-one")

        # Wallpaper cache reuses the same QPixmap while visible and releases it on leaving Home.
        w.go_home()
        bg1 = w.home._wallpaper(640, 400)
        bg2 = w.home._wallpaper(640, 400)
        self.assertIsNotNone(bg1)
        self.assertIs(bg1, bg2)
        tiles_before = list(w.home.tiles)
        w.new_tab()
        self.assertEqual(w.home.tiles, tiles_before)
        w.remove(w.current)
        w.back()
        self.assertFalse(w.current.home)
        self.assertIsNone(w.home._picture)
        self.assertEqual(w.home._wallpaper_cache, (None, None))

        # BFCache and screen capture settings are enabled on profiles (still gated by permission prompt).
        settings = w.profiles.get(False).settings()
        self.assertTrue(settings.testAttribute(Setting.BackForwardCacheEnabled))
        self.assertTrue(settings.testAttribute(Setting.ScreenCaptureEnabled))

        # Private-tab timer runs only while a temporary tab exists; RAM timer adapts to memory limit.
        self.assertFalse(w.timer.isActive())
        self.assertEqual(w.ram_timer.interval(), 8000)
        temp = w.temporary()
        self.assertTrue(w.timer.isActive())
        w.remove(temp)
        self.assertFalse(w.timer.isActive())
        w.save({**w.options, "limit": "1 GiB"})
        self.assertEqual(w.ram_timer.interval(), 4000)

        # Launching with start_home=False skips initial Home setup and handles invalid/valid CLI args.
        with TemporaryDirectory() as td3, patch.dict(
            os.environ, XDG_DATA_HOME=td3, XDG_CACHE_HOME=td3 + "/cache"
        ):
            w3 = Browser(Path(td3), start_home=False)
            try:
                self.assertEqual(w3.strip.count(), 0)
                with patch.object(w3.home, "setup", wraps=w3.home.setup) as spy_home:
                    open_args(w3, [self.base + "/cli1", "file:///etc/passwd", self.base + "/cli2"])
                    self.assertEqual(spy_home.call_count, 0)
                self.assertEqual(len(w3.tabs), 2)
                self.assertIs(w3.current, w3.tabs[1])
                self.wait_for(lambda: w3.tabs[0].title == "/cli1" and w3.tabs[1].title == "/cli2")
            finally:
                w3.close()
                w3.deleteLater()
                self.app.sendPostedEvents(None, QEvent.DeferredDelete)
                QTest.qWait(40)

        with TemporaryDirectory() as td4, patch.dict(
            os.environ, XDG_DATA_HOME=td4, XDG_CACHE_HOME=td4 + "/cache"
        ):
            w4 = Browser(Path(td4), start_home=False)
            try:
                open_args(w4, ["file:///etc/passwd"])
                self.assertEqual(len(w4.tabs), 1)
                self.assertTrue(w4.current.home)
            finally:
                w4.close()
                w4.deleteLater()
                self.app.sendPostedEvents(None, QEvent.DeferredDelete)
                QTest.qWait(40)

    def test_session_restore_permissions_site_data_and_subresource_tls(self):
        w = self.window
        data_dir = w.path.parent
        # Subresource certificate error is rejected without corrupting main-frame HTTPS indicator.
        self.load("/seguro")
        sub_err = Mock()
        sub_err.isMainFrame.return_value = False
        sub_err.description.return_value = "sub"
        w.cert_error(w.current, sub_err)
        sub_err.rejectCertificate.assert_called_once()
        self.assertFalse(w.current.load_failed)

        # Permissions: background tab & unsupported types auto-deny; active tab prompts user.
        bg = w.new_tab(background=True)
        bg_perm = Mock()
        bg_perm.isValid.return_value = True
        bg_perm.permissionType.return_value = QWebEnginePermission.PermissionType.Geolocation
        bg_perm.origin.return_value = QUrl(self.base)
        w.permission_request(bg, bg_perm)
        bg_perm.deny.assert_called_once()
        bg_perm.grant.assert_not_called()
        w.remove(bg)

        unsup = Mock()
        unsup.isValid.return_value = True
        unsup.permissionType.return_value = QWebEnginePermission.PermissionType.LocalFontsAccess
        unsup.origin.return_value = QUrl(self.base)
        w.permission_request(w.current, unsup)
        unsup.deny.assert_called_once()

        def click_role(role):
            box = self.app.activeModalWidget()
            for btn in box.buttons():
                if box.buttonRole(btn) == role:
                    btn.click()
                    return
            box.reject()

        perm = Mock()
        perm.isValid.return_value = True
        perm.permissionType.return_value = QWebEnginePermission.PermissionType.MediaAudioCapture
        perm.origin.return_value = QUrl(self.base)
        QTimer.singleShot(0, lambda: click_role(QMessageBox.ButtonRole.AcceptRole))
        with patch("browser.isValid", return_value=True):
            w.permission_request(w.current, perm)
        perm.grant.assert_called_once()
        perm.deny.assert_not_called()

        # Clear cookies & HTTP cache removes cookies on the normal profile when confirmed.
        self.script("document.cookie='persist=1'")
        self.assertIn("persist=1", self.script("document.cookie"))
        QTimer.singleShot(0, lambda: click_role(QMessageBox.ButtonRole.DestructiveRole))
        w.clear_site_data()
        self.wait_for(lambda: self.script("document.cookie") == "")

        # Session restore saves normal web tabs (never private tabs) via debounced crash-safe writes
        # even before close(), including after tab reorder, and restores lazily.
        w._session_timer.setInterval(40)
        w.new_tab()
        self.load("/segunda")
        priv = w.temporary()
        self.load("/privada-nao-salva")
        w.strip.setCurrentIndex(1)
        self.wait_for(lambda: (data_dir / "sessao.json").is_file() and not w._session_timer.isActive())
        saved, active = read_session(data_dir / "sessao.json")
        self.assertEqual([u for _, u, _ in saved], [self.base + "/seguro", self.base + "/segunda"])
        self.assertEqual(active, 1)
        # Reordering tabs triggers debounced session save automatically.
        w.strip.moveTab(1, 0)
        self.assertTrue(w._session_timer.isActive())
        self.wait_for(lambda: not w._session_timer.isActive())
        saved, active = read_session(data_dir / "sessao.json")
        self.assertEqual([u for _, u, _ in saved], [self.base + "/segunda", self.base + "/seguro"])
        self.assertEqual(active, 0)
        # Restore order before close() check.
        w.strip.moveTab(0, 1)
        w.strip.setCurrentIndex(1)
        w.close()
        self.app.sendPostedEvents(None, QEvent.DeferredDelete)
        QTest.qWait(40)
        saved, active = read_session(data_dir / "sessao.json")
        self.assertEqual([u for _, u, _ in saved], [self.base + "/seguro", self.base + "/segunda"])
        self.assertEqual(active, 1)

        # Invalid entries in sessao.json are ignored at the trust boundary; legacy 2-item format works.
        (data_dir / "sessao.json").write_text(
            '{"active": 99, "tabs": [["bad", "file:///etc/passwd"], '
            '["cred", "https://u:p@example.com"], ["ok", "' + self.base + '/seguro"]]}',
            encoding="utf-8",
        )
        self.assertEqual(read_session(data_dir / "sessao.json"),
                         ([("ok", self.base + "/seguro", False)], 0))
        write_session(data_dir / "sessao.json",
                      [("A", self.base + "/seguro", True), ("B", self.base + "/segunda", False)], 1)
        w2 = Browser(data_dir)
        self.addCleanup(lambda: (w2.close(), w2.deleteLater(),
                                 self.app.sendPostedEvents(None, QEvent.DeferredDelete), QTest.qWait(40)))
        w2.show()
        self.assertTrue(w2.restored)
        self.assertEqual(len(w2.tabs), 2)
        self.assertTrue(w2.tabs[0].pinned)
        self.assertFalse(w2.tabs[1].pinned)
        self.assertIs(w2.current, w2.tabs[1])
        # Inactive restored tab is lazy (zero QWebEngineView allocated) until activated.
        self.assertIsNone(w2.tabs[0].view)
        self.assertTrue(w2.tabs[0].sleeping)
        self.assertEqual(w2.tabs[0].url, self.base + "/seguro")
        self.wait_for(lambda: w2.tabs[1].title == "/segunda" and not w2.tabs[1].page.isLoading())
        w2.strip.setCurrentIndex(0)
        self.assertIsNotNone(w2.tabs[0].view)
        self.wait_for(lambda: w2.tabs[0].title == "/seguro" and not w2.tabs[0].page.isLoading())
        # Disabling restore deletes sessao.json immediately.
        w2.save({**w2.options, "restore": False})
        self.assertFalse((data_dir / "sessao.json").exists())

    def test_compat_pins_zoom_devtools_and_bookmarks_bar(self):
        w = self.window
        # 1. HTTP Basic Auth: cancel aborts cleanly without infinite retries; accept logs in.
        auth_prompts = []

        def cancel_auth():
            dlg = self.app.activeModalWidget()
            if isinstance(dlg, QDialog):
                auth_prompts.append("cancel")
                dlg.reject()

        orig_auth = w.auth_request

        def intercept_cancel(tab, url, auth, proxy=""):
            QTimer.singleShot(0, cancel_auth)
            return orig_auth(tab, url, auth, proxy)

        with patch.object(w, "auth_request", side_effect=intercept_cancel):
            w.navigate(self.base + "/auth")
            self.wait_for(lambda: len(auth_prompts) == 1 and w.current.progress == 100)
            QTest.qWait(120)
        self.assertEqual(len(auth_prompts), 1)

        def accept_auth():
            dlg = self.app.activeModalWidget()
            if isinstance(dlg, QDialog):
                edits = dlg.findChildren(QLineEdit)
                edits[0].setText("alice")
                edits[1].setText("secret")
                dlg.accept()

        def intercept_accept(tab, url, auth, proxy=""):
            QTimer.singleShot(0, accept_auth)
            return orig_auth(tab, url, auth, proxy)

        with patch.object(w, "auth_request", side_effect=intercept_accept):
            w.navigate(self.base + "/auth")
            self.wait_for(lambda: w.current.title == "/auth" and not w.current.page.isLoading())
        self.assertEqual(self.script("document.querySelector('h1').textContent"), "Autorizado")

        # 2. Desktop media picker: background tab cancels; active tab selects chosen screen/window.
        screens = QStringListModel(["Monitor 1"])
        windows = QStringListModel(["Terminal"])
        bg = w.new_tab(background=True)
        bg_req = Mock()
        bg_req.screensModel.return_value = screens
        bg_req.windowsModel.return_value = windows
        w.desktop_media_request(bg, bg_req)
        bg_req.cancel.assert_called_once()
        w.remove(bg)

        media_req = Mock()
        media_req.screensModel.return_value = screens
        media_req.windowsModel.return_value = windows
        QTimer.singleShot(0, lambda: self.app.activeModalWidget().accept())
        with patch("browser.isValid", return_value=True):
            w.desktop_media_request(w.current, media_req)
        media_req.selectScreen.assert_called_once()
        media_req.cancel.assert_not_called()

        # 3. File System Access request: non-HTTP origin auto-rejects; active tab prompts user.
        bad_fsa = Mock()
        bad_fsa.origin.return_value = QUrl("file:///tmp")
        w.fs_access_request(w.current, bad_fsa)
        bad_fsa.reject.assert_called_once()

        fsa = Mock()
        fsa.origin.return_value = QUrl(self.base)
        fsa.filePath.return_value = QUrl.fromLocalFile("/tmp/doc.txt")
        fsa.handleType.return_value = QWebEngineFileSystemAccessRequest.HandleType.File
        fsa.accessFlags.return_value = (
            QWebEngineFileSystemAccessRequest.AccessFlag.Read
            | QWebEngineFileSystemAccessRequest.AccessFlag.Write
        )

        def click_role(role):
            box = self.app.activeModalWidget()
            for btn in box.buttons():
                if box.buttonRole(btn) == role:
                    btn.click()
                    return
            box.reject()

        QTimer.singleShot(0, lambda: click_role(QMessageBox.ButtonRole.AcceptRole))
        with patch("browser.isValid", return_value=True):
            w.fs_access_request(w.current, fsa)
        fsa.accept.assert_called_once()

        # 4. Pinned tabs: compact width, no close button, left partition, protected from Ctrl+W/middle/others/auto-sleep.
        first = w.current
        second = w.open_tab(self.base + "/dois")
        self.wait_for(lambda: second.title == "/dois" and not second.page.isLoading())
        w.toggle_pin(second)
        self.assertTrue(second.pinned)
        self.assertIs(w.tabs[0], second)
        self.assertEqual(w.strip.tabText(0), "")
        self.assertIn("Fixada", w.strip.tabToolTip(0))
        self.assertIsNone(w.strip.tabButton(0, QTabBar.ButtonPosition.RightSide))
        self.assertEqual(w.strip.tabSizeHint(0).width(), 44)
        # Reordering keeps pinned tabs partitioned on the left.
        w.strip.moveTab(0, 1)
        self.assertIs(w.tabs[0], second)
        # Ctrl+W and middle-click do not close pinned tabs; close_others skips pinned tabs.
        w.strip.setCurrentIndex(0)
        w.close_current()
        self.assertIn(second, w.tabs)
        QTest.mouseClick(w.strip, Qt.MouseButton.MiddleButton, Qt.KeyboardModifier.NoModifier,
                         w.strip.tabRect(0).center())
        self.assertIn(second, w.tabs)
        third = w.open_tab(self.base + "/tres")
        self.wait_for(lambda: third.title == "/tres" and not third.page.isLoading())
        # Automatic suspension skips pinned tabs even when hidden.
        self.wait_for(lambda: not second.page.isVisible())
        self.assertFalse(second.can_sleep(automatic=True))
        w.close_others(third)
        self.assertEqual(w.tabs, [second, third])
        # Temporary tabs refuse pinning.
        priv = w.temporary()
        w.toggle_pin(priv)
        self.assertFalse(priv.pinned)
        w.remove(priv)
        # Unpin restores close button and normal width.
        w.toggle_pin(second)
        self.assertFalse(second.pinned)
        self.assertIsNotNone(w.strip.tabButton(w._tab_index(second), QTabBar.ButtonPosition.RightSide))
        self.assertGreater(w.strip.tabSizeHint(w._tab_index(second)).width(), 100)

        # 5. Per-domain zoom: persists per host, syncs same-host normal tabs, isolates private tabs.
        w.strip.setCurrentIndex(w._tab_index(third))
        w.zoom(0.2)
        self.assertAlmostEqual(third.view.zoomFactor(), 1.2, places=2)
        self.assertAlmostEqual(second.view.zoomFactor(), 1.2, places=2)
        self.assertAlmostEqual(w.library.zoom_for("127.0.0.1"), 1.2, places=2)
        localhost_url = f"http://localhost:{self.server.server_port}/local"
        w.navigate(localhost_url)
        self.wait_for(lambda: third.title == "/local" and not third.page.isLoading())
        self.assertAlmostEqual(third.view.zoomFactor(), 1.0, places=2)
        w.navigate(self.base + "/tres")
        self.wait_for(lambda: third.title == "/tres" and not third.page.isLoading())
        self.assertAlmostEqual(third.view.zoomFactor(), 1.2, places=2)
        # Private tab stays isolated at 1.0 and its zoom changes are not persisted.
        priv = w.open_tab(self.base + "/priv-zoom", expires=w._temp_expiry())
        self.wait_for(lambda: priv.title == "/priv-zoom" and not priv.page.isLoading())
        self.assertAlmostEqual(priv.view.zoomFactor(), 1.0, places=2)
        w.zoom(0.3)
        self.assertAlmostEqual(w.library.zoom_for("127.0.0.1"), 1.2, places=2)
        w.remove(priv)
        w.strip.setCurrentIndex(w._tab_index(third))
        w.zoom(0)
        self.assertAlmostEqual(third.view.zoomFactor(), 1.0, places=2)
        self.assertAlmostEqual(w.library.zoom_for("127.0.0.1"), 1.0, places=2)

        # 6. DevTools: context menu offers Inspect, fallback inspector runs JS/console, native path links devToolsPage.
        seen_ctx = []

        def capture_ctx(menu, _anchor, _point=None):
            seen_ctx.extend(a.text() for a in menu.actions() if not a.isSeparator())
            menu.deleteLater()

        QTest.qWait(100)
        with patch.object(w, "show_menu", side_effect=capture_ctx):
            QTest.mouseClick(third.view.focusProxy(), Qt.RightButton, Qt.NoModifier, QPoint(20, 20))
            self.wait_for(lambda: bool(seen_ctx))
        self.assertIn("Inspecionar elemento", seen_ctx)

        with patch("browser._has_devtools_pak", return_value=False):
            w.toggle_devtools()
            self.assertIsInstance(third.devtools, _InspectorWindow)
            self.assertFalse(third.can_sleep(False))
            self.wait_for(lambda: "Brasa" in third.devtools.dom.toPlainText())
            third.devtools.cmd.setText("21 * 2")
            third.devtools._eval()
            self.wait_for(lambda: "< 42" in third.devtools.log.toPlainText())
            third.page.runJavaScript("console.warn('alerta-teste')")
            self.wait_for(lambda: "alerta-teste" in third.devtools.log.toPlainText())
            w.toggle_devtools()
            self.assertIsNone(third.devtools)

        with patch("browser._has_devtools_pak", return_value=True):
            w.open_devtools(third)
            self.assertIsInstance(third.devtools, _DevToolsWindow)
            self.assertIs(third.page.devToolsPage(), third.devtools.page)
            w.toggle_devtools()
            self.assertIsNone(third.devtools)
            self.assertIsNone(third.page.devToolsPage())

        # 7. Bookmarks bar: hidden by default, Ctrl+Shift+B toggles, hides on temporary tabs, syncs changes.
        self.assertFalse(w.ui.bookmarks.isVisible())
        w.star()
        w.toggle_bookmarks_bar()
        self.assertTrue(w.options["bookmarks_bar"])
        self.assertTrue(w.ui.bookmarks.isVisible())
        self.assertEqual(len(w.ui.bookmarks._buttons), 1)
        priv = w.temporary()
        self.assertFalse(w.ui.bookmarks.isVisible())
        w.remove(priv)
        self.assertTrue(w.ui.bookmarks.isVisible())
        w.remove_bookmark(third.url)
        self.assertEqual(len(w.ui.bookmarks._buttons), 0)
        w.toggle_bookmarks_bar()
        self.assertFalse(w.ui.bookmarks.isVisible())

    def test_password_manager_end_to_end(self):
        w = self.window

        class _MemKeyring:
            def __init__(self):
                self.keys = {}

            def available(self):
                return True

            def get(self, pid):
                return self.keys.get(pid)

            def set(self, pid, key):
                self.keys[pid] = bytes(key)
                return True

            def delete(self, pid):
                return self.keys.pop(pid, None) is not None

        w.passwords.keyring = _MemKeyring()
        self.assertIsNone(w._password_dialog)

        # 1. MainWorld isolation + form detection + POST submit survives same-origin redirect.
        self.load("/login")
        self.assertEqual(self.script("typeof window.qt + ':' + typeof window.QWebChannel"), "undefined:undefined")
        self.wait_for(lambda: w.current.has_login_form and w.ui.key.isVisible())
        w.current.view.setFocus()
        self.script("document.getElementById('u').value='alice@brasa.test';"
                    "document.getElementById('p').value='S3nhaInicial!';"
                    "document.getElementById('go').click();")
        self.wait_for(lambda: w.current.title == "/login-done" and not w.current.page.isLoading())
        self.wait_for(lambda: w.ui.passwordbar.isVisible())
        self.assertEqual(w.ui.passwordbar.user_edit.text(), "alice@brasa.test")
        self.assertEqual(w.ui.passwordbar.save_btn.text(), "Salvar")
        w.ui.passwordbar.save_btn.click()
        self.assertFalse(w.ui.passwordbar.isVisible())
        self.assertEqual(w.ui.passwordbar.pass_edit.text(), "")
        self.assertFalse(w.ui.passwordbar.pass_edit.isUndoAvailable())
        self.assertTrue(w.passwords.matches_exact(self.base, "alice@brasa.test", "S3nhaInicial!"))
        self.assertNotIn("S3nhaInicial!", w.passwords.path.read_text(encoding="utf-8"))

        # 2. Autofill popup appears on field focus and fills via native setter + events.
        self.load("/login")
        self.wait_for(lambda: w.ui.key.isVisible() and "1" in w.ui.key.toolTip())
        self.script("document.getElementById('u').focus()")
        self.wait_for(lambda: w._autofill is not None and w._autofill.isVisible())
        rect = w._autofill.visualRect(w._autofill._model.index(0, 0))
        QTest.mouseClick(w._autofill.viewport(), Qt.MouseButton.LeftButton, Qt.KeyboardModifier.NoModifier, rect.center())
        self.wait_for(lambda: self.script("document.getElementById('p').value") == "S3nhaInicial!")
        self.assertEqual(self.script("document.getElementById('u').value"), "alice@brasa.test")
        self.assertGreaterEqual(self.script("window._ev"), 1)

        # Submitting unchanged saved credentials must NOT re-open the Save bar.
        self.script("document.getElementById('go').click()")
        self.wait_for(lambda: w.current.title == "/login-done" and not w.current.page.isLoading())
        QTest.qWait(80)
        self.assertFalse(w.ui.passwordbar.isVisible())

        # 3. Updating password + Ctrl+Shift+L single-account fill + strong password generator.
        self.load("/login")
        self.script("document.getElementById('u').value='alice@brasa.test';"
                    "document.getElementById('p').value='NovaSenha99!';"
                    "document.getElementById('go').click();")
        self.wait_for(lambda: w.current.title == "/login-done" and w.ui.passwordbar.isVisible())
        self.assertEqual(w.ui.passwordbar.save_btn.text(), "Atualizar")
        w.ui.passwordbar.save_btn.click()
        self.assertTrue(w.passwords.matches_exact(self.base, "alice@brasa.test", "NovaSenha99!"))

        self.load("/login")
        w.trigger_autofill()
        self.wait_for(lambda: self.script("document.getElementById('p').value") == "NovaSenha99!")

        self.load("/signup")
        self.script("document.getElementById('sp1').focus()")
        QTest.qWait(50)
        w._fill_generated()
        self.wait_for(lambda: len(self.script("document.getElementById('sp1').value")) == 20)
        self.assertEqual(self.script("document.getElementById('sp1').value"),
                         self.script("document.getElementById('sp2').value"))

        # 4. Strict origin isolation: localhost does NOT get 127.0.0.1's credentials.
        localhost = f"http://localhost:{self.server.server_port}"
        w.navigate(localhost + "/login")
        self.wait_for(lambda: w.current.title == "/login" and not w.current.page.isLoading())
        self.script("document.getElementById('u').focus()")
        QTest.qWait(80)
        self.assertFalse(w._autofill.isVisible())
        # Clicking "Nunca" blocks future save prompts for localhost.
        self.script("document.getElementById('u').value='local';"
                    "document.getElementById('p').value='abc12345';"
                    "document.getElementById('go').click();")
        self.wait_for(lambda: w.current.title == "/login-done" and w.ui.passwordbar.isVisible())
        w.ui.passwordbar.never_btn.click()
        self.assertTrue(w.passwords.is_never(localhost))

        # 5. Temporary tabs stay completely isolated (no webChannel, no key icon, no autofill/save).
        priv = w.open_tab(self.base + "/login", expires=w._temp_expiry())
        self.wait_for(lambda: priv.title == "/login" and not priv.page.isLoading())
        self.assertIsNone(priv.channel)
        self.assertFalse(w.ui.key.isVisible())
        self.script("document.getElementById('u').value='priv';"
                    "document.getElementById('p').value='segredo';"
                    "document.getElementById('go').click();")
        self.wait_for(lambda: priv.title == "/login-done" and not priv.page.isLoading())
        QTest.qWait(60)
        self.assertFalse(w.ui.passwordbar.isVisible())
        w.remove(priv)

        # 6. HTTP Basic Auth prefills saved credential for matching secure origin.
        w.passwords.save_credential(self.base, "alice", "secret")
        w.passwords.delete_credential(w.passwords.has_username(self.base, "alice@brasa.test")["id"])
        orig_auth = w.auth_request
        seen_prefill = []

        def accept_prefilled():
            dlg = self.app.activeModalWidget()
            if isinstance(dlg, QDialog):
                edits = dlg.findChildren(QLineEdit)
                seen_prefill.append((edits[0].text(), edits[1].text()))
                dlg.accept()

        def intercept_auth(tab, url, auth, proxy=""):
            QTimer.singleShot(0, accept_prefilled)
            return orig_auth(tab, url, auth, proxy)

        with patch.object(w, "auth_request", side_effect=intercept_auth):
            w.navigate(self.base + "/auth")
            self.wait_for(lambda: w.current.title == "/auth" and not w.current.page.isLoading())
        self.assertEqual(seen_prefill, [("alice", "secret")])
        self.assertEqual(self.script("document.querySelector('h1').textContent"), "Autorizado")

    def test_integrated_translation_end_to_end(self):
        w = self.window
        requests_log = []

        class _LT(BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                payload = json.loads(self.rfile.read(length).decode("utf-8"))
                requests_log.append(payload)
                tgt = payload["target"]
                q = payload["q"]

                def xlate(s):
                    if s == "Welcome to Brasa":
                        # Include an XSS-like payload to prove nodeValue never parses HTML.
                        return f"[{tgt}] <img src=x onerror=window.__xss=1> Bem-vindo"
                    return f"[{tgt}] {s}"

                out = [xlate(s) for s in q] if isinstance(q, list) else xlate(q)
                body = json.dumps({
                    "translatedText": out,
                    "detectedLanguage": {"language": "en", "confidence": 99},
                }).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        lt_server = ThreadingHTTPServer(("127.0.0.1", 0), _LT)
        lt_url = f"http://127.0.0.1:{lt_server.server_port}"
        Thread(target=lt_server.serve_forever, args=(0.02,), daemon=True).start()
        self.addCleanup(lambda: (lt_server.shutdown(), lt_server.server_close()))

        w.save({**w.options, "translate_provider": "LibreTranslate", "translate_url": lt_url,
                "translate_lang": "pt", "translate_offer": True})

        # 1. Local detection offers TranslateBar automatically with ZERO network calls sent yet.
        w.navigate(self.base + "/english")
        self.wait_for(lambda: w.current.title == "Documentation Guide" and not w.current.page.isLoading())
        self.wait_for(lambda: w.current.page_lang == "en" and w.ui.translatebar.isVisible())
        self.assertTrue(w.ui.translate.isVisible())
        self.assertIn("Inglês", w.ui.translatebar.status.text())
        self.assertEqual(requests_log, [])

        # 2. Clicking "Traduzir" translates DOM safely, preserves inline spacing & skips code/notranslate.
        w.ui.translatebar.action_btn.click()
        self.wait_for(lambda: w.current.translated_to == "pt")
        self.assertEqual(self.script("document.getElementById('h').textContent"),
                         "[pt] <img src=x onerror=window.__xss=1> Bem-vindo")
        self.assertEqual(self.script("typeof window.__xss"), "undefined")
        self.assertEqual(self.script("typeof window.__brasaTrans"), "undefined")
        self.assertEqual(self.script("document.getElementById('p').textContent"),
                         "[pt] Read [pt] this guide [pt] for more information about the browser and how you can configure it.")
        self.assertEqual(self.script("document.getElementById('c').textContent"), "const keepCode = true;")
        self.assertEqual(self.script("document.getElementById('nt1').textContent"), "DoNotTranslate")
        self.assertEqual(self.script("document.getElementById('nt2').textContent"), "KeepBrand")
        self.assertEqual(self.script("document.title"), "[pt] Documentation Guide")
        self.assertEqual(w.ui.translatebar.action_btn.text(), "Mostrar original")

        # 3. Switching target language re-translates from ORIGINAL English (never double-translated).
        es_idx = w.ui.translatebar.lang_box.findData("es")
        w.ui.translatebar.lang_box.setCurrentIndex(es_idx)
        self.wait_for(lambda: w.current.translated_to == "es")
        self.assertEqual(self.script("document.title"), "[es] Documentation Guide")
        self.assertNotIn("[pt]", self.script("document.getElementById('p').textContent"))

        # 4. "Mostrar original" restores exact original text with ZERO extra HTTP calls.
        calls_before = len(requests_log)
        w.ui.translatebar.action_btn.click()
        self.wait_for(lambda: w.current.translated_to == "" and self.script("document.title") == "Documentation Guide")
        self.assertEqual(self.script("document.getElementById('h').textContent"), "Welcome to Brasa")
        self.assertEqual(len(requests_log), calls_before)

        # 5. "Nunca neste site" suppresses future auto-offers and is reversible from the bar.
        w.ui.translatebar.never_btn.click()
        self.assertFalse(w.ui.translatebar.isVisible())
        self.assertTrue(w.library.never_translate_host("127.0.0.1"))
        w.navigate(self.base + "/english")
        self.wait_for(lambda: w.current.title == "Documentation Guide" and not w.current.page.isLoading())
        self.wait_for(lambda: w.current.page_lang == "en")
        QTest.qWait(80)
        self.assertFalse(w.ui.translatebar.isVisible())
        w.toggle_translate_bar()
        self.assertTrue(w.ui.translatebar.isVisible())
        self.assertEqual(w.ui.translatebar.never_btn.text(), "Voltar a oferecer aqui")
        w.ui.translatebar.never_btn.click()
        self.assertFalse(w.library.never_translate_host("127.0.0.1"))

        # 6. Context menu offers page translation, and selection card translates multi-line text.
        ctx_labels = []

        def capture_ctx(menu, _anchor, _point=None):
            ctx_labels.extend(a.text() for a in menu.actions() if not a.isSeparator())
            menu.deleteLater()

        QTest.qWait(80)
        with patch.object(w, "show_menu", side_effect=capture_ctx):
            QTest.mouseClick(w.current.view.focusProxy(), Qt.RightButton, Qt.NoModifier, QPoint(20, 20))
            self.wait_for(lambda: bool(ctx_labels))
        self.assertIn("Traduzir página para Português", ctx_labels)

        w.translate_selection("Hello world\nSecond line")
        self.wait_for(lambda: w._selection_card is not None and w._selection_card.isVisible()
                      and "[pt]" in w._selection_card.output.toPlainText())
        self.assertEqual(w._selection_card.output.toPlainText(), "[pt] Hello world\nSecond line")
        w._selection_card.copy_btn.click()
        self.assertEqual(self.app.clipboard().text(), "[pt] Hello world\nSecond line")
        w.escape()
        self.assertFalse(w._selection_card.isVisible())

        # 7. Temporary tab never auto-offers translation and hides "Nunca neste site".
        priv = w.open_tab(self.base + "/english", expires=w._temp_expiry())
        self.wait_for(lambda: priv.title == "Documentation Guide" and not priv.page.isLoading())
        QTest.qWait(100)
        self.assertFalse(w.ui.translatebar.isVisible())
        w.toggle_translate_bar(priv)
        self.assertTrue(w.ui.translatebar.isVisible())
        self.assertFalse(w.ui.translatebar.never_btn.isVisible())
        self.assertIn("sem cookies", w.ui.translatebar.hint.text())
        w.remove(priv)

        # 8. Disabling translation hides UI button and bar completely.
        w.save({**w.options, "translate_provider": "Desativado"})
        self.assertFalse(w.ui.translate.isVisible())
        self.assertFalse(w.ui.translatebar.isVisible())

    def test_adblock_ublock_end_to_end(self):
        w = self.window
        # Add custom ABP/uBlock network + cosmetic rules
        w.adblock.set_custom_rules("/ads/tracker.js$script\n127.0.0.1##.banner-promo\n")
        w.navigate(self.base + "/adpage")
        self.wait_for(lambda: w.current.title == "/adpage" and not w.current.page.isLoading())
        self.wait_for(lambda: self.script("getComputedStyle(document.getElementById('custom-ad')).display") == "none")

        # Network rule blocked tracker.js while allowing ok.js; cosmetic rules hid both builtin & custom ad divs
        self.assertEqual(self.script("Boolean(window.__adLoaded)"), False)
        self.assertEqual(self.script("Boolean(window.__okLoaded)"), True)
        self.assertEqual(self.script("getComputedStyle(document.getElementById('adbox')).display"), "none")
        self.assertEqual(self.script("getComputedStyle(document.getElementById('custom-ad')).display"), "none")
        self.assertEqual(self.script("getComputedStyle(document.getElementById('content')).display"), "block")
        self.assertGreaterEqual(w.blocked_count(), 1)
        logs = w._current_blocked_logs()
        self.assertTrue(any("/ads/tracker.js" in entry[2] for entry in logs))

        # Pausing blocker on this site removes cosmetic CSS immediately and lets tracker.js load after reload
        w.toggle_site_adblock()
        self.wait_for(lambda: self.script("getComputedStyle(document.getElementById('custom-ad')).display") == "block")
        self.assertEqual(self.script("getComputedStyle(document.getElementById('adbox')).display"), "block")
        self.assertIn("pausado", w.ui.shield.toolTip().lower())
        reloaded = []
        w.current.page.loadFinished.connect(reloaded.append)
        w.reload_or_stop(True, True)
        self.wait_for(lambda: bool(reloaded) and self.script("Boolean(window.__adLoaded)") is True)

        # Resume blocker on this site -> cosmetic hides again and tracker.js is blocked again
        w.toggle_site_adblock()
        self.wait_for(lambda: self.script("getComputedStyle(document.getElementById('custom-ad')).display") == "none")
        reloaded.clear()
        w.reload_or_stop(True, True)
        self.wait_for(lambda: bool(reloaded) and self.script("Boolean(window.__okLoaded)") is True)
        self.assertEqual(self.script("Boolean(window.__adLoaded)"), False)
        w.current.page.loadFinished.disconnect(reloaded.append)

        # Temporary tab session-only pause does NOT pollute normal allowlist or normal blocked logs
        priv = w.open_tab(self.base + "/adpage", expires=w._temp_expiry())
        self.wait_for(lambda: priv.title == "/adpage" and not priv.page.isLoading())
        self.wait_for(lambda: self.script("getComputedStyle(document.getElementById('custom-ad')).display") == "none")
        self.assertGreaterEqual(w.blocked_count(), 1)
        w.toggle_site_adblock(priv)
        self.wait_for(lambda: self.script("getComputedStyle(document.getElementById('custom-ad')).display") == "block")
        self.assertNotIn("127.0.0.1", w.adblock.allowlist)
        w.remove(priv)

    def test_cloud_sync_end_to_end(self):
        # Two isolated Browser profiles syncing bookmarks, prefs, zoom, never_translate, adblock & passwords E2EE
        tmp_sync = TemporaryDirectory()
        self.addCleanup(tmp_sync.cleanup)
        cloud_dir = Path(tmp_sync.name) / "cloud-sync"
        p2_dir = Path(tmp_sync.name) / "profile-2"
        p2_dir.mkdir(mode=0o700)
        phrase = "brasa-sync-e2ee-teste-2026"

        w1 = self.window

        class _NoKeyring:
            def available(self): return False
            def get(self, *a): return None
            def set(self, *a): return False
            def delete(self, *a): return False

        w1.sync_manager.keyring = _NoKeyring()
        w1.passwords.keyring = _NoKeyring()
        # Populate Device 1 with bookmarks, prefs, zoom, never_translate, adblock rules, and a password
        w1.library.toggle(self.base + "/um", "Página Um")
        w1.library.set_zoom("exemplo.org", 1.3)
        w1.library.set_never_translate("en.exemplo.org", True)
        w1.adblock.toggle_allowlist("confiavel.org")
        w1.adblock.set_custom_rules("||ad-sync.example^\n")
        w1.save({**w1.options, "accent": "Menta", "bookmarks_bar": True})
        w1.passwords.create_master("mestra-dev1-123")
        w1.passwords.save_credential("https://app.exemplo.org", "alice", "S3nhaSync!")

        w1.sync_manager.configure(
            {"mode": "Pasta sincronizada", "folder": str(cloud_dir),
             "sync_bookmarks": True, "sync_prefs": True, "sync_rules": True,
             "sync_passwords": True, "auto_sync": False},
            passphrase=phrase, save_to_keyring=False,
        )
        done1 = []
        w1.sync_manager.sync_now(on_done=done1.append, on_error=lambda e: done1.append("ERR:" + e))
        self.wait_for(lambda: bool(done1))
        self.assertFalse(done1[0].startswith("ERR:"), done1)

        enc_file = cloud_dir / "brasa-sync.enc"
        self.assertTrue(enc_file.is_file())
        raw_enc = enc_file.read_bytes()
        for secret in (b"S3nhaSync!", b"app.exemplo.org", b"confiavel.org", b"ad-sync.example"):
            self.assertNotIn(secret, raw_enc)

        # Open Device 2 with its own independent profile and sync from the same encrypted cloud folder
        w2 = Browser(p2_dir)
        self.addCleanup(w2.close)
        w2.sync_manager.keyring = _NoKeyring()
        w2.passwords.keyring = _NoKeyring()
        w2.passwords.create_master("mestra-dev2-456")
        w2.sync_manager.configure(
            {"mode": "Pasta sincronizada", "folder": str(cloud_dir),
             "sync_bookmarks": True, "sync_prefs": True, "sync_rules": True,
             "sync_passwords": True, "auto_sync": False},
            passphrase=phrase, save_to_keyring=False,
        )
        done2 = []
        w2.sync_manager.sync_now(on_done=done2.append, on_error=lambda e: done2.append("ERR:" + e))
        self.wait_for(lambda: bool(done2))
        self.assertFalse(done2[0].startswith("ERR:"), done2)

        # Verify everything synced cleanly to Device 2
        self.assertTrue(w2.library.contains(self.base + "/um"))
        self.assertEqual(w2.options["accent"], "Menta")
        self.assertTrue(w2.options["bookmarks_bar"])
        self.assertAlmostEqual(w2.library.zoom_for("exemplo.org"), 1.3)
        self.assertTrue(w2.library.never_translate_host("en.exemplo.org"))
        self.assertIn("confiavel.org", w2.adblock.allowlist)
        self.assertEqual(w2.adblock.custom_rules, "||ad-sync.example^\n")
        creds = w2.passwords.for_origin("https://app.exemplo.org")
        self.assertEqual(len(creds), 1)
        self.assertEqual((creds[0]["username"], creds[0]["password"]), ("alice", "S3nhaSync!"))

        # Device 2 removes the bookmark and adds a new one -> syncs back to Device 1!
        w2.library.remove_bookmark(self.base + "/um")
        w2.library.toggle(self.base + "/dois", "Página Dois")
        done2.clear()
        w2.sync_manager.sync_now(on_done=done2.append, on_error=lambda e: done2.append("ERR:" + e))
        self.wait_for(lambda: bool(done2))
        self.assertFalse(done2[0].startswith("ERR:"), done2)

        done1.clear()
        w1.sync_manager.sync_now(on_done=done1.append, on_error=lambda e: done1.append("ERR:" + e))
        self.wait_for(lambda: bool(done1))
        self.assertFalse(done1[0].startswith("ERR:"), done1)
        self.assertFalse(w1.library.contains(self.base + "/um"))
        self.assertTrue(w1.library.contains(self.base + "/dois"))

    def test_extensions_end_to_end(self):
        import io
        import struct
        import zipfile
        w = self.window
        self.assertFalse(w.ui.extensions.isVisible())

        # Build a real MV3 extension packaged as CRX3 (content script + popup + options)
        with TemporaryDirectory() as ext_tmp:
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("manifest.json", json.dumps({
                    "manifest_version": 3,
                    "name": "Brasa E2E Ext",
                    "version": "1.0.5",
                    "description": "Extensão de teste E2E",
                    "action": {"default_popup": "popup.html"},
                    "options_ui": {"page": "options.html"},
                    "content_scripts": [{
                        "matches": ["http://127.0.0.1/*"],
                        "js": ["content.js"],
                        "run_at": "document_end",
                    }],
                }))
                zf.writestr("content.js", "document.documentElement.dataset.brasaExt = 'ativo';")
                zf.writestr("popup.html", "<!doctype html><html><body><p id='pop'>POPUP_E2E</p></body></html>")
                zf.writestr("options.html", "<!doctype html><html><body><p id='opt'>OPTIONS_E2E</p></body></html>")
            hdr = b"\x0a\x02hi"
            crx_path = Path(ext_tmp) / "brasa-e2e.crx"
            crx_path.write_bytes(b"Cr24" + struct.pack("<II", 3, len(hdr)) + hdr + buf.getvalue())

            w._ensure_normal_profile()
            installed_notices = []
            w.extensions.notice.connect(installed_notices.append)
            w.extensions.install_package(crx_path)
            self.wait_for(lambda: any("Extensão instalada" in n for n in installed_notices))

            items = w.extensions.list_extensions()
            self.assertEqual(len(items), 1)
            meta = items[0]
            self.assertEqual(meta.name, "Brasa E2E Ext")
            self.assertEqual(meta.version, "1.0.5")
            self.assertTrue(meta.enabled)
            self.assertTrue(meta.popup_url.startswith(f"chrome-extension://{meta.ext_id}/"))
            self.assertTrue(meta.options_url.startswith(f"chrome-extension://{meta.ext_id}/"))
            self.assertTrue(w.ui.extensions.isVisible())

            # Content script runs in normal tab
            self.load("/ext-normal")
            self.wait_for(lambda: self.script("document.documentElement.dataset.brasaExt || ''") == "ativo")

            # Temporary tab stays completely isolated (no content script, toolbar button hidden)
            temp = w.open_tab(self.base + "/ext-temp", expires=time() + 300)
            self.wait_for(lambda: not temp.page.isLoading() and temp.title == "/ext-temp")
            QTest.qWait(150)
            self.assertEqual(self.script("document.documentElement.dataset.brasaExt || ''"), "")
            self.assertFalse(w.ui.extensions.isVisible())
            w.remove(temp)
            self.assertTrue(w.ui.extensions.isVisible())

            # Open Wayland-native ExtensionPopup and verify rendered chrome-extension:// HTML
            w.open_extension_popup(meta.ext_id)
            self.assertIsNotNone(w._extension_popup)
            self.assertTrue(w._extension_popup.isVisible())
            pop_text = []
            def poll_pop():
                if w._extension_popup and w._extension_popup._view:
                    w._extension_popup._view.page().runJavaScript(
                        "document.getElementById('pop') ? document.getElementById('pop').textContent : ''",
                        lambda v: v and pop_text.append(v),
                    )
                return bool(pop_text)
            self.wait_for(poll_pop)
            self.assertEqual(pop_text[0], "POPUP_E2E")
            w.escape()
            self.assertFalse(w._extension_popup.isVisible())

            # Open ExtensionOptionsDialog and verify rendered options page
            w.open_extension_options(meta.ext_id)
            self.assertEqual(len(w._extension_options), 1)
            opt_dlg = w._extension_options[0]
            opt_text = []
            def poll_opt():
                if isValid(opt_dlg) and isValid(opt_dlg.view):
                    opt_dlg.view.page().runJavaScript(
                        "document.getElementById('opt') ? document.getElementById('opt').textContent : ''",
                        lambda v: v and opt_text.append(v),
                    )
                return bool(opt_text)
            self.wait_for(poll_opt)
            self.assertEqual(opt_text[0], "OPTIONS_E2E")

            # Disable extension -> auto-closes options dialog, persists state, stops content script
            self.assertTrue(w.extensions.set_enabled(meta.ext_id, False))
            self.wait_for(lambda: not w._extension_options)
            state_json = json.loads((w.path.parent / "extensoes.json").read_text(encoding="utf-8"))
            self.assertFalse(state_json["enabled"][meta.ext_id])
            self.load("/ext-disabled")
            QTest.qWait(150)
            self.assertEqual(self.script("document.documentElement.dataset.brasaExt || ''"), "")

            # Open ExtensionsDialog and uninstall cleanly
            w.extensions_dialog.present()
            self.assertTrue(w.extensions_dialog.isVisible())
            removed_notices = []
            w.extensions.notice.connect(removed_notices.append)
            self.assertTrue(w.extensions.uninstall(meta.ext_id))
            self.wait_for(lambda: any("removida" in n for n in removed_notices))
            self.assertEqual(w.extensions.list_extensions(), [])
            self.assertFalse(w.ui.extensions.isVisible())
            w.extensions_dialog.close()

    def test_widevine_dialog_and_probe(self):
        import struct
        import widevine
        w = self.window
        arch = widevine.host_arch_info()
        self.assertIsNotNone(arch)
        plat, machine = arch[1], arch[2]

        # Place a synthetic valid ELF64 libwidevinecdm.so inside profile's managed widevine dir
        wv_dir = w.path.parent / "widevine" / "4.10.3050.0"
        so = wv_dir / "_platform_specific" / plat / "libwidevinecdm.so"
        so.parent.mkdir(parents=True)
        hdr = bytearray(64)
        hdr[0:4] = b"\x7fELF"
        hdr[4], hdr[5], hdr[6] = 2, 1, 1
        struct.pack_into("<HH", hdr, 16, 3, machine)
        so.write_bytes(bytes(hdr) + b"\x00" * 128)
        (wv_dir / "manifest.json").write_text('{"version": "4.10.3050.0"}', encoding="utf-8")

        dlg = w.widevine_dialog
        dlg.present()
        self.assertTrue(dlg.isVisible())
        self.assertFalse(dlg.enabled_check.isChecked())
        dlg.enabled_check.setChecked(True)
        idx = dlg.source_combo.findData(str(so.resolve()))
        self.assertGreaterEqual(idx, 0)
        dlg.source_combo.setCurrentIndex(idx)
        dlg._save()
        self.assertTrue(w.options["widevine"])
        self.assertEqual(w.options["widevine_path"], str(so.resolve()))
        self.assertTrue(read_options(w.path)["widevine"])

        # Run built-in EME/Codec diagnostic probe
        dlg.present()
        dlg.run_probe()
        self.wait_for(lambda: "Codecs HTML5:" in dlg.probe_out.toPlainText())
        out = dlg.probe_out.toPlainText()
        self.assertIn("Widevine (com.widevine.alpha):", out)
        self.assertIn("ClearKey EME: OK", out)
        dlg.close()
