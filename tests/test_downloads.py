"""Downloads reais via HTTP local. Simulamos apenas o seletor de arquivos."""

import os
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event, Thread
from time import monotonic
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import QEvent, QUrl
from PySide6.QtTest import QTest
from PySide6.QtWebEngineCore import QWebEnginePage, QWebEngineProfile
from PySide6.QtWidgets import QApplication

from downloads import DownloadManager, State, _safe_name


class FileHandler(BaseHTTPRequestHandler):
    block = b"Brasa" * 8192

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(2 * len(self.block)))
        self.end_headers()
        self.wfile.write(self.block)
        # O teste libera a segunda metade depois de verificar os controles.
        if self.server.resume.wait(10):
            try:
                self.wfile.write(self.block)
            except OSError:
                pass  # A aba privada pode ter cancelado a transferência.

    def log_message(self, *args):
        pass


class DownloadTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "arquivo.bin"
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), FileHandler)
        self.server.resume = Event()
        Thread(target=self.server.serve_forever, args=(0.05,), daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.addCleanup(self.server.resume.set)

        self.manager = DownloadManager(None)
        self.profile = QWebEngineProfile()
        self.profile.setDownloadPath(temp.name)
        self.profile.downloadRequested.connect(self.manager.handle)
        self.page = QWebEnginePage(self.profile)
        self.events = []
        self.manager.activeChanged.connect(self.events.append)
        self.addCleanup(self.close_profile)

    def close_profile(self):
        self.manager.forget_profile(self.profile)
        self.manager.deleteLater()
        self.page.deleteLater()
        self.profile.deleteLater()
        self.app.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def wait_for(self, condition):
        limit = monotonic() + 5
        while not condition():
            self.assertLess(monotonic(), limit, "O download local não respondeu.")
            QTest.qWait(10)

    def start_transfer(self):
        with patch("downloads.QFileDialog") as dialog:
            dialog.return_value.exec.return_value = True
            dialog.return_value.selectedFiles.return_value = [str(self.path)]
            self.page.download(QUrl(f"http://127.0.0.1:{self.server.server_port}/teste.bin"))
            self.wait_for(self.manager.has_active)
        self.assertEqual(self.events, [1])
        return self.manager.rows[0]

    def test_save_pause_and_resume(self):
        row = self.start_transfer()
        row.pause.click()
        self.wait_for(row.request.isPaused)
        row.pause.click()
        self.wait_for(lambda: not row.request.isPaused())
        self.server.resume.set()
        self.wait_for(lambda: not self.manager.has_active())
        self.assertEqual(row.request.state(), State.DownloadCompleted)
        self.assertTrue(row.open_btn.isVisibleTo(row))
        self.assertTrue(row.folder.isVisibleTo(row))
        with patch("downloads.QDesktopServices.openUrl") as open_url:
            row.open_file()
            open_url.assert_called_once_with(QUrl.fromLocalFile(str(self.path)))
        self.assertEqual(self.events, [1, 0])
        self.manager.forget_profile(self.profile)
        self.assertFalse(self.manager.rows)
        self.assertEqual(self.path.read_bytes(), FileHandler.block * 2)

    def test_close_private_tab(self):
        self.start_transfer()
        self.manager.forget_profile(self.profile)
        self.assertFalse(self.manager.rows)
        self.assertFalse(self.manager.has_active())
        self.assertEqual(self.events, [1, 0])
        self.assertFalse(self.path.exists())

    def test_auto_save_unique_names_and_private_prompt(self):
        self.assertEqual(_safe_name("../../.bashrc\x00\u202e.sh"), "bashrc.sh")
        self.assertEqual(_safe_name("..."), "download")
        with TemporaryDirectory() as target:
            notices = []
            self.manager.notice.connect(notices.append)
            self.manager.configure(target, ask=False)
            self.server.resume.set()
            # Normal profile auto-saves without prompting and avoids overwriting existing files.
            normal = QWebEngineProfile("dl-normal")
            normal.downloadRequested.connect(self.manager.handle)
            page = QWebEnginePage(normal)
            self.addCleanup(lambda: (self.manager.forget_profile(normal), page.deleteLater(),
                                     normal.deleteLater(),
                                     self.app.sendPostedEvents(None, QEvent.Type.DeferredDelete)))
            with patch("downloads.QFileDialog") as dialog:
                page.download(QUrl(f"http://127.0.0.1:{self.server.server_port}/teste.bin"))
                self.wait_for(lambda: (Path(target) / "teste.bin").is_file() and not self.manager.has_active())
                page.download(QUrl(f"http://127.0.0.1:{self.server.server_port}/teste.bin"))
                self.wait_for(lambda: (Path(target) / "teste (1).bin").is_file() and not self.manager.has_active())
                dialog.assert_not_called()
            self.assertEqual((Path(target) / "teste.bin").read_bytes(), FileHandler.block * 2)
            self.assertEqual((Path(target) / "teste (1).bin").read_bytes(), FileHandler.block * 2)
            self.assertTrue(any("Download concluído: teste.bin" in n for n in notices))
            # Off-the-record (temporary) profile still prompts explicitly even when ask=False.
            priv_out = Path(target) / "priv.bin"
            with patch("downloads.QFileDialog") as dialog:
                dialog.return_value.exec.return_value = True
                dialog.return_value.selectedFiles.return_value = [str(priv_out)]
                self.page.download(QUrl(f"http://127.0.0.1:{self.server.server_port}/priv.bin"))
                self.wait_for(lambda: priv_out.is_file() and not self.manager.has_active())
                dialog.assert_called_once()

    def test_queued_downloads_not_dropped(self):
        self.server.resume.set()
        second = self.path.with_name("segundo.bin")
        targets = iter([self.path, second])
        triggered_second = False

        def fake_exec():
            nonlocal triggered_second
            if not triggered_second:
                triggered_second = True
                # Second download arrives while the first modal save dialog is still open.
                self.page.download(QUrl(f"http://127.0.0.1:{self.server.server_port}/segundo.bin"))
                self.wait_for(lambda: len(self.manager.queue) == 1)
            return True

        with patch("downloads.QFileDialog") as dialog:
            dialog.return_value.exec.side_effect = fake_exec
            dialog.return_value.selectedFiles.side_effect = lambda: [str(next(targets))]
            self.page.download(QUrl(f"http://127.0.0.1:{self.server.server_port}/primeiro.bin"))
            self.wait_for(lambda: self.path.is_file() and second.is_file() and not self.manager.has_active())
        self.assertEqual(self.path.read_bytes(), FileHandler.block * 2)
        self.assertEqual(second.read_bytes(), FileHandler.block * 2)
        self.assertFalse(self.manager.queue)
