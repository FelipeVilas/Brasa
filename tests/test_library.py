"""Testes da biblioteca em um diretório temporário, sem rede."""

import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import QTimer, Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QMessageBox

from library import Library, LibraryDialog, export_bookmarks_html, parse_bookmarks_html


class LibraryTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name) / "perfil"
        self.library = Library(self.directory)
        self.addCleanup(self.library.close)

    def test_favorites(self):
        first = "https://exemplo.org/uma%20p%C3%A1gina"
        last = "http://localhost:8000/caminho"
        changes = []
        self.library.changed.connect(lambda: changes.append(1))
        self.assertTrue(self.library.toggle(first, "Uma página"))
        self.assertTrue(self.library.contains("https://EXEMPLO.org/uma página"))
        self.assertTrue(self.library.toggle(last, "Local"))
        self.assertEqual(self.library.bookmarks(), [(last, "Local"), (first, "Uma página")])
        self.assertFalse(self.library.toggle(last, "Local"))
        self.assertFalse(self.library.contains(last))
        self.library.remember(first, "Histórico")
        self.library.clear_history()
        self.assertEqual(len(changes), 3)
        # Removing a bookmark by row id keeps the in-memory favorites cache synchronized.
        self.library.toggle(last, "Local")
        self.assertTrue(self.library.contains(last))
        last_id = next(row_id for row_id, url, _, _ in self.library.entries(False) if url == last)
        self.library.remove(last_id, False)
        self.assertFalse(self.library.contains(last))
        self.assertTrue(self.library.contains(first))
        self.library.close()
        reopened = Library(self.directory)
        self.addCleanup(reopened.close)
        self.assertEqual(reopened.bookmarks(), [(first, "Uma página")])
        self.assertEqual(list(reopened.entries(True)), [])

    def test_only_http_without_credentials(self):
        for url in ("about:blank", "file:///tmp/x", "javascript:test()", "https://",
                    "http://@host/", "https://user:password@example.com", "https://x:99999"):
            with self.subTest(url=url):
                self.library.remember(url, "Teste")
                self.assertFalse(self.library.toggle(url, "Teste"))
                self.assertFalse(self.library.contains(url))
        self.assertEqual(self.library.bookmarks(), [])
        self.assertEqual(list(self.library.entries(True)), [])

    def test_visits(self):
        a, b, c = "https://a.example/", "https://b.example/", "https://c.example/"
        for url, title in ((a, "A"), (a, "Título novo"), (b, "B"), (a, "A"), (c, "C")):
            self.library.remember(url, title)
        visits = list(self.library.entries(True))
        self.assertEqual([(url, title) for _, url, title, _ in visits],
                         [(c, "C"), (a, "A"), (b, "B"), (a, "Título novo")])
        self.library.remember(url, "A" * 500)
        self.assertEqual(len(list(self.library.entries(True))[0][2]), 300)
        self.library.toggle(b, "Fav B")
        # Bookmarks appear first, then history ranked by visit count and recency, deduplicated.
        self.assertEqual(self.library.suggestions(),
                         [(b, "Fav B", True), (a, "A", False), (c, "A" * 300, False)])
        self.library.remove(visits[2][0], True)
        self.assertEqual(len(list(self.library.entries(True))), 3)
        self.library.clear_history()
        self.assertEqual(self.library.suggestions(), [(b, "Fav B", True)])

    def test_dialog(self):
        url = "https://exemplo.org"
        self.library.toggle(url, "Página")
        self.library.remember(url, "Página A")
        self.library.remember(url + "/b", "Página B")
        dialog = LibraryDialog(self.library)
        self.addCleanup(dialog.close)
        navigations = []
        dialog.navigate.connect(navigations.append)
        dialog.present()
        self.app.processEvents()
        dialog.search.setText("sem resultado")
        QTest.keyClick(dialog.search, Qt.Key.Key_Return)
        self.assertFalse(navigations)
        self.assertFalse(dialog.remove.isEnabled())
        dialog.search.setText("PÁGINA")
        QTest.keyClick(dialog.search, Qt.Key.Key_Return)
        self.assertEqual(navigations, [url])
        self.assertFalse(dialog.isVisible())
        dialog.present(history=True)
        self.app.processEvents()
        dialog.search.setText("/b")
        dialog.remove.click()
        self.assertEqual([entry[1] for entry in self.library.entries(True)], [url])
        QTimer.singleShot(0, lambda: self.app.activeModalWidget().reject())
        dialog.clear.click()
        self.assertEqual(len(list(self.library.entries(True))), 1)

        def confirm():
            box = self.app.activeModalWidget()
            for button in box.buttons():
                if box.buttonRole(button) == QMessageBox.ButtonRole.DestructiveRole:
                    button.click()
                    return
            box.reject()

        QTimer.singleShot(0, confirm)
        dialog.clear.click()
        self.assertEqual(list(self.library.entries(True)), [])
        dialog.present()
        self.assertEqual(dialog.items.count(), 1)
        opened_new = []
        dialog.openNewTab.connect(opened_new.append)
        rect = dialog.items.visualItemRect(dialog.items.item(0))
        QTest.mouseClick(dialog.items.viewport(), Qt.MouseButton.MiddleButton,
                         Qt.KeyboardModifier.NoModifier, rect.center())
        self.assertEqual(opened_new, [url])
        self.assertFalse(dialog.isVisible())
        dialog.present()
        dialog.remove.click()
        self.assertEqual(self.library.bookmarks(), [])

    def test_zoom_and_bookmarks_html(self):
        # Per-domain zoom normalizes host, clamps range, persists, and cleans up on 1.0 reset.
        self.assertEqual(self.library.zoom_for("exemplo.org"), 1.0)
        self.assertEqual(self.library.set_zoom("EXEMPLO.org.", 1.254), 1.25)
        self.assertEqual(self.library.zoom_for("exemplo.org"), 1.25)
        self.assertEqual(self.library.set_zoom("max.test", 9.0), 5.0)
        self.assertEqual(self.library.set_zoom("min.test", 0.05), 0.25)
        self.library.close()
        reopened = Library(self.directory)
        self.addCleanup(reopened.close)
        self.assertEqual(reopened.zoom_for("exemplo.org"), 1.25)
        self.assertEqual(reopened.zoom_for("max.test"), 5.0)
        self.assertEqual(reopened.zoom_for("min.test"), 0.25)
        self.assertEqual(reopened.set_zoom("exemplo.org", 1.0), 1.0)
        self.assertEqual(reopened.zoom_for("exemplo.org"), 1.0)
        rows = reopened.db.execute("SELECT host FROM zoom WHERE host='exemplo.org'").fetchall()
        self.assertEqual(rows, [])

        # Per-site never-translate opt-out persists across restarts and cleans up on removal.
        self.assertFalse(reopened.never_translate_host("docs.example.org"))
        self.assertTrue(reopened.set_never_translate("DOCS.example.org.", True))
        self.assertTrue(reopened.never_translate_host("docs.example.org"))
        reopened.close()
        reopened = Library(self.directory)
        self.addCleanup(reopened.close)
        self.assertTrue(reopened.never_translate_host("docs.example.org"))
        self.assertTrue(reopened.set_never_translate("docs.example.org", False))
        self.assertFalse(reopened.never_translate_host("docs.example.org"))
        rows = reopened.db.execute("SELECT host FROM never_translate WHERE host='docs.example.org'").fetchall()
        self.assertEqual(rows, [])

        # HTML Netscape parser strips unsafe URLs/credentials and preserves valid bookmarks.
        sample = """<!DOCTYPE NETSCAPE-Bookmark-file-1>
        <DL><p>
            <DT><A HREF="https://a.example/x?k=1&amp;v=2">Site &amp; A</A>
            <DT><A HREF="javascript:alert(1)">XSS</A>
            <DT><A HREF="file:///etc/passwd">Local</A>
            <DT><A HREF="https://user:pass@b.example/">Cred</A>
            <DT><A HREF="http://b.example/p">Site B</A>
            <DT><A HREF="https://a.example/x?k=1&amp;v=2">Duplicado</A>
        </DL><p>"""
        parsed = parse_bookmarks_html(sample)
        self.assertEqual(parsed, [
            ("https://a.example/x?k=1&v=2", "Site & A"),
            ("http://b.example/p", "Site B"),
        ])
        self.assertEqual(reopened.import_bookmarks(parsed), 2)
        self.assertEqual(reopened.import_bookmarks(parsed), 0)
        exported = export_bookmarks_html(reopened.bookmarks())
        self.assertIn("NETSCAPE-Bookmark-file-1", exported)
        self.assertEqual(parse_bookmarks_html(exported), reopened.bookmarks())
        self.assertTrue(reopened.remove_bookmark("http://b.example/p"))
        self.assertFalse(reopened.contains("http://b.example/p"))

        # Dialog export/import buttons toggle by tab and round-trip via QFileDialog.
        dialog = LibraryDialog(reopened)
        self.addCleanup(dialog.close)
        dialog.present(history=False)
        self.assertTrue(dialog.import_btn.isVisible())
        self.assertTrue(dialog.export_btn.isVisible())
        self.assertTrue(dialog.export_btn.isEnabled())
        dialog.present(history=True)
        self.assertFalse(dialog.import_btn.isVisible())
        self.assertFalse(dialog.export_btn.isVisible())
        dialog.present(history=False)
        html_file = self.directory / "favs.html"
        with patch("library.QFileDialog.getSaveFileName", return_value=(str(html_file), "")), \
                patch("library.QMessageBox.information"):
            dialog._export()
        self.assertTrue(html_file.is_file())
        reopened.remove_bookmark("https://a.example/x?k=1&v=2")
        self.assertEqual(reopened.bookmarks(), [])
        with patch("library.QFileDialog.getOpenFileName", return_value=(str(html_file), "")), \
                patch("library.QMessageBox.information"):
            dialog._import()
        self.assertEqual(reopened.bookmarks(), [("https://a.example/x?k=1&v=2", "Site & A")])


if __name__ == "__main__":
    unittest.main()
