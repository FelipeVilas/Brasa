"""Favoritos e histórico do perfil normal, armazenados no computador."""

import sqlite3
import time
from datetime import datetime
from html import escape
from html.parser import HTMLParser
from pathlib import Path

from PySide6.QtCore import QEvent, QIODevice, QObject, QSaveFile, QSize, QStandardPaths, Qt, QUrl, Signal
from PySide6.QtGui import QKeySequence, QPalette, QShortcut
from PySide6.QtWidgets import (
    QApplication, QDialog, QFileDialog, QHBoxLayout, QLabel, QLineEdit, QListWidget, QListWidgetItem,
    QMenu, QMessageBox, QPushButton, QStackedWidget, QStyle, QStyledItemDelegate,
    QTabBar, QVBoxLayout,
)

from design import icon

_MAX_IMPORT_BYTES = 5 * 1024 * 1024
_MAX_IMPORT_ITEMS = 5000


def _web_url(text: str) -> str:
    url = QUrl(text)
    if (not url.isValid() or url.scheme() not in ("http", "https")
            or not url.host() or "@" in url.authority()):
        return ""
    return url.toString(QUrl.ComponentFormattingOption.FullyEncoded)


class _BookmarkParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self._href = ""
        self._buf = []
        self._seen = set()
        self.items = []

    def handle_starttag(self, tag, attrs):
        if tag.lower() != "a":
            return
        self._href = ""
        self._buf = []
        if len(self.items) >= _MAX_IMPORT_ITEMS:
            return
        href = dict(attrs).get("href") or ""
        url = _web_url(href)
        if url and url not in self._seen:
            self._href = url

    def handle_data(self, data):
        if self._href:
            self._buf.append(data)

    def handle_endtag(self, tag):
        if tag.lower() == "a" and self._href:
            title = " ".join("".join(self._buf).split())[:300] or QUrl(self._href).host()
            self._seen.add(self._href)
            self.items.append((self._href, title))
            self._href = ""
            self._buf = []


def parse_bookmarks_html(raw: str) -> list[tuple[str, str]]:
    """Extrai favoritos HTTP(S) válidos de um arquivo HTML Netscape."""
    parser = _BookmarkParser()
    parser.feed(raw)
    parser.close()
    return parser.items


def export_bookmarks_html(bookmarks: list[tuple[str, str]]) -> str:
    """Exporta favoritos no formato HTML Netscape compatível com outros navegadores."""
    lines = [
        "<!DOCTYPE NETSCAPE-Bookmark-file-1>",
        '<META HTTP-EQUIV="Content-Type" CONTENT="text/html; charset=UTF-8">',
        "<TITLE>Favoritos do Brasa</TITLE>",
        "<H1>Favoritos</H1>",
        "<DL><p>",
    ]
    for url, title in bookmarks:
        safe_url = _web_url(url)
        if not safe_url:
            continue
        label = escape(" ".join(title.split())[:300] or QUrl(safe_url).host(), quote=True)
        lines.append(f'    <DT><A HREF="{escape(safe_url, quote=True)}">{label}</A>')
    lines.append("</DL><p>")
    return "\n".join(lines) + "\n"


class Library(QObject):
    changed = Signal()
    historyChanged = Signal()

    def __init__(self, directory: Path, parent=None):
        super().__init__(parent)
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        path = directory / "biblioteca.sqlite3"
        path.touch(mode=0o600, exist_ok=True)
        self.db = sqlite3.connect(path)
        self.db.executescript("""
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA secure_delete = ON;
            CREATE TABLE IF NOT EXISTS entries (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                history INTEGER NOT NULL,
                url TEXT NOT NULL,
                title TEXT NOT NULL,
                stamp INTEGER NOT NULL
            );
            CREATE UNIQUE INDEX IF NOT EXISTS favorite ON entries(url) WHERE history=0;
            CREATE INDEX IF NOT EXISTS timeline ON entries(history, id);
            CREATE TABLE IF NOT EXISTS zoom (
                host TEXT PRIMARY KEY,
                factor REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS never_translate (
                host TEXT PRIMARY KEY
            );
        """)
        self._favorites = {url for (url,) in self.db.execute(
            "SELECT url FROM entries WHERE history=0"
        )}
        self._zoom = {
            host: factor for host, factor in self.db.execute("SELECT host, factor FROM zoom")
            if isinstance(host, str) and host and isinstance(factor, (int, float)) and 0.25 <= factor <= 5.0
        }
        self._never_translate = {
            host for (host,) in self.db.execute("SELECT host FROM never_translate")
            if isinstance(host, str) and host
        }

    def remember(self, url: str, title: str):
        url = _web_url(url)
        if not url:
            return
        title = " ".join(title.split())[:300]
        with self.db:
            last = self.db.execute(
                "SELECT id, url FROM entries WHERE history=1 ORDER BY id DESC LIMIT 1"
            ).fetchone()
            if last and last[1] == url:
                self.db.execute("UPDATE entries SET title=?, stamp=? WHERE id=?",
                                (title, int(time.time()), last[0]))
            else:
                self.db.execute("INSERT INTO entries(history,url,title,stamp) VALUES(1,?,?,?)",
                                (url, title, int(time.time())))
        self.historyChanged.emit()

    def contains(self, url: str) -> bool:
        return _web_url(url) in self._favorites

    def toggle(self, url: str, title: str) -> bool:
        url = _web_url(url)
        if not url:
            return False
        title = " ".join(title.split())[:300]
        with self.db:
            removed = self.db.execute("DELETE FROM entries WHERE history=0 AND url=?", (url,))
            if not removed.rowcount:
                self.db.execute("INSERT INTO entries(history,url,title,stamp) VALUES(0,?,?,?)",
                                (url, title, int(time.time())))
        if removed.rowcount:
            self._favorites.discard(url)
        else:
            self._favorites.add(url)
        self.changed.emit()
        return not removed.rowcount

    def bookmarks(self) -> list[tuple[str, str]]:
        return self.db.execute(
            "SELECT url, title FROM entries WHERE history=0 ORDER BY id DESC"
        ).fetchall()

    def remove_bookmark(self, url: str) -> bool:
        url = _web_url(url)
        if not url or url not in self._favorites:
            return False
        with self.db:
            removed = self.db.execute("DELETE FROM entries WHERE history=0 AND url=?", (url,))
        if not removed.rowcount:
            return False
        self._favorites.discard(url)
        self._checkpoint()
        self.changed.emit()
        return True

    def import_bookmarks(self, items: list[tuple[str, str]]) -> int:
        fresh = []
        seen = set(self._favorites)
        for url, title in items[:_MAX_IMPORT_ITEMS]:
            safe_url = _web_url(url)
            if not safe_url or safe_url in seen:
                continue
            seen.add(safe_url)
            clean_title = " ".join(title.split())[:300] or QUrl(safe_url).host()
            fresh.append((safe_url, clean_title))
        if not fresh:
            return 0
        now = int(time.time())
        with self.db:
            self.db.executemany(
                "INSERT OR IGNORE INTO entries(history,url,title,stamp) VALUES(0,?,?,?)",
                [(url, title, now) for url, title in reversed(fresh)],
            )
        self._favorites.update(url for url, _ in fresh)
        self.changed.emit()
        return len(fresh)

    def zoom_for(self, host: str) -> float:
        return self._zoom.get(host.lower().rstrip("."), 1.0)

    def set_zoom(self, host: str, factor: float) -> float:
        key = host.lower().rstrip(".")
        value = round(min(5.0, max(0.25, float(factor))), 2)
        if not key:
            return value
        if abs(value - 1.0) < 0.005:
            value = 1.0
            if key in self._zoom:
                with self.db:
                    self.db.execute("DELETE FROM zoom WHERE host=?", (key,))
                self._zoom.pop(key, None)
                self._checkpoint()
            return value
        with self.db:
            self.db.execute("INSERT OR REPLACE INTO zoom(host, factor) VALUES(?, ?)", (key, value))
        self._zoom[key] = value
        return value

    def never_translate_host(self, host: str) -> bool:
        key = (host or "").lower().rstrip(".")
        return bool(key and key in self._never_translate)

    def never_translate_list(self) -> list[str]:
        return sorted(self._never_translate)

    def zoom_map(self) -> dict[str, float]:
        return dict(self._zoom)

    def bookmark_rows(self) -> list[tuple[str, str, int]]:
        return self.db.execute(
            "SELECT url, title, stamp FROM entries WHERE history=0 ORDER BY id ASC"
        ).fetchall()

    def apply_synced_bookmarks(self, rows: list[tuple[str, str, int]]) -> bool:
        clean = []
        seen = set()
        for url, title, stamp in rows[:_MAX_IMPORT_ITEMS]:
            safe = _web_url(url)
            if not safe or safe in seen:
                continue
            seen.add(safe)
            clean_title = " ".join(str(title).split())[:300] or QUrl(safe).host()
            clean.append((safe, clean_title, int(stamp or 0)))
        current = {(u, t) for u, t, _ in self.bookmark_rows()}
        target = {(u, t) for u, t, _ in clean}
        if current == target:
            return False
        with self.db:
            self.db.execute("DELETE FROM entries WHERE history=0")
            if clean:
                self.db.executemany(
                    "INSERT INTO entries(history,url,title,stamp) VALUES(0,?,?,?)",
                    clean,
                )
        self._favorites = {u for u, _, _ in clean}
        self._checkpoint()
        self.changed.emit()
        return True

    def apply_synced_zoom(self, zoom: dict[str, float]) -> bool:
        clean = {}
        for host, factor in zoom.items():
            key = str(host or "").strip().lower().rstrip(".")
            try:
                val = round(min(5.0, max(0.25, float(factor))), 2)
            except (TypeError, ValueError):
                continue
            if key and abs(val - 1.0) >= 0.005:
                clean[key] = val
        if clean == self._zoom:
            return False
        with self.db:
            self.db.execute("DELETE FROM zoom")
            if clean:
                self.db.executemany(
                    "INSERT INTO zoom(host, factor) VALUES(?, ?)",
                    list(clean.items()),
                )
        self._zoom = clean
        self._checkpoint()
        return True

    def apply_synced_never_translate(self, hosts: list[str] | set[str]) -> bool:
        clean = {
            str(h or "").strip().lower().rstrip(".")
            for h in hosts if isinstance(h, str) and h.strip()
        }
        clean.discard("")
        if clean == self._never_translate:
            return False
        with self.db:
            self.db.execute("DELETE FROM never_translate")
            if clean:
                self.db.executemany(
                    "INSERT INTO never_translate(host) VALUES(?)",
                    [(h,) for h in sorted(clean)],
                )
        self._never_translate = clean
        self._checkpoint()
        return True

    def set_never_translate(self, host: str, enabled: bool) -> bool:
        key = (host or "").lower().rstrip(".")
        if not key:
            return False
        if enabled:
            with self.db:
                self.db.execute("INSERT OR IGNORE INTO never_translate(host) VALUES(?)", (key,))
            self._never_translate.add(key)
        else:
            if key not in self._never_translate:
                return False
            with self.db:
                self.db.execute("DELETE FROM never_translate WHERE host=?", (key,))
            self._never_translate.discard(key)
            self._checkpoint()
        return True

    def entries(self, history: bool):
        return self.db.execute(
            "SELECT id, url, title, stamp FROM entries WHERE history=? ORDER BY id DESC",
            (history,),
        )

    def suggestions(self, limit: int = 300) -> list[tuple[str, str, bool]]:
        rows = self.db.execute(
            """
            SELECT url,
                   COALESCE(
                       (SELECT title FROM entries e2 WHERE e2.url = entries.url
                        ORDER BY history ASC, id DESC LIMIT 1),
                       ''
                   ),
                   MIN(history) = 0
            FROM entries
            GROUP BY url
            ORDER BY MIN(history) ASC, COUNT(*) DESC, MAX(id) DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
        return [(QUrl(url).toDisplayString(), title, bool(fav)) for url, title, fav in rows]

    def _checkpoint(self):
        # Purge deleted rows from the WAL file immediately so secure_delete holds on disk.
        try:
            self.db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        except sqlite3.Error:
            pass

    def remove(self, row_id: int, history: bool):
        with self.db:
            self.db.execute("DELETE FROM entries WHERE id=? AND history=?", (row_id, history))
        if not history:
            self._favorites = {url for (url,) in self.db.execute(
                "SELECT url FROM entries WHERE history=0"
            )}
        self._checkpoint()
        (self.historyChanged if history else self.changed).emit()

    def clear_history(self):
        with self.db:
            self.db.execute("DELETE FROM entries WHERE history=1")
        self._checkpoint()
        self.historyChanged.emit()

    def close(self):
        self._checkpoint()
        self.db.close()


class _EntryDelegate(QStyledItemDelegate):
    """Duas linhas de texto simples, mesmo se o título contiver marcação HTML."""

    def sizeHint(self, option, index):
        return QSize(0, option.fontMetrics.height() * 2 + 22)

    def paint(self, painter, option, index):
        title = index.data()
        _, _, display_url, date = index.data(Qt.ItemDataRole.UserRole)
        painter.save()
        selected = option.state & QStyle.StateFlag.State_Selected
        hover = option.state & QStyle.StateFlag.State_MouseOver
        accent = option.palette.color(QPalette.ColorRole.Highlight)
        if selected or hover:
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(accent)
            painter.setOpacity(0.14 if selected else 0.06)
            painter.drawRoundedRect(option.rect.adjusted(4, 2, -4, -2), 6, 6)
            painter.setOpacity(1.0)
        painter.setPen(accent if selected else option.palette.color(QPalette.ColorRole.Text))
        box = option.rect.adjusted(14, 0, -14, 0)
        box.setHeight(option.rect.height() // 2)
        font = option.font
        font.setBold(True)
        painter.setFont(font)
        text = painter.fontMetrics().elidedText(title, Qt.TextElideMode.ElideRight, box.width())
        painter.drawText(box, Qt.AlignmentFlag.AlignBottom, text)
        font.setBold(False)
        painter.setFont(font)
        box.translate(0, box.height() + 2)
        painter.setPen(option.palette.color(QPalette.ColorRole.Text))
        painter.setOpacity(0.78)
        align = Qt.AlignmentFlag
        painter.drawText(box, align.AlignTop | align.AlignRight, date)
        space = box.width() - painter.fontMetrics().horizontalAdvance(date) - 12
        address = painter.fontMetrics().elidedText(display_url, Qt.TextElideMode.ElideRight, space)
        painter.drawText(box, align.AlignTop | align.AlignLeft, address)
        painter.restore()


class LibraryDialog(QDialog):
    navigate = Signal(str)
    openNewTab = Signal(str)
    openTemporary = Signal(str)

    def __init__(self, library: Library, parent=None):
        super().__init__(parent)
        self.library = library
        self.setWindowTitle("Biblioteca")
        self.resize(690, 500)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 18, 20, 18)
        layout.setSpacing(12)
        header = QHBoxLayout()
        title = QLabel("Biblioteca")
        font = title.font()
        font.setPointSize(15)
        font.setBold(True)
        title.setFont(font)
        header.addWidget(title, 1)
        self.tabs = QTabBar()
        self.tabs.setObjectName("libraryTabs")
        self.tabs.setDrawBase(False)
        self.tabs.addTab(icon("star"), "Favoritos")
        self.tabs.addTab(icon("history"), "Histórico")
        self.tabs.setExpanding(False)
        header.addWidget(self.tabs)
        self.search = QLineEdit()
        self.search.setPlaceholderText("Pesquisar por título ou endereço")
        self.search.setClearButtonEnabled(True)
        self.items = QListWidget()
        self.items.setMouseTracking(True)
        self.items.setUniformItemSizes(True)
        self.items.setItemDelegate(_EntryDelegate(self.items))
        self.items.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.items.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.items.customContextMenuRequested.connect(self._item_menu)
        self.items.viewport().installEventFilter(self)
        self.empty = QLabel()
        self.empty.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.stack = QStackedWidget()
        self.stack.addWidget(self.items)
        self.stack.addWidget(self.empty)
        layout.addLayout(header)
        layout.addWidget(self.search)
        layout.addWidget(self.stack, 1)
        actions = QHBoxLayout()
        self.import_btn = QPushButton("Importar…")
        self.export_btn = QPushButton("Exportar…")
        self.clear = QPushButton("Limpar histórico…")
        self.remove = QPushButton("Remover")
        self.open_button = QPushButton("Abrir")
        self.open_button.setProperty("primary", True)
        for button in (self.import_btn, self.export_btn, self.clear):
            button.setAutoDefault(False)
            actions.addWidget(button)
        actions.addStretch()
        for button in (self.remove, self.open_button):
            button.setAutoDefault(False)
            actions.addWidget(button)
        layout.addLayout(actions)

        self.tabs.currentChanged.connect(self._refresh)
        self.search.textChanged.connect(self._filter)
        self.search.returnPressed.connect(self._open)
        self.items.itemActivated.connect(self._open)
        self.open_button.clicked.connect(self._open)
        self.remove.clicked.connect(self._remove)
        self.clear.clicked.connect(self._clear)
        self.import_btn.clicked.connect(self._import)
        self.export_btn.clicked.connect(self._export)
        QShortcut(QKeySequence.StandardKey.Find, self, activated=self.search.setFocus)
        delete = QShortcut(QKeySequence.StandardKey.Delete, self.items, activated=self._remove)
        delete.setContext(Qt.ShortcutContext.WidgetShortcut)
        library.changed.connect(lambda: self._updated(False))
        library.historyChanged.connect(lambda: self._updated(True))

    @property
    def history(self):
        return self.tabs.currentIndex() == 1

    def present(self, history: bool = False):
        self.search.setText("")
        if self.history == history:
            self._refresh()
        else:
            self.tabs.setCurrentIndex(int(history))
        self.show()
        self.raise_()
        self.activateWindow()
        self.search.setFocus()

    def hideEvent(self, event):
        super().hideEvent(event)
        if not event.spontaneous():
            self.items.clear()

    def _updated(self, history):
        if self.isVisible() and self.history == history:
            self._refresh()

    def _refresh(self):
        current = self.items.currentItem()
        previous = current.data(Qt.ItemDataRole.UserRole)[0] if current else None
        self.items.clear()
        for row_id, url, title, stamp in self.library.entries(self.history):
            display_url = QUrl(url).toDisplayString()
            date = datetime.fromtimestamp(stamp).strftime("%d/%m/%Y  %H:%M") if self.history else ""
            item = QListWidgetItem(" ".join(title.split()) or QUrl(url).host())
            item.setData(Qt.ItemDataRole.UserRole, (row_id, url, display_url, date))
            self.items.addItem(item)
            if row_id == previous:
                self.items.setCurrentItem(item)
        self.import_btn.setVisible(not self.history)
        self.export_btn.setVisible(not self.history)
        self.export_btn.setEnabled(bool(self.items.count()))
        self.clear.setVisible(self.history)
        self.clear.setEnabled(bool(self.items.count()))
        self._filter()

    def _filter(self):
        query = self.search.text().strip().casefold()
        first = None
        for i in range(self.items.count()):
            item = self.items.item(i)
            _, url, display, _ = item.data(Qt.ItemDataRole.UserRole)
            match = not query or any(query in s.casefold() for s in (item.text(), url, display))
            item.setHidden(not match)
            if match and first is None:
                first = item
        if not self.items.currentItem() or self.items.currentItem().isHidden():
            self.items.setCurrentItem(first)
        self.stack.setCurrentWidget(self.items if first else self.empty)
        self.remove.setEnabled(bool(first))
        self.open_button.setEnabled(bool(first))
        if query:
            self.empty.setText("Nenhuma página encontrada.")
        elif self.history:
            self.empty.setText("Seu histórico está vazio.")
        else:
            self.empty.setText("Use Ctrl+D para salvar uma página nos favoritos.")

    def _open(self):
        item = self.items.currentItem()
        if item and not item.isHidden():
            url = item.data(Qt.ItemDataRole.UserRole)[1]
            self.hide()
            self.navigate.emit(url)

    def _open_with(self, item, signal):
        if item and not item.isHidden():
            url = item.data(Qt.ItemDataRole.UserRole)[1]
            self.hide()
            signal.emit(url)

    def eventFilter(self, obj, event):
        if (obj is self.items.viewport()
                and event.type() == QEvent.Type.MouseButtonRelease
                and event.button() == Qt.MouseButton.MiddleButton):
            item = self.items.itemAt(event.position().toPoint())
            if item and not item.isHidden():
                self._open_with(item, self.openNewTab)
                return True
        return super().eventFilter(obj, event)

    def _item_menu(self, point):
        item = self.items.itemAt(point)
        if not item or item.isHidden():
            return
        self.items.setCurrentItem(item)
        row_id, url, display_url, _ = item.data(Qt.ItemDataRole.UserRole)
        menu = QMenu(self)
        menu.addAction("Abrir", self._open)
        menu.addAction(icon("plus"), "Abrir em nova aba",
                       lambda: self._open_with(item, self.openNewTab))
        menu.addAction(icon("hourglass"), "Abrir em aba temporária",
                       lambda: self._open_with(item, self.openTemporary))
        menu.addSeparator()
        menu.addAction("Copiar endereço",
                       lambda: QApplication.clipboard().setText(display_url))
        menu.addSeparator()
        menu.addAction(icon("close"), "Remover",
                       lambda: self.library.remove(row_id, self.history))
        menu.exec(self.items.viewport().mapToGlobal(point))
        menu.deleteLater()

    def _remove(self):
        item = self.items.currentItem()
        if item and not item.isHidden():
            self.library.remove(item.data(Qt.ItemDataRole.UserRole)[0], self.history)

    def _clear(self):
        prompt = QMessageBox(QMessageBox.Icon.Question, "Limpar histórico",
                             "Excluir todo o histórico de navegação do Brasa?\n"
                             "Os favoritos e os cookies serão mantidos.", parent=self)
        confirm = prompt.addButton("Excluir histórico", QMessageBox.ButtonRole.DestructiveRole)
        cancel = prompt.addButton("Cancelar", QMessageBox.ButtonRole.RejectRole)
        prompt.setDefaultButton(cancel)
        prompt.exec()
        if prompt.clickedButton() is confirm:
            self.library.clear_history()

    def _import(self):
        folder = (QStandardPaths.writableLocation(QStandardPaths.StandardLocation.DocumentsLocation)
                  or str(Path.home()))
        path, _ = QFileDialog.getOpenFileName(
            self, "Importar favoritos", folder,
            "Favoritos HTML (*.html *.htm);;Todos os arquivos (*)",
        )
        if not path:
            return
        try:
            src = Path(path)
            if src.stat().st_size > _MAX_IMPORT_BYTES:
                QMessageBox.warning(self, "Importar favoritos", "Arquivo muito grande (limite de 5 MB).")
                return
            raw = src.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            QMessageBox.warning(self, "Importar favoritos", f"Não foi possível ler o arquivo.\n{exc}")
            return
        added = self.library.import_bookmarks(parse_bookmarks_html(raw))
        if added:
            QMessageBox.information(self, "Importar favoritos", f"{added} favorito(s) importado(s).")
        else:
            QMessageBox.information(self, "Importar favoritos", "Nenhum favorito HTTP(S) novo encontrado.")

    def _export(self):
        bookmarks = self.library.bookmarks()
        if not bookmarks:
            return
        folder = (QStandardPaths.writableLocation(QStandardPaths.StandardLocation.DocumentsLocation)
                  or str(Path.home()))
        path, _ = QFileDialog.getSaveFileName(
            self, "Exportar favoritos", str(Path(folder) / "favoritos-brasa.html"),
            "Favoritos HTML (*.html);;Todos os arquivos (*)",
        )
        if not path:
            return
        if not path.lower().endswith((".html", ".htm")):
            path += ".html"
        data = export_bookmarks_html(bookmarks).encode("utf-8")
        out = QSaveFile(path)
        if not out.open(QIODevice.OpenModeFlag.WriteOnly) or out.write(data) != len(data) or not out.commit():
            QMessageBox.warning(self, "Exportar favoritos",
                                f"Não foi possível salvar os favoritos.\n{out.errorString()}")
            return
        QMessageBox.information(self, "Exportar favoritos", f"{len(bookmarks)} favorito(s) exportado(s).")
