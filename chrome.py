"""Native tabs, navigation controls and find bar."""
from PySide6.QtCore import QModelIndex, QPoint, QRect, QSize, Qt, QUrl, Signal
from PySide6.QtGui import QKeySequence, QPalette, QShortcut
from PySide6.QtWidgets import (
    QAbstractItemView, QApplication, QFrame, QHBoxLayout, QLabel, QLineEdit, QListView, QMenu,
    QProgressBar, QSizePolicy, QStyle, QStyledItemDelegate, QTabBar, QToolButton, QVBoxLayout, QWidget,
)

from design import button, icon, PRIVATE
from passwords import PasswordBar
from translator import TranslateBar

SUGGESTION_URL = Qt.ItemDataRole.UserRole + 1
SUGGESTION_TITLE = Qt.ItemDataRole.UserRole + 2
SUGGESTION_FAV = Qt.ItemDataRole.UserRole + 3


class _SuggestionDelegate(QStyledItemDelegate):
    def sizeHint(self, option, index):
        return QSize(0, option.fontMetrics.height() * 2 + 16)

    def paint(self, painter, option, index):
        url = index.data(SUGGESTION_URL) or ""
        title = index.data(SUGGESTION_TITLE) or QUrl(url).host() or url
        fav = bool(index.data(SUGGESTION_FAV))
        painter.save()
        selected = option.state & QStyle.StateFlag.State_Selected
        hover = option.state & QStyle.StateFlag.State_MouseOver
        accent = option.palette.color(QPalette.ColorRole.Highlight)
        if selected or hover:
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(accent)
            painter.setOpacity(0.18 if selected else 0.08)
            painter.drawRoundedRect(option.rect.adjusted(4, 2, -4, -2), 6, 6)
            painter.setOpacity(1.0)
        box = option.rect.adjusted(12, 4, -12, -4)
        half = box.height() // 2
        top = QRect(box.left(), box.top(), box.width(), half)
        if fav:
            icon("star", accent.name(), True).paint(painter, QRect(top.left(), top.top() + (half - 13) // 2, 13, 13))
            top.setLeft(top.left() + 19)
        font = option.font
        font.setBold(True)
        painter.setFont(font)
        painter.setPen(accent if selected else option.palette.color(QPalette.ColorRole.Text))
        elided_title = painter.fontMetrics().elidedText(title, Qt.TextElideMode.ElideRight, top.width())
        painter.drawText(top, Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft, elided_title)
        font.setBold(False)
        painter.setFont(font)
        bottom = QRect(box.left(), box.top() + half, box.width(), box.height() - half)
        painter.setPen(option.palette.color(QPalette.ColorRole.Text))
        painter.setOpacity(0.72)
        elided_url = painter.fontMetrics().elidedText(url, Qt.TextElideMode.ElideRight, bottom.width())
        painter.drawText(bottom, Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft, elided_url)
        painter.restore()


class SuggestionPopup(QListView):
    """In-window suggestion overlay (avoids Wayland grabbing-popup failures)."""
    chosen = Signal(str)

    def __init__(self, parent):
        super().__init__(parent)
        self.setObjectName("suggestions")
        self.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.setUniformItemSizes(True)
        self.setMouseTracking(True)
        self.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.setItemDelegate(_SuggestionDelegate(self))
        self.setStyleSheet(
            "QListView#suggestions { background:#202029; border:1px solid #434351;"
            "border-radius:10px; padding:4px; }"
        )
        self.clicked.connect(self._pick)
        self.hide()

    def _pick(self, index):
        url = index.data(SUGGESTION_URL)
        self.hide()
        if url:
            self.chosen.emit(url)

    def step(self, delta):
        model = self.model()
        count = model.rowCount() if model else 0
        if not count:
            return None
        cur = self.currentIndex().row() if self.currentIndex().isValid() else -1
        nxt = cur + delta
        if nxt < 0 or nxt >= count:
            if cur == -1:
                nxt = count - 1 if delta < 0 else 0
            else:
                self.setCurrentIndex(QModelIndex())
                return ""
        idx = model.index(nxt, 0)
        self.setCurrentIndex(idx)
        return idx.data(SUGGESTION_URL) or ""

    def place(self, anchor, root):
        model = self.model()
        count = model.rowCount() if model else 0
        if not count:
            self.hide()
            return
        row_h = self.sizeHintForRow(0)
        if row_h <= 0:
            row_h = self.fontMetrics().height() * 2 + 16
        pos = anchor.mapTo(root, QPoint(0, anchor.height() + 4))
        frame = self.frameWidth() * 2 + 8
        avail = max(row_h + frame, root.height() - pos.y() - 12)
        self.setGeometry(pos.x(), pos.y(), anchor.width(), min(row_h * count + frame, avail))
        self.show()
        self.raise_()


def row(widget, sides, vertical=0, gap=3):
    layout = QHBoxLayout(widget)
    layout.setContentsMargins(sides, vertical, sides, vertical)
    layout.setSpacing(gap)
    return layout


class Strip(QTabBar):
    def __init__(self):
        super().__init__()
        self.setObjectName("strip")
        self.setExpanding(False)
        self.setElideMode(Qt.ElideRight)
        self.setDrawBase(False)
        self.setMovable(True)
        self.setUsesScrollButtons(True)
        self.setIconSize(QSize(18, 18))
        self.setFixedHeight(36)
        self.setSizePolicy(QSizePolicy.Preferred, QSizePolicy.Fixed)
        self.setSelectionBehaviorOnRemove(QTabBar.SelectPreviousTab)

    def tabSizeHint(self, index):
        tab = self.tabData(index)
        return QSize(44, 36) if tab and tab.pinned else QSize(222, 36)

    def minimumTabSizeHint(self, index):
        tab = self.tabData(index)
        return QSize(44, 36) if tab and tab.pinned else QSize(125, 36)

    def mouseReleaseEvent(self, event):
        if event.button() == Qt.MiddleButton:
            index = self.tabAt(event.position().toPoint())
            tab = self.tabData(index) if index >= 0 else None
            if index >= 0 and not (tab and tab.pinned):
                self.tabCloseRequested.emit(index)
            return
        super().mouseReleaseEvent(event)


class _BookmarkButton(QToolButton):
    middleClicked = Signal()

    def mouseReleaseEvent(self, event):
        if event.button() == Qt.MouseButton.MiddleButton and self.rect().contains(event.position().toPoint()):
            self.middleClicked.emit()
            return
        super().mouseReleaseEvent(event)


class BookmarkBar(QFrame):
    navigate = Signal(str)
    openNewTab = Signal(str)
    openTemporary = Signal(str)
    removeBookmark = Signal(str)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("bookmarksBar")
        self.setFixedHeight(30)
        self._items = []
        self._buttons = []
        self._overflow = []
        self._dirty = True
        self._layout = row(self, 10, 2, 4)
        self._empty = QLabel("Sem favoritos — use Ctrl+D para salvar páginas aqui.")
        self._empty.setStyleSheet("color:#8f8fa3; font-size:12px; padding:0 4px;")
        self._layout.addWidget(self._empty)
        self._layout.addStretch(1)
        self._more = QToolButton(self)
        self._more.setText("»")
        self._more.setToolTip("Mais favoritos")
        self._more.setCursor(Qt.PointingHandCursor)
        self._more.setFixedSize(26, 24)
        self._more.clicked.connect(self._show_overflow)
        self._more.hide()
        self._layout.addWidget(self._more)
        self.hide()

    def set_bookmarks(self, items):
        self._items = list(items)
        self._dirty = True
        if self.isVisible():
            self._rebuild()

    def showEvent(self, event):
        super().showEvent(event)
        if self._dirty:
            self._rebuild()
        else:
            self._reflow()

    def resizeEvent(self, event):
        super().resizeEvent(event)
        if self.isVisible():
            self._reflow()

    def _rebuild(self):
        self._dirty = False
        for btn in self._buttons:
            self._layout.removeWidget(btn)
            btn.hide()
            btn.deleteLater()
        self._buttons.clear()
        self._empty.setVisible(not self._items)
        for idx, (url, title) in enumerate(self._items):
            display = QUrl(url).toDisplayString()
            raw_label = " ".join(title.split()) or QUrl(url).host() or display
            short = (raw_label[:24] + "…") if len(raw_label) > 25 else raw_label
            btn = _BookmarkButton(self)
            btn.setText(short.replace("&", "&&"))
            btn.setToolTip(f"{raw_label}\n{display}")
            btn.setCursor(Qt.PointingHandCursor)
            btn.setFixedHeight(24)
            btn.setMaximumWidth(175)
            btn.clicked.connect(lambda checked=False, u=url: self.navigate.emit(u))
            btn.middleClicked.connect(lambda u=url: self.openNewTab.emit(u))
            btn.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
            btn.customContextMenuRequested.connect(
                lambda pt, b=btn, u=url, d=display: self._item_menu(b, pt, u, d)
            )
            self._layout.insertWidget(idx, btn)
            self._buttons.append(btn)
        self._reflow()

    def _reflow(self):
        self._overflow = []
        if not self._buttons:
            self._more.hide()
            return
        limit = max(60, self.width() - 52)
        used = 0
        for i, btn in enumerate(self._buttons):
            w = btn.sizeHint().width() + 4
            if not self._overflow and used + w <= limit:
                btn.show()
                used += w
            else:
                btn.hide()
                self._overflow.append(self._items[i])
        self._more.setVisible(bool(self._overflow))

    def _item_menu(self, anchor, point, url, display):
        menu = QMenu(self)
        menu.addAction("Abrir", lambda: self.navigate.emit(url))
        menu.addAction(icon("plus"), "Abrir em nova aba", lambda: self.openNewTab.emit(url))
        menu.addAction(icon("hourglass"), "Abrir em aba temporária", lambda: self.openTemporary.emit(url))
        menu.addSeparator()
        menu.addAction("Copiar endereço", lambda: QApplication.clipboard().setText(display))
        menu.addSeparator()
        menu.addAction(icon("close"), "Remover dos favoritos", lambda: self.removeBookmark.emit(url))
        menu.exec(anchor.mapToGlobal(point))
        menu.deleteLater()

    def _show_overflow(self):
        if not self._overflow:
            return
        menu = QMenu(self)
        for url, title in self._overflow:
            label = (" ".join(title.split()) or QUrl(url).host())[:48].replace("&", "&&")
            menu.addAction(icon("star"), label, lambda checked=False, u=url: self.navigate.emit(u))
        pt = QPoint(self._more.width() - menu.sizeHint().width(), self._more.height() + 4)
        menu.exec(self._more.mapToGlobal(pt))
        menu.deleteLater()


class AddressEdit(QLineEdit):
    focused = Signal()
    blurred = Signal()

    def focusInEvent(self, event):
        super().focusInEvent(event)
        self.decorate(True)
        self.focused.emit()

    def focusOutEvent(self, event):
        super().focusOutEvent(event)
        self.decorate(False)
        self.blurred.emit()

    def decorate(self, focus):
        box = self.parentWidget()
        box.setProperty("editing", focus)
        box.style().unpolish(box)
        box.style().polish(box)
        box.update()

    def mousePressEvent(self, event):
        select = not self.hasFocus() and event.button() == Qt.LeftButton
        super().mousePressEvent(event)
        if select:
            self.selectAll()


class Chrome(QWidget):
    def __init__(self, window):
        super().__init__()
        header = QVBoxLayout(self)
        header.setContentsMargins(0, 0, 0, 0)
        header.setSpacing(0)
        tabs = QWidget()
        top = row(tabs, 9, gap=4)
        top.setContentsMargins(9, 7, 12, 0)
        self.strip = Strip()
        self.strip.currentChanged.connect(window.activate)
        self.strip.tabCloseRequested.connect(window.close_tab)
        self.strip.tabMoved.connect(window.on_tab_moved)
        self.strip.setContextMenuPolicy(Qt.CustomContextMenu)
        self.strip.customContextMenuRequested.connect(window.tab_menu)
        top.addWidget(self.strip)
        top.addWidget(button("plus", "Nova aba (Ctrl+T)", window.new_tab, 30))
        top.addStretch(1)
        temp = button("hourglass", "Abrir aba temporária (Ctrl+Shift+E)", window.temporary, 30, 16)
        temp.setIcon(icon("hourglass", PRIVATE))
        temp.setFixedWidth(143)
        temp.setText(" Aba temporária")
        temp.setToolButtonStyle(Qt.ToolButtonTextBesideIcon)
        temp.setStyleSheet("color:#ded2f8; font-size:12px; padding-bottom:2px;")
        top.addWidget(temp)
        header.addWidget(tabs)
        toolbar = QFrame()
        toolbar.setObjectName("toolbar")
        nav = row(toolbar, 10, 8, 1)
        self.back = button("back", "Voltar (Alt+←)", window.back)
        self.forward = button("next", "Avançar (Alt+→)", window.forward)
        self.reload = button("reload", "Recarregar (Ctrl+R)", window.reload_or_stop)
        home = button("home", "Página inicial (Alt+Home)", window.go_home)
        for b in (self.back, self.forward, self.reload, home):
            nav.addWidget(b)
        bar = QFrame()
        bar.setObjectName("bar")
        bar.setFixedHeight(38)
        inner = row(bar, 5, gap=5)
        self.indicator = QLabel()
        self.indicator.setFixedWidth(30)
        self.indicator.setAlignment(Qt.AlignCenter)
        inner.addWidget(self.indicator)
        self.address = AddressEdit()
        self.address.setLayoutDirection(Qt.LeftToRight)
        self.address.setObjectName("plain")
        self.address.setAccessibleName("Endereço ou pesquisa")
        self.address.setPlaceholderText("Pesquisar ou digitar endereço")
        self.address.setStyleSheet("font-size:14px;")
        self.address.returnPressed.connect(window.submit_address)
        self.address.textEdited.connect(window.filter_suggestions)
        self.address.focused.connect(window.sync_completer)
        self.address.blurred.connect(window.sync_address)
        inner.addWidget(self.address, 1)
        self.key = button("key", "Senhas (Ctrl+Shift+L)", window.password_menu, 28, 17)
        self.key.hide()
        inner.addWidget(self.key)
        self.translate = button("translate", "Traduzir página (Ctrl+Shift+Y)", window.toggle_translate_bar, 28, 17)
        self.translate.hide()
        inner.addWidget(self.translate)
        self.star = button("star", "Adicionar aos favoritos (Ctrl+D)", window.star, 28, 18)
        inner.addWidget(self.star)
        nav.addSpacing(7)
        nav.addWidget(bar, 1)
        nav.addSpacing(7)
        self.shield = button("shield", "Proteção contra rastreadores", window.filter_menu)
        nav.addWidget(self.shield)
        self.extensions = button("puzzle", "Extensões (Ctrl+Shift+X)", window.extension_menu)
        self.extensions.hide()
        nav.addWidget(self.extensions)
        nav.addSpacing(3)
        self.meter = button("logo", "Memória do navegador e suspensão de abas", window.memory_menu, 28, 17)
        self.meter.setObjectName("meter")
        self.meter.setText(" …")
        self.meter.setFixedWidth(96)
        self.meter.setToolButtonStyle(Qt.ToolButtonTextBesideIcon)
        nav.addWidget(self.meter)
        nav.addSpacing(4)
        self.download = button("download", "Downloads (Ctrl+J)", window.downloads.present)
        nav.addWidget(self.download)
        self.more = button("menu", "Menu do Brasa", window.menu)
        nav.addWidget(self.more)
        header.addWidget(toolbar)
        self.bookmarks = BookmarkBar(self)
        self.bookmarks.navigate.connect(window.navigate)
        self.bookmarks.openNewTab.connect(window.open_in_tab)
        self.bookmarks.openTemporary.connect(window.open_temporary)
        self.bookmarks.removeBookmark.connect(window.remove_bookmark)
        header.addWidget(self.bookmarks)
        self.progress = QProgressBar()
        self.progress.setTextVisible(False)
        self.progress.setFixedHeight(2)
        self.progress.setStyleSheet("QProgressBar { background:#21212a; }")
        header.addWidget(self.progress)
        self.findbar = QFrame()
        find = row(self.findbar, 12, 5)
        find.addStretch()
        self.field = QLineEdit()
        self.field.setFixedWidth(280)
        self.field.setPlaceholderText("Localizar na página")
        self.field.textChanged.connect(lambda: window.find_text())
        self.field.returnPressed.connect(lambda: window.find_text())
        self.matches = QLabel()
        self.matches.setMinimumWidth(56)
        self.matches.setAlignment(Qt.AlignCenter)
        find.addWidget(self.field)
        find.addWidget(self.matches)
        find.addWidget(button("up", "Anterior (Shift+Enter)", lambda: window.find_text(True)))
        find.addWidget(button("down", "Próxima (Enter)", window.find_text))
        find.addWidget(button("close", "Fechar (Esc)", window.end_find))
        header.addWidget(self.findbar)
        self.findbar.hide()
        self.passwordbar = PasswordBar(self)
        self.passwordbar.saveRequested.connect(window.save_offered_password)
        self.passwordbar.neverRequested.connect(window.never_save_origin)
        header.addWidget(self.passwordbar)
        self.translatebar = TranslateBar(self)
        self.translatebar.translateRequested.connect(window.translate_current_page)
        self.translatebar.restoreRequested.connect(window.restore_current_page)
        self.translatebar.cancelRequested.connect(window.cancel_current_translation)
        self.translatebar.neverHostRequested.connect(window.never_translate_current_site)
        self.translatebar.dismissed.connect(window._on_translate_bar_dismissed)
        header.addWidget(self.translatebar)
        shortcut = QShortcut(QKeySequence("Shift+Return"), self.field, activated=lambda: window.find_text(True))
        shortcut.setContext(Qt.WidgetShortcut)

    def download_status(self, count):
        self.download.setIcon(icon("download", "#6de5bb") if count else icon("download"))
        self.download.setToolTip(f"Downloads em andamento ({count})" if count else "Downloads (Ctrl+J)")
