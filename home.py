"""Start page drawn by Qt. It never fetches favicons or other remote assets."""
from functools import lru_cache
from html import escape

from PySide6.QtCore import Qt, QRect, QSize, Signal, QUrl
from PySide6.QtGui import QColor, QFont, QPainter, QPixmap, QLinearGradient
from PySide6.QtWidgets import (
    QAbstractButton, QFrame, QHBoxLayout, QLabel, QLineEdit, QMenu, QToolButton, QWidget,
)

from design import ASSETS, COLORS, PRIVATE, INK, icon, render
from preferences import ShortcutEditor


@lru_cache(maxsize=12)
def brand(host):
    symbols = {
        "youtube.com": """<rect x="1" y="6" width="30" height="20" rx="6" fill="#ff182f"/>
          <path d="M13 11v10l9-5Z" fill="white"/>""",
        "mail.google.com": """<path d="M2 9v16h6V13Z" fill="#4d91fa"/>
          <path d="M30 9v16h-6V13Z" fill="#38b86b"/>
          <path d="M2 9Q2 4 6 6l10 7 10-7q4-2 4 3v3L16 22 2 12Z" fill="#fa5546"/>
          <path d="M24 7.5 26 6q4-2 4 3v3l-6 4Z" fill="#ffbd17"/>
          <path d="M8 7.5 6 6Q2 4 2 9v3l6 4Z" fill="#d83432"/>""",
        "github.com": """<circle cx="16" cy="16" r="14" fill="white"/>
          <path fill="#23232e" d="M12 30v-4c-4 1-5-1-6-3-2-2 0-2 1-1 1 2 3 3 5 2l1-2q-7-1-7-8 0-3 2-5-1-2 0-4 2 0 5 2 3-1 6 0 3-2 5-2 1 2 0 4 2 2 2 5 0 7-7 8 1 1 1 3v5Z"/>""",
        "wikipedia.org": """<circle cx="16" cy="16" r="14" fill="#f8f7f5"/>
          <path d="M4 10h6m1 0h6m1 0h4m1 0h5M6 10l6.4 13 6.9-13M13 10l6.5 13 6-13"
           fill="none" stroke="#151522" stroke-width="1.65"/>""",
    }
    for name, data in symbols.items():
        if host == name or host.endswith("." + name):
            return render(f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">{data}</svg>', 90)
    return None


class Tile(QAbstractButton):
    def __init__(self, label, url, parent):
        super().__init__(parent)
        self.setText(label)
        self.setAccessibleName(label)
        self.setCursor(Qt.PointingHandCursor)
        self.setToolTip(escape(url) + "\nBotão direito para editar ou remover" if url else "Adicionar atalho")
        self.image = brand(QUrl(url).host()) if url else icon("plus", "#ffffff").pixmap(64, 64)

    def paintEvent(self, event):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        p.setRenderHint(QPainter.SmoothPixmapTransform)
        mid = self.width() // 2
        hover = self.underMouse() or self.hasFocus()
        box = QRect(mid - 27, 3 if hover else 5, 54, 54)
        p.setBrush(QColor(57, 56, 73, 245) if hover else QColor(24, 25, 39, 210))
        p.setPen(QColor(255, 255, 255, 108 if hover else 43))
        p.drawRoundedRect(box, 17, 17)
        p.setPen(Qt.white)
        font = self.font()
        font.setWeight(QFont.DemiBold)
        if self.image:
            p.drawPixmap(box.adjusted(11, 11, -11, -11), self.image)
        else:
            font.setPixelSize(23)
            p.setFont(font)
            p.drawText(box, Qt.AlignCenter, self.text()[:1].upper())
        font.setPixelSize(12)
        font.setWeight(QFont.Medium)
        p.setFont(font)
        text = p.fontMetrics().elidedText(self.text(), Qt.ElideRight, self.width() - 3)
        rect = QRect(0, 64, self.width(), 20)
        p.setPen(QColor(0, 0, 0, 185))
        p.drawText(rect.translated(0, 1), Qt.AlignCenter, text)
        p.setPen(Qt.white)
        p.drawText(rect, Qt.AlignCenter, text)


class Home(QWidget):
    navigate = Signal(str)
    customize = Signal()
    linksChanged = Signal(list)

    def __init__(self):
        super().__init__()
        self._picture = None
        self._wallpaper_cache = (None, None)
        self._tiles_key = None
        self.tiles = []
        self.private = False
        self.box = QFrame(self)
        self.box.setObjectName("websearch")
        row = QHBoxLayout(self.box)
        row.setContentsMargins(19, 0, 8, 0)
        row.setSpacing(13)
        magnifier = QLabel()
        magnifier.setPixmap(icon("search", "#ebebf6").pixmap(22, 22))
        row.addWidget(magnifier)
        self.search = QLineEdit()
        self.search.setObjectName("plain")
        self.search.setStyleSheet("font-size:15px; color:white;")
        self.search.setAccessibleName("Pesquisar na web ou navegar")
        self.search.returnPressed.connect(self.submit)
        row.addWidget(self.search, 1)
        self.go = QToolButton()
        self.go.setCursor(Qt.PointingHandCursor)
        self.go.setFixedSize(40, 40)
        self.go.setIcon(icon("next", INK))
        self.go.setIconSize(QSize(21, 21))
        self.go.setToolTip("Ir")
        self.go.clicked.connect(self.submit)
        row.addWidget(self.go)
        self.custom = QToolButton(self)
        self.custom.setText(" Personalizar")
        self.custom.setIcon(icon("tune", "#fff"))
        self.custom.setToolButtonStyle(Qt.ToolButtonTextBesideIcon)
        self.custom.clicked.connect(self.customize)
        self.custom.setCursor(Qt.PointingHandCursor)
        self.custom.setStyleSheet("""
            QToolButton { background:rgba(20,21,32,196); color:white; font-size:12px;
                border:1px solid rgba(255,255,255,44); border-radius:17px; }
            QToolButton:hover, QToolButton:focus { background:#363644; }
        """)

    def submit(self):
        if self.search.text().strip():
            self.navigate.emit(self.search.text())

    def setup(self, options, private):
        self.private = private
        self.options = options
        color = PRIVATE if private else COLORS[options["accent"]]
        self.go.setStyleSheet(f"QToolButton {{background:{color}; border-radius:20px;}}"
                              "QToolButton:hover { background:#fff; }")
        self.box.setStyleSheet("QFrame#websearch { background:rgba(24,25,39,231);"
                               "border:1px solid rgba(255,255,255,78); border-radius:29px; }")
        self.search.setPlaceholderText(f"Pesquisar com {options['provider']} ou digitar endereço")
        self.search.setText("")
        tiles_key = (private, options["shortcuts"], tuple(tuple(item) for item in options["links"]))
        if tiles_key != self._tiles_key:
            self._tiles_key = tiles_key
            for tile in self.tiles:
                tile.hide()
                tile.deleteLater()
            self.tiles.clear()
            if options["shortcuts"] and not private:
                for i, (title, url) in enumerate(options["links"]):
                    tile = Tile(title, url, self)
                    tile.clicked.connect(lambda checked, s=url: self.navigate.emit(s))
                    tile.setContextMenuPolicy(Qt.CustomContextMenu)
                    tile.customContextMenuRequested.connect(lambda pt, n=i: self.tile_menu(n, pt))
                    self.tiles.append(tile)
                if len(self.tiles) < 6:
                    tile = Tile("Adicionar", "", self)
                    tile.clicked.connect(lambda: self.edit(None))
                    self.tiles.append(tile)
            for tile in self.tiles:
                tile.show()
            self.place()
        self.update()

    def edit(self, index):
        links = self.options["links"].copy()
        dialog = ShortcutEditor(self, None if index is None else links[index])
        if dialog.exec():
            if index is None:
                links.append(dialog.link)
            else:
                links[index] = dialog.link
            self.linksChanged.emit(links)
        dialog.deleteLater()

    def tile_menu(self, index, point):
        menu = QMenu(self)
        edit = menu.addAction("Editar atalho…")
        remove = menu.addAction("Remover atalho")
        action = menu.exec(self.tiles[index].mapToGlobal(point))
        if 0 <= index < len(self.options["links"]):
            if action == edit:
                self.edit(index)
            elif action == remove:
                links = self.options["links"].copy()
                links.pop(index)
                self.linksChanged.emit(links)
        menu.deleteLater()

    def resizeEvent(self, event):
        self.place()

    def hideEvent(self, event):
        super().hideEvent(event)
        if not event.spontaneous():
            # Free ~10 MiB of decoded wallpaper pixmaps while viewing web tabs.
            self._picture = None
            self._wallpaper_cache = (None, None)

    def place(self):
        width, height = self.width(), self.height()
        bar_width = min(610, width - 64)
        self.center_y = max(121, int(height * 0.395))
        self.box.setGeometry((width - bar_width) // 2, self.center_y - 29, bar_width, 58)
        self.custom.setGeometry(width - 150, height - 54, 130, 34)
        step = min(94, (width - 20) // max(1, len(self.tiles)))
        base = (width - step * len(self.tiles)) // 2
        for i, tile in enumerate(self.tiles):
            tile.setGeometry(base + step * i, self.center_y + 49, step, 88)

    def _wallpaper(self, w, h):
        dpr = self.devicePixelRatioF()
        key = (w, h, dpr)
        if self._wallpaper_cache[0] == key:
            return self._wallpaper_cache[1]
        if self._picture is None:
            self._picture = QPixmap(str(ASSETS / "caldera.png"))
        if self._picture.isNull():
            return None
        pw, ph = max(1, round(w * dpr)), max(1, round(h * dpr))
        scaled = self._picture.scaled(pw, ph, Qt.KeepAspectRatioByExpanding, Qt.SmoothTransformation)
        tx = int((pw - scaled.width()) * .72)
        ty = int((ph - scaled.height()) * .53)
        cropped = scaled.copy(-tx, -ty, pw, ph)
        cropped.setDevicePixelRatio(dpr)
        self._wallpaper_cache = (key, cropped)
        return cropped

    def paintEvent(self, event):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        p.setRenderHint(QPainter.SmoothPixmapTransform)
        w, h = self.width(), self.height()
        p.fillRect(self.rect(), QColor("#11131e"))
        if self.options["wallpaper"]:
            # Keep the crater visible even on narrower windows, cached per size/DPR.
            if bg := self._wallpaper(w, h):
                p.drawPixmap(0, 0, bg)
            if self.private:
                p.fillRect(self.rect(), QColor(31, 17, 65, 138))
        else:
            wash = QLinearGradient(0, 0, 0, h)
            wash.setColorAt(0, QColor("#242637"))
            wash.setColorAt(1, QColor("#11121a"))
            p.fillRect(self.rect(), wash)
        title = "Aba temporária" if self.private else "Brasa"
        font = QFont(self.font())
        font.setPixelSize(34 if self.private else 58)
        font.setWeight(QFont.Bold)
        font.setLetterSpacing(QFont.AbsoluteSpacing, -1 if self.private else -2.0)
        p.setFont(font)
        size = 38 if self.private else 62
        length = p.fontMetrics().horizontalAdvance(title)
        x = (w - size - 10 - length) // 2
        y = self.center_y - (75 if h < 500 else 96)
        mark = icon("hourglass", PRIVATE) if self.private else icon("logo")
        mark.paint(p, QRect(x, y - size // 2, size, size))
        p.setPen(Qt.white)
        p.drawText(QRect(x + size + 10, y - 50, length + 8, 100), Qt.AlignLeft | Qt.AlignVCenter, title)
        if self.private:
            font.setPixelSize(14)
            font.setWeight(QFont.Medium)
            font.setLetterSpacing(QFont.AbsoluteSpacing, 0)
            p.setFont(font)
            p.drawText(QRect(18, self.center_y + 47, w - 36, 84), Qt.AlignHCenter | Qt.TextWordWrap,
                       "Esta aba usa cookies separados e não entra no histórico.\n"
                       "Ao fim do tempo, ela fecha e cancela os downloads em andamento.\n"
                       "Os arquivos já salvos continuam no disco.")
