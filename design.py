"""Brasa's native palette and small, self-contained vector icons."""
from functools import lru_cache
from pathlib import Path

from PySide6.QtCore import Qt, QSize
from PySide6.QtGui import QIcon, QPixmap, QPainter, QColor, QPalette
from PySide6.QtSvg import QSvgRenderer
from PySide6.QtWidgets import QToolButton

ASSETS = Path(__file__).resolve().parent / "assets"
LOGO = str(ASSETS / "brasa.svg")
COLORS = {
    "Brasa": "#ff7951", "Mel": "#ffb54a", "Sol": "#ffda61", "Lima": "#b1de62",
    "Menta": "#5ee0ad", "Lago": "#5ddcd4", "Céu": "#6fcaff", "Anil": "#96aaff",
    "Íris": "#b794ff", "Orquídea": "#de94f9", "Rosa": "#ff8db7", "Coral": "#ff767d",
}
INK = "#17171e"
TEXT = "#f5f3fa"
SOFT = "#c9c9d5"
PRIVATE = "#c3a6ff"
SHAPES = {
    "back": "M20 12H4m7-7-7 7 7 7",
    "next": "M4 12h16m-7-7 7 7-7 7",
    "reload": "M20 10a8.2 8.2 0 1 0-.5 6M20 4v6h-6",
    "home": "M3 10.5 12 3l9 7.5V20a1 1 0 0 1-1 1h-5v-7H9v7H4a1 1 0 0 1-1-1z",
    "plus": "M5 12h14M12 5v14",
    "close": "M5.5 5.5l13 13m0-13-13 13",
    "search": "M17 10.5a6.8 6.8 0 1 0-13.6 0 6.8 6.8 0 0 0 13.6 0ZM15.5 15.5 21 21",
    "download": "M12 3v12m-5-5 5 5 5-5M4 16v3a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-3",
    "star": "M12 2.6l3 6.1 6.8 1-4.9 4.7 1.1 6.7-6-3.1-6 3.1 1.1-6.7-4.9-4.7 6.8-1z",
    "shield": "M12 2 3.8 5.4V11q0 6.4 8.2 11 8.2-4.6 8.2-11V5.4ZM8.4 11.8l2.5 2.6 4.8-5.1",
    "off": "M12 2 3.8 5.4V11q0 6.4 8.2 11 8.2-4.6 8.2-11V5.4ZM3 3l18 18",
    "menu": "M4 6h16M4 12h16M4 18h16",
    "tune": "M3 7h3m6 0h9M3 17h9m6 0h3M12 7a3 3 0 1 1-6 0 3 3 0 1 1 6 0Zm6 10a3 3 0 1 1-6 0 3 3 0 1 1 6 0Z",
    "hourglass": "M5 2.5h14m-14 19h14m-12 0v-3q0-3 5-6.5 5-3.5 5-6.5v-3m-10 0v3q0 3 5 6.5 5 3.5 5 6.5v3M8.5 7.5h7",
    "globe": "M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0ZM3 12h18M12 3Q4 12 12 21 20 12 12 3Z",
    "lock": "M6 10h12q2 0 2 2v7q0 2-2 2H6q-2 0-2-2v-7q0-2 2-2ZM8 10V7a4 4 0 0 1 8 0v3m-4 4v3",
    "history": "M4 10a8.5 8.5 0 1 1 .8 6M3 4v6h6m3-3v5l3 2",
    "pause": "M8.5 5.5v13M15.5 5.5v13",
    "sleep": "M19.5 14.5A8.5 8.5 0 0 1 9.5 4.2 8.5 8.5 0 1 0 19.5 14.5ZM15 4h5l-5 5h5",
    "sound": "M11 5 6 9H3v6h3l5 4ZM15.5 8.5a5 5 0 0 1 0 7M18.5 5.5a9 9 0 0 1 0 13",
    "muted": "M11 5 6 9H3v6h3l5 4ZM16 9l6 6M22 9l-6 6",
    "print": "M6 9V4h12v5M6 18H4a2 2 0 0 1-2-2v-5a2 2 0 0 1 2-2h16a2 2 0 0 1 2 2v5a2 2 0 0 1-2 2h-2M6 14h12v6H6Z",
    "fullscreen": "M3 9V4h6m6 0h6v5m0 6v5h-6m-6 0H3v-5",
    "up": "M5 15l7-7 7 7",
    "down": "M5 9l7 7 7-7",
    "timer": "M20 13a8 8 0 1 1-16 0 8 8 0 1 1 16 0Zm-8-4v4l2.5 1.5M10 2h4m4 4 2-2",
    "info": "M21 12a9 9 0 1 1-18 0 9 9 0 1 1 18 0ZM12 11v5m0-9v.4",
    "pin": "M15 4.5l4.5 4.5-2 2-1.5-1.5-3.6 3.6.7 3.2-1.4 1.4-3.7-3.7L4 19.5l5.5-5.5-3.7-3.7 1.4-1.4 3.2.7 3.6-3.6-1.5-1.5Z",
    "code": "M8.5 7 3.5 12l5 5M15.5 7l5 5-5 5M13.5 5l-3 14",
    "key": "M15.5 7.5a4.5 4.5 0 1 1-8.3 2.4L3 14v3h3v-2h2v-2h1.6A4.5 4.5 0 0 1 15.5 7.5ZM16 7.5h.01",
    "translate": "M4 6h9M8.5 4v2m-3 0c.6 3.2 2.4 5.8 5.5 7.5M11.5 6c-.8 3.2-2.8 5.8-6.5 7.5M13.5 19.5 17 11l3.5 8.5M14.7 17h4.6",
    "cloud": "M7 18h10a4 4 0 0 0 .8-7.9A5.5 5.5 0 0 0 7.2 8.4 4.2 4.2 0 0 0 7 18Z",
    "puzzle": "M10 3a2 2 0 1 1 4 0h4a1 1 0 0 1 1 1v4a2 2 0 1 1 0 4v4a1 1 0 0 1-1 1h-4a2 2 0 1 0-4 0H6a1 1 0 0 1-1-1v-4a2 2 0 1 0 0-4V4a1 1 0 0 1 1-1Z",
    "film": "M4 5h16a1 1 0 0 1 1 1v12a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1V6a1 1 0 0 1 1-1ZM10 9.5l5 2.5-5 2.5Z",
}


@lru_cache(maxsize=160)
def icon(key, color=SOFT, filled=False):
    if key == "logo":
        return QIcon(LOGO)
    fill = color if filled else "none"
    data = f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24">
    <path d="{SHAPES[key]}" fill="{fill}" stroke="{color}" stroke-width="1.9"
    stroke-linecap="round" stroke-linejoin="round"/></svg>"""
    return QIcon(render(data, 64))


def render(data, size):
    pixmap = QPixmap(size, size)
    pixmap.fill(Qt.transparent)
    painter = QPainter(pixmap)
    QSvgRenderer(data.encode()).render(painter)
    painter.end()
    return pixmap


def button(key, hint, slot, size=34, glyph=19):
    b = QToolButton()
    b.setIcon(icon(key))
    b.setIconSize(QSize(glyph, glyph))
    b.setFixedSize(size, size)
    b.setToolTip(hint)
    b.setAccessibleName(hint.split(" (")[0])
    b.setCursor(Qt.PointingHandCursor)
    b.clicked.connect(lambda checked=False: slot())
    return b


def apply_style(app, accent):
    palette = QPalette()
    for role, color in {
        "Window": INK, "WindowText": TEXT, "Text": TEXT, "Base": "#202029",
        "AlternateBase": "#262630", "Button": "#30303b", "ButtonText": TEXT,
        "Highlight": accent, "HighlightedText": INK, "Link": accent,
        "PlaceholderText": "#a8a8b7", "ToolTipBase": "#282834", "ToolTipText": TEXT,
    }.items():
        palette.setColor(getattr(QPalette.ColorRole, role), QColor(color))
    palette.setColor(QPalette.Disabled, QPalette.Text, QColor("#858596"))
    palette.setColor(QPalette.Disabled, QPalette.ButtonText, QColor("#858596"))
    app.setPalette(palette)
    app.setStyleSheet("""
        QDialog, QMessageBox { background:#17171e; }
        QToolTip { color:#fff; background:#282834; padding:5px; border:1px solid #434351; }
        QLabel { background:transparent; }
        QToolButton { background:transparent; border:none; border-radius:7px; padding:0; }
        QToolButton:hover, QToolButton:focus { background:rgba(180,180,210,32); }
        QToolButton:pressed { background:#424250; }
        QPushButton, QComboBox, QSpinBox, QLineEdit {
            background:#2b2b37; border:1px solid #40404d; border-radius:8px;
            padding:7px 11px; min-height:18px;
        }
        QPushButton:hover, QComboBox:hover { background:#383844; }
        QComboBox::drop-down { border:none; width:24px; }
        QPushButton:checked, QPushButton:focus, QComboBox:focus, QLineEdit:focus, QSpinBox:focus {
            border-color:ACCENT;
        }
        QPushButton[primary="true"]:enabled { color:#16161e; background:ACCENT; border-color:ACCENT; font-weight:600; }
        QPushButton[primary="true"]:enabled:hover { border-color:#fff; }
        QLineEdit { background:#202029; }
        QLineEdit#plain, QLineEdit#plain:focus {
            border:none; background:transparent; padding:0; margin:0; min-height:0;
        }
        QFrame#toolbar { background:#21212a; }
        QFrame#bookmarksBar { background:#21212a; border-top:1px solid #2d2d39; }
        QFrame#passwordBar { background:#21212a; border-top:1px solid #2d2d39; }
        QFrame#translateBar { background:#21212a; border-top:1px solid #2d2d39; }
        QFrame#bookmarksBar QToolButton { padding:2px 8px; border-radius:6px; font-size:12px; color:#d8d8e6; }
        QFrame#bookmarksBar QToolButton:hover { background:rgba(180,180,210,32); color:white; }
        QFrame#bar { background:#14141b; border-radius:19px; border:1px solid #373744; }
        QFrame#bar[editing="true"] { border:1px solid ACCENT; }
        QToolButton#meter { background:#302e35; border-radius:14px; padding:0 9px; font-size:12px; }
        QToolButton#meter:hover { background:#424250; }
        QTabBar#strip::tab { color:#bcbcc9; background:transparent; padding:0 10px; margin:0 1px;
            border-top-left-radius:9px; border-top-right-radius:9px; }
        QTabBar#strip::tab:hover { background:#1b1b23; }
        QTabBar#strip::tab:selected { background:#21212a; color:white; }
        QTabBar#strip::scroller { width:28px; }
        QTabBar#strip QToolButton { background:#22222c; }
        QTabWidget::pane { border:1px solid #383845; border-radius:8px; }
        QTabWidget QTabBar::tab, QTabBar#libraryTabs::tab { padding:9px 16px; border-bottom:2px solid transparent; }
        QTabWidget QTabBar::tab:selected, QTabBar#libraryTabs::tab:selected { color:ACCENT; border-bottom:2px solid ACCENT; }
        QMenu { padding:6px; background:#252530; border:1px solid #40404d; }
        QMenu::item { padding:7px 24px 7px 12px; border-radius:6px; }
        QMenu::item:selected { background:#414150; }
        QMenu::separator { height:1px; margin:5px 8px; background:#40404e; }
        QAbstractItemView { background:#202029; border:1px solid #383845; border-radius:8px; outline:none; }
        QHeaderView::section { padding:6px; background:#2b2b37; border:none; }
        QProgressBar { border:0; background:#383845; border-radius:3px; }
        QProgressBar::chunk { background:ACCENT; border-radius:3px; }
        QCheckBox { spacing:8px; }
        QDialog QCheckBox, QDialog QComboBox, QPushButton { font-size:13px; }
        QScrollBar:vertical { background:transparent; width:11px; }
        QScrollBar::handle:vertical { background:#535366; border-radius:5px; min-height:20px; }
        QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height:0; }
    """.replace("ACCENT", accent))
