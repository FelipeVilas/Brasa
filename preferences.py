"""Local preferences, shortcut editor and the preferences dialog."""
import json
from pathlib import Path
import re

from PySide6.QtCore import Qt, QSaveFile, QIODevice, QStandardPaths, QUrl
from PySide6.QtWidgets import (
    QButtonGroup, QCheckBox, QComboBox, QDialog, QFileDialog, QFormLayout, QGridLayout,
    QHBoxLayout, QLabel, QLineEdit, QMessageBox, QPushButton, QVBoxLayout,
)

from design import COLORS
from engine import address, DNS_CHOICES, SEARCH_ENGINES, set_dns
from translator import DEFAULT_LIBRETRANSLATE_URL, LANGUAGES, TRANSLATE_PROVIDERS, validate_translate_url
from widevine import validate_widevine_path_str

LIMITS = {"Sem limite": 0, "512 MiB": 512, "1 GiB": 1024, "2 GiB": 2048,
          "4 GiB": 4096, "8 GiB": 8192, "16 GiB": 16384}
DURATIONS = {f"{n} minutos": n for n in (5, 10, 15, 20, 30, 45, 60)}
DEFAULTS = {
    "provider": "DuckDuckGo", "dns": "Sistema", "filter": True, "restore": True,
    "download_dir": "", "ask_download": False, "bookmarks_bar": False, "passwords": True,
    "translate_provider": "Google", "translate_lang": "pt", "translate_offer": True, "translate_url": "",
    "widevine": False, "widevine_path": "",
    "accent": "Brasa", "wallpaper": True, "shortcuts": True,
    "minutes": "15 minutos", "limit": "Sem limite",
    "links": [["YouTube", "https://www.youtube.com/"], ["GitHub", "https://github.com/"],
              ["Gmail", "https://mail.google.com/"], ["Wikipédia", "https://pt.wikipedia.org/"]],
}
SYNCABLE_OPTION_KEYS = tuple(k for k in DEFAULTS if k not in ("download_dir", "widevine_path"))


def validate_options_dict(data: dict, source: str = "preferências") -> dict:
    if not isinstance(data, dict):
        raise RuntimeError(f"Formato inválido em {source}.")
    options = {**DEFAULTS, **data}
    for key, values in (("provider", SEARCH_ENGINES), ("dns", DNS_CHOICES),
                        ("accent", COLORS), ("minutes", DURATIONS), ("limit", LIMITS),
                        ("translate_provider", TRANSLATE_PROVIDERS), ("translate_lang", LANGUAGES)):
        if options[key] not in values:
            raise RuntimeError(f"Valor inválido para {key} em {source}.")
    for key in ("filter", "restore", "wallpaper", "shortcuts", "ask_download",
                "bookmarks_bar", "passwords", "translate_offer", "widevine"):
        if not isinstance(options[key], bool):
            raise RuntimeError(f"Valor inválido para {key} em {source}.")
    try:
        options["translate_url"] = validate_translate_url(options["translate_url"])
    except ValueError as exc:
        raise RuntimeError(f"{exc} ({source})") from exc
    try:
        options["widevine_path"] = validate_widevine_path_str(options["widevine_path"])
    except ValueError as exc:
        raise RuntimeError(f"{exc} ({source})") from exc
    dl_dir = options["download_dir"]
    if not isinstance(dl_dir, str) or re.search(r"[\x00-\x1f\x7f]", dl_dir) or (
            dl_dir and not Path(dl_dir).is_absolute()):
        raise RuntimeError(f"Pasta de downloads inválida em {source}.")
    links = options["links"]
    if not isinstance(links, list) or len(links) > 6:
        raise RuntimeError(f"Atalhos inválidos em {source}.")
    clean = []
    for item in links:
        if not (isinstance(item, list) and len(item) == 2
                and all(isinstance(part, str) for part in item)):
            raise RuntimeError(f"Atalhos inválidos em {source}.")
        url = QUrl(item[1])
        if (not url.isValid() or url.scheme() not in ("http", "https")
                or not url.host() or "@" in url.authority()):
            raise RuntimeError(f"Endereço de atalho inválido em {source}.")
        clean.append([item[0][:36], url.toString(QUrl.FullyEncoded)])
    options["links"] = clean
    return options


def default_download_dir():
    location = QStandardPaths.writableLocation(QStandardPaths.StandardLocation.DownloadLocation)
    return Path(location) if location else Path.home() / "Downloads"


def read_options(path):
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        data = {}
    except (ValueError, OSError) as exc:
        raise RuntimeError(f"Não foi possível ler {path}.\n{exc}") from exc
    return validate_options_dict(data, str(path))


def write_options(path, options):
    data = json.dumps(options, ensure_ascii=False, indent=2).encode()
    out = QSaveFile(str(path))
    if not out.open(QIODevice.WriteOnly) or out.write(data) != len(data) or not out.commit():
        raise OSError(out.errorString())


def read_session(path):
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (FileNotFoundError, ValueError, OSError):
        return [], 0
    if not isinstance(data, dict) or not isinstance(data.get("tabs"), list):
        return [], 0
    clean = []
    for item in data["tabs"][:30]:
        if not (isinstance(item, list) and len(item) in (2, 3)
                and isinstance(item[0], str) and isinstance(item[1], str)):
            continue
        pinned = item[2] if len(item) == 3 else False
        if not isinstance(pinned, bool):
            continue
        url = QUrl(item[1])
        if (not url.isValid() or url.scheme() not in ("http", "https")
                or not url.host() or "@" in url.authority()):
            continue
        clean.append((" ".join(item[0].split())[:180], url.toString(QUrl.FullyEncoded), pinned))
    active = data.get("active", 0)
    if not isinstance(active, int) or isinstance(active, bool) or not (0 <= active < len(clean)):
        active = 0
    if clean:
        order = sorted(range(len(clean)), key=lambda i: not clean[i][2])
        active = order.index(active)
        clean = [clean[i] for i in order]
    return clean, active


def write_session(path, tabs, active=0):
    if not tabs:
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass
        return
    saved = []
    for item in tabs[:30]:
        title, url = item[0], item[1]
        pinned = bool(item[2]) if len(item) > 2 else False
        saved.append([title[:180], url, pinned])
    index = active if 0 <= active < len(saved) else 0
    write_options(path, {"active": index, "tabs": saved})


def heading(text):
    label = QLabel(text)
    label.setStyleSheet("font-size:18px; font-weight:650;")
    return label


def note(text):
    label = QLabel(text)
    label.setWordWrap(True)
    label.setStyleSheet("color:#bcbccc; font-size:12px;")
    return label


def footer(layout, dialog):
    row = QHBoxLayout()
    row.addStretch()
    cancel = QPushButton("Cancelar")
    cancel.clicked.connect(dialog.reject)
    row.addWidget(cancel)
    save = QPushButton("Salvar")
    save.setProperty("primary", True)
    save.setDefault(True)
    save.clicked.connect(dialog.accept)
    row.addWidget(save)
    layout.addLayout(row)


class Preferences(QDialog):
    def __init__(self, options, parent):
        super().__init__(parent)
        self.options = options.copy()
        self.setWindowTitle("Personalizar o Brasa")
        self.setMinimumWidth(460)
        box = QVBoxLayout(self)
        box.setContentsMargins(24, 20, 24, 20)
        box.setSpacing(12)
        box.addWidget(heading("Aparência"))
        self.group = QButtonGroup(self)
        swatches = QGridLayout()
        swatches.setSpacing(6)
        for i, (name, color) in enumerate(COLORS.items()):
            b = QPushButton()
            b.setFixedSize(28, 28)
            b.setToolTip(name)
            b.setAccessibleName(name)
            b.setCheckable(True)
            b.setAutoDefault(False)
            b.setCursor(Qt.PointingHandCursor)
            b.setStyleSheet(f"QPushButton {{ background:{color}; padding:0; border-radius:12px;"
                            "border:3px solid #17171e; } QPushButton:checked { border-color:white; }"
                            "QPushButton:hover { border-color:#a6a6bc; }")
            self.group.addButton(b, i)
            b.setChecked(name == options["accent"])
            swatches.addWidget(b, 0, i)
        box.addLayout(swatches)
        self.fields = {}
        for key, text in (("wallpaper", "Exibir a paisagem vulcânica"),
                          ("shortcuts", "Mostrar atalhos na página inicial"),
                          ("bookmarks_bar", "Mostrar barra de favoritos")):
            box.addWidget(self.check(key, text))
        box.addSpacing(4)
        box.addWidget(heading("Navegação"))
        form = QFormLayout()
        form.setHorizontalSpacing(24)
        form.setVerticalSpacing(10)
        form.setFieldGrowthPolicy(QFormLayout.AllNonFixedFieldsGrow)
        for key, text, items in (
            ("provider", "Mecanismo de busca", SEARCH_ENGINES),
            ("minutes", "Duração das novas abas privadas", DURATIONS),
            ("dns", "DNS do navegador", DNS_CHOICES),
            ("limit", "Suspender abas acima de", LIMITS),
            ("translate_provider", "Tradução integrada", TRANSLATE_PROVIDERS),
        ):
            field = QComboBox()
            field.addItems(list(items))
            field.setCurrentText(options[key])
            form.addRow(text, field)
            self.fields[key] = field
        self.translate_lang_box = QComboBox()
        for code, label in LANGUAGES.items():
            self.translate_lang_box.addItem(label, code)
        lang_idx = self.translate_lang_box.findData(options["translate_lang"])
        if lang_idx >= 0:
            self.translate_lang_box.setCurrentIndex(lang_idx)
        form.addRow("Idioma da tradução", self.translate_lang_box)
        self.translate_url_edit = QLineEdit(options["translate_url"])
        self.translate_url_edit.setPlaceholderText(DEFAULT_LIBRETRANSLATE_URL)
        self.translate_url_label = QLabel("Servidor LibreTranslate")
        form.addRow(self.translate_url_label, self.translate_url_edit)
        self.fields["translate_provider"].currentTextChanged.connect(self._sync_translate_fields)
        self._sync_translate_fields(options["translate_provider"])
        self._download_dir = options["download_dir"]
        dl_row = QHBoxLayout()
        dl_row.setSpacing(6)
        self.dl_path = QLineEdit(self._download_dir or str(default_download_dir()))
        self.dl_path.setReadOnly(True)
        choose = QPushButton("Escolher…")
        choose.setAutoDefault(False)
        choose.clicked.connect(self._choose_download_dir)
        dl_row.addWidget(self.dl_path, 1)
        dl_row.addWidget(choose)
        form.addRow("Pasta de downloads", dl_row)
        box.addLayout(form)
        box.addWidget(note("Os provedores de DNS usam HTTPS. “Sistema” mantém o DNS do Linux. "
                           "Abas suspensas recarregam ao voltar; abas temporárias sempre perguntam onde salvar."))
        box.addWidget(self.check("filter", "Bloquear redes conhecidas de anúncios e rastreadores"))
        box.addWidget(self.check("restore", "Reabrir abas normais da última sessão"))
        box.addWidget(self.check("ask_download", "Perguntar sempre onde salvar downloads"))
        box.addWidget(self.check("passwords", "Oferecer para salvar e preencher senhas"))
        box.addWidget(self.check("translate_offer", "Oferecer tradução em páginas de outros idiomas"))
        box.addSpacing(4)
        footer(box, self)

    def _sync_translate_fields(self, provider):
        is_lt = provider == "LibreTranslate"
        self.translate_url_label.setVisible(is_lt)
        self.translate_url_edit.setVisible(is_lt)
        self.translate_lang_box.setEnabled(provider != "Desativado")

    def _choose_download_dir(self):
        start = self._download_dir or str(default_download_dir())
        chosen = QFileDialog.getExistingDirectory(self, "Escolher pasta de downloads", start)
        if chosen:
            self._download_dir = chosen
            self.dl_path.setText(chosen)

    def check(self, key, text):
        field = QCheckBox(text)
        field.setChecked(self.options[key])
        self.fields[key] = field
        return field

    def accept(self):
        dns = self.fields["dns"].currentText()
        if dns != self.options["dns"] and not set_dns(dns):
            QMessageBox.warning(self, "DNS", "O Qt recusou o provedor de DNS selecionado.")
            return
        is_lt = self.fields["translate_provider"].currentText() == "LibreTranslate"
        raw_turl = self.translate_url_edit.text().strip() if is_lt else self.options["translate_url"]
        try:
            clean_turl = validate_translate_url(raw_turl)
        except ValueError as exc:
            QMessageBox.warning(self, "Tradução", str(exc))
            return
        for key, field in self.fields.items():
            self.options[key] = field.isChecked() if isinstance(field, QCheckBox) else field.currentText()
        self.options["translate_lang"] = self.translate_lang_box.currentData() or "pt"
        self.options["translate_url"] = clean_turl
        self.options["download_dir"] = self._download_dir
        self.options["accent"] = list(COLORS)[self.group.checkedId()]
        super().accept()


class ShortcutEditor(QDialog):
    def __init__(self, parent, link=None):
        super().__init__(parent)
        self.setMinimumWidth(390)
        self.setWindowTitle("Editar atalho" if link else "Adicionar atalho")
        box = QVBoxLayout(self)
        box.setContentsMargins(22, 20, 22, 20)
        box.setSpacing(10)
        self.label = QLineEdit(link[0] if link else "")
        self.label.setMaxLength(36)
        self.url = QLineEdit(link[1] if link else "")
        self.url.setPlaceholderText("https://exemplo.com")
        box.addWidget(QLabel("Nome"))
        box.addWidget(self.label)
        box.addWidget(QLabel("Endereço do site"))
        box.addWidget(self.url)
        box.addSpacing(6)
        footer(box, self)

    def accept(self):
        raw = self.url.text().strip()
        try:
            url = address(raw)
            if address(raw, "DuckDuckGo") != address(raw, "Google"):
                raise ValueError("Digite o endereço completo do site.")
        except ValueError as e:
            QMessageBox.warning(self, "Atalho", str(e))
            return
        self.link = [(self.label.text().strip() or url.host())[:36], url.toString(QUrl.FullyEncoded)]
        super().accept()
