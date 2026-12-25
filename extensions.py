"""Gerenciador de extensões Chrome/Chromium (Manifest V2/V3) via Qt WebEngine."""
from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
import re
import shutil
import tempfile

from PySide6.QtCore import (
    QCoreApplication, QEvent, QObject, QPoint, QSaveFile, QIODevice, QSize, Qt, QTimer, QUrl, Signal,
)
from PySide6.QtGui import QIcon, QPixmap
from PySide6.QtWebEngineCore import QWebEnginePage
from PySide6.QtWebEngineWidgets import QWebEngineView
from PySide6.QtWidgets import (
    QCheckBox, QDialog, QFileDialog, QFrame, QHBoxLayout, QLabel, QMessageBox,
    QPushButton, QScrollArea, QVBoxLayout, QWidget,
)
from shiboken6 import isValid

from design import button, icon
from widevine import extract_crx_or_zip

_MSG_RE = re.compile(r"__MSG_([A-Za-z0-9_@]+)__")
_MAX_MANIFEST_BYTES = 1024 * 1024


@dataclass(frozen=True)
class ExtensionMeta:
    ext_id: str
    name: str
    version: str
    description: str
    path: str
    enabled: bool
    loaded: bool
    error: str
    popup_url: str
    options_url: str
    icon_path: str
    permissions: tuple[str, ...]


def _load_locale_messages(ext_dir: Path, default_locale: str) -> dict[str, str]:
    locales_dir = ext_dir / "_locales"
    if not locales_dir.is_dir():
        return {}
    candidates = []
    for loc in ("pt_BR", "pt", default_locale, "en", "en_US"):
        if loc and re.fullmatch(r"[A-Za-z0-9_-]{2,20}", loc) and loc not in candidates:
            candidates.append(loc)
    merged: dict[str, str] = {}
    for loc in reversed(candidates):
        msg_file = locales_dir / loc / "messages.json"
        if not msg_file.is_file() or msg_file.stat().st_size > _MAX_MANIFEST_BYTES:
            continue
        try:
            raw = json.loads(msg_file.read_text(encoding="utf-8-sig"))
        except (OSError, ValueError):
            continue
        if isinstance(raw, dict):
            for k, v in raw.items():
                if isinstance(k, str) and isinstance(v, dict) and isinstance(v.get("message"), str):
                    merged[k.lower()] = v["message"]
    return merged


def _resolve_i18n(text: str, messages: dict[str, str]) -> str:
    if not text or "__MSG_" not in text or not messages:
        return text
    return _MSG_RE.sub(lambda m: messages.get(m.group(1).lower(), m.group(0)), text)


def _safe_rel_file(ext_root: Path, rel: str) -> Path | None:
    if not isinstance(rel, str) or not rel.strip():
        return None
    clean = rel.strip().lstrip("/")
    if "\\" in clean or "\x00" in clean or ".." in Path(clean).parts:
        return None
    try:
        resolved = (ext_root / clean).resolve(strict=True)
    except OSError:
        return None
    if not resolved.is_file() or not resolved.is_relative_to(ext_root):
        return None
    return resolved


def _pick_icon_path(ext_root: Path, manifest: dict) -> str:
    sources = []
    for section in ("action", "browser_action"):
        act = manifest.get(section)
        if isinstance(act, dict):
            default_icon = act.get("default_icon")
            if isinstance(default_icon, str):
                sources.append({48: default_icon})
            elif isinstance(default_icon, dict):
                sources.append(default_icon)
    icons = manifest.get("icons")
    if isinstance(icons, dict):
        sources.append(icons)
    preferred_sizes = (48, 32, 64, 128, 24, 16)
    for mapping in sources:
        parsed: dict[int, str] = {}
        for k, v in mapping.items():
            if isinstance(v, str):
                try:
                    parsed[int(k)] = v
                except (TypeError, ValueError):
                    parsed[48] = v
        for size in preferred_sizes:
            if size in parsed:
                found = _safe_rel_file(ext_root, parsed[size])
                if found:
                    return str(found)
        for _, rel in sorted(parsed.items(), reverse=True):
            found = _safe_rel_file(ext_root, rel)
            if found:
                return str(found)
    return ""


def validate_manifest_dir(folder: Path | str) -> dict:
    """Valida manifest.json em uma pasta de extensão antes de passar ao Qt WebEngine."""
    root = Path(folder)
    if not root.is_dir():
        raise ValueError("Pasta da extensão não encontrada.")
    mf = root / "manifest.json"
    if not mf.is_file():
        raise ValueError("Arquivo manifest.json não encontrado na pasta selecionada.")
    if mf.stat().st_size > _MAX_MANIFEST_BYTES:
        raise ValueError("Arquivo manifest.json excede o limite permitido.")
    try:
        data = json.loads(mf.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as exc:
        raise ValueError(f"manifest.json inválido: {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError("manifest.json deve conter um objeto JSON.")
    mv = data.get("manifest_version")
    if mv not in (2, 3):
        raise ValueError(f"Versão de manifesto não suportada ({mv}). Use Manifest V2 ou V3.")
    if not isinstance(data.get("name"), str) or not data["name"].strip():
        raise ValueError("manifest.json não define o nome da extensão.")
    return data


def read_extension_manifest(ext_dir: Path | str) -> dict:
    """Lê metadados (versão, descrição localizada, ícone, opções, permissões) de uma extensão."""
    try:
        root = Path(ext_dir).resolve(strict=True)
        mf = root / "manifest.json"
        if not mf.is_file() or mf.stat().st_size > _MAX_MANIFEST_BYTES:
            return {}
        data = json.loads(mf.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return {}
    if not isinstance(data, dict):
        return {}
    default_locale = str(data.get("default_locale") or "").strip()
    messages = _load_locale_messages(root, default_locale)
    name = _resolve_i18n(str(data.get("name") or "").strip(), messages)[:120]
    desc = _resolve_i18n(str(data.get("description") or "").strip(), messages)[:300]
    version = str(data.get("version") or "").strip()[:32]

    options_rel = ""
    opt_ui = data.get("options_ui")
    if isinstance(opt_ui, dict) and isinstance(opt_ui.get("page"), str):
        options_rel = opt_ui["page"]
    elif isinstance(data.get("options_page"), str):
        options_rel = data["options_page"]
    options_file = _safe_rel_file(root, options_rel) if options_rel else None
    options_rel_clean = options_file.relative_to(root).as_posix() if options_file else ""

    perms: list[str] = []
    for key in ("permissions", "host_permissions"):
        items = data.get(key)
        if isinstance(items, list):
            for p in items:
                if isinstance(p, str) and p.strip() and p not in perms:
                    perms.append(p.strip()[:80])

    return {
        "name": name,
        "description": desc,
        "version": version,
        "icon_path": _pick_icon_path(root, data),
        "options_rel": options_rel_clean,
        "permissions": tuple(perms[:16]),
    }


def extension_icon(icon_path: str, fallback_color: str = "#c9c9d5") -> QIcon:
    if icon_path:
        pix = QPixmap(icon_path)
        if not pix.isNull():
            return QIcon(pix.scaled(32, 32, Qt.AspectRatioMode.KeepAspectRatio,
                                    Qt.TransformationMode.SmoothTransformation))
    return icon("puzzle", fallback_color)


class ExtensionManager(QObject):
    """Gerencia instalação, persistência de estado e remoção via QWebEngineExtensionManager."""

    changed = Signal()
    notice = Signal(str)
    installError = Signal(str)
    extensionRemoved = Signal(str)
    extensionDisabled = Signal(str)

    def __init__(self, directory: Path, parent=None):
        super().__init__(parent)
        self.state_path = Path(directory) / "extensoes.json"
        self._enabled: dict[str, bool] = {}
        self._profile = None
        self._mgr = None
        self._pending_installs: list[Path | None] = []
        self._load_state()

    def _load_state(self):
        try:
            raw = json.loads(self.state_path.read_text(encoding="utf-8"))
        except (FileNotFoundError, OSError, ValueError):
            self._enabled = {}
            return
        enabled = raw.get("enabled") if isinstance(raw, dict) else None
        if isinstance(enabled, dict):
            self._enabled = {
                str(k): bool(v) for k, v in enabled.items()
                if isinstance(k, str) and len(k) <= 64 and isinstance(v, bool)
            }
        else:
            self._enabled = {}

    def _save_state(self):
        if not self._enabled:
            try:
                self.state_path.unlink(missing_ok=True)
            except OSError:
                pass
            return
        data = json.dumps({"enabled": self._enabled}, ensure_ascii=False, indent=2).encode("utf-8")
        out = QSaveFile(str(self.state_path))
        if out.open(QIODevice.OpenModeFlag.WriteOnly) and out.write(data) == len(data):
            out.commit()

    def _manager(self):
        if self._mgr is not None and isValid(self._mgr):
            return self._mgr
        if self._profile is not None and isValid(self._profile):
            mgr = self._profile.extensionManager()
            if mgr is not None and isValid(mgr):
                self._mgr = mgr
                return mgr
        self._mgr = None
        return None

    def has_known_extensions(self) -> bool:
        mgr = self._manager()
        if mgr is not None:
            return any(e.isInstalled() for e in mgr.extensions())
        return bool(self._enabled)

    def attach(self, profile):
        if profile is None or profile.isOffTheRecord() or self._profile is profile:
            return
        mgr = profile.extensionManager()
        if mgr is None:
            return
        self._profile = profile
        self._mgr = mgr
        mgr.loadFinished.connect(self._on_load_finished)
        mgr.installFinished.connect(self._on_install_finished)
        mgr.uninstallFinished.connect(self._on_uninstall_finished)
        self._sync_existing()

    def detach(self):
        if self._mgr is not None and isValid(self._mgr):
            for sig, slot in (
                (self._mgr.loadFinished, self._on_load_finished),
                (self._mgr.installFinished, self._on_install_finished),
                (self._mgr.uninstallFinished, self._on_uninstall_finished),
            ):
                try:
                    sig.disconnect(slot)
                except RuntimeError:
                    pass
        self._cleanup_staging()
        self._mgr = None
        self._profile = None

    def _cleanup_staging(self):
        for path in self._pending_installs:
            if path is not None:
                shutil.rmtree(path, ignore_errors=True)
        self._pending_installs.clear()

    def _find_fresh(self, ext_id: str):
        mgr = self._manager()
        if mgr is None or not ext_id:
            return None
        for info in mgr.extensions():
            if info.isInstalled() and info.id() == ext_id:
                return info
        return None

    def _apply_desired_state(self, ext_id: str, notify: bool = False):
        mgr = self._manager()
        if not isValid(self) or mgr is None:
            return
        fresh = self._find_fresh(ext_id)
        if fresh is None:
            return
        desired = self._enabled.get(ext_id, True)
        if fresh.isEnabled() != desired:
            mgr.setExtensionEnabled(fresh, desired)
        if notify:
            meta = self._to_meta(self._find_fresh(ext_id) or fresh)
            self.notice.emit(f"Extensão instalada: {meta.name}")
        self.changed.emit()

    def _sync_existing(self):
        mgr = self._manager()
        if mgr is None:
            return
        # Qt 6.11 loads persisted extensions disabled by default; restore user state off-stack.
        installed_ids = [e.id() for e in mgr.extensions() if e.isInstalled() and e.id()]
        for ext_id in installed_ids:
            QTimer.singleShot(0, lambda eid=ext_id: self._apply_desired_state(eid, notify=False))
        self.changed.emit()

    def _on_load_finished(self, info):
        if not info.isInstalled():
            return
        ext_id = info.id()
        if not ext_id:
            return
        # Defer setExtensionEnabled out of Qt's signal dispatch to avoid Qt 6.11 re-entrancy crash.
        QTimer.singleShot(0, lambda eid=ext_id: self._apply_desired_state(eid, notify=False))

    def _on_install_finished(self, info):
        if self._pending_installs:
            staging = self._pending_installs.pop(0)
            if staging is not None:
                shutil.rmtree(staging, ignore_errors=True)
        err = info.error()
        if err:
            self.installError.emit(f"Não foi possível instalar a extensão: {err}")
            return
        ext_id = info.id()
        if ext_id:
            self._enabled[ext_id] = True
            self._save_state()
            # Defer setExtensionEnabled out of installFinished to avoid Qt 6.11 segfault.
            QTimer.singleShot(0, lambda eid=ext_id: self._apply_desired_state(eid, notify=True))
        else:
            self.changed.emit()

    def _on_uninstall_finished(self, info):
        ext_id = info.id()
        err = info.error()
        if err:
            self.installError.emit(f"Não foi possível remover a extensão: {err}")
            return
        if ext_id in self._enabled:
            del self._enabled[ext_id]
            self._save_state()
        self.notice.emit("Extensão removida.")
        self.changed.emit()

    def _to_meta(self, info) -> ExtensionMeta:
        ext_id = info.id()
        path = info.path()
        mf = read_extension_manifest(path) if path else {}
        name = mf.get("name") or info.name() or ext_id
        desc = mf.get("description") or info.description() or ""
        popup = info.actionPopupUrl().toString() if info.actionPopupUrl().isValid() else ""
        opt_rel = mf.get("options_rel") or ""
        options_url = f"chrome-extension://{ext_id}/{opt_rel}" if (ext_id and opt_rel) else ""
        return ExtensionMeta(
            ext_id=ext_id,
            name=name,
            version=mf.get("version") or "",
            description=desc,
            path=path,
            enabled=bool(info.isEnabled()),
            loaded=bool(info.isLoaded()),
            error=str(info.error() or ""),
            popup_url=popup,
            options_url=options_url,
            icon_path=mf.get("icon_path") or "",
            permissions=tuple(mf.get("permissions") or ()),
        )

    def list_extensions(self) -> list[ExtensionMeta]:
        mgr = self._manager()
        if mgr is None:
            return []
        items = [self._to_meta(e) for e in mgr.extensions() if e.isInstalled()]
        items.sort(key=lambda m: m.name.casefold())
        return items

    def get_extension(self, ext_id: str) -> ExtensionMeta | None:
        fresh = self._find_fresh(ext_id)
        return self._to_meta(fresh) if fresh is not None else None

    def install_folder(self, folder: Path | str):
        mgr = self._manager()
        if mgr is None:
            raise RuntimeError("Perfil normal ainda não inicializado.")
        src = Path(folder)
        validate_manifest_dir(src)
        self._pending_installs.append(None)
        mgr.installExtension(str(src))

    def install_package(self, archive: Path | str):
        mgr = self._manager()
        if mgr is None:
            raise RuntimeError("Perfil normal ainda não inicializado.")
        staging = Path(tempfile.mkdtemp(prefix="brasa-ext-"))
        try:
            unpacked = extract_crx_or_zip(Path(archive), staging, require_manifest=True)
            validate_manifest_dir(unpacked)
        except Exception:
            shutil.rmtree(staging, ignore_errors=True)
            raise
        self._pending_installs.append(staging)
        mgr.installExtension(str(unpacked))

    def set_enabled(self, ext_id: str, enabled: bool) -> bool:
        mgr = self._manager()
        fresh = self._find_fresh(ext_id)
        if mgr is None or fresh is None:
            return False
        want = bool(enabled)
        if not want:
            self.extensionDisabled.emit(ext_id)
            QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
        mgr.setExtensionEnabled(fresh, want)
        self._enabled[ext_id] = want
        self._save_state()
        self.changed.emit()
        return True

    def uninstall(self, ext_id: str) -> bool:
        mgr = self._manager()
        fresh = self._find_fresh(ext_id)
        if mgr is None or fresh is None:
            return False
        self.extensionRemoved.emit(ext_id)
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
        mgr.uninstallExtension(fresh)
        return True


class _ExtensionPage(QWebEnginePage):
    """Restringe popup/opções à própria extensão e abre links HTTP(S) em nova aba."""

    openExternal = Signal(str)
    openInternal = Signal(str)

    def __init__(self, profile, ext_id: str, parent=None):
        super().__init__(profile, parent)
        self._ext_id = ext_id
        self.newWindowRequested.connect(self._on_new_window)

    def _on_new_window(self, request):
        url = request.requestedUrl()
        if url.scheme() == "chrome-extension" and url.host() == self._ext_id:
            self.openInternal.emit(url.toString(QUrl.ComponentFormattingOption.FullyEncoded))
        elif url.scheme() in ("http", "https") and url.host() and "@" not in url.authority():
            self.openExternal.emit(url.toString(QUrl.ComponentFormattingOption.FullyEncoded))

    def acceptNavigationRequest(self, url, kind, main_frame):
        if not main_frame:
            return super().acceptNavigationRequest(url, kind, main_frame)
        if url.scheme() == "chrome-extension" and url.host() == self._ext_id:
            return True
        if url.scheme() in ("http", "https") and url.host() and "@" not in url.authority():
            self.openExternal.emit(url.toString(QUrl.ComponentFormattingOption.FullyEncoded))
            return False
        return url.toString() == "about:blank"


class ExtensionPopup(QFrame):
    """Card flutuante Wayland-nativo para exibir actionPopupUrl() de uma extensão."""

    openUrl = Signal(str)
    openInternal = Signal(str, str)
    closed = Signal()

    def __init__(self, parent):
        super().__init__(parent)
        self.setObjectName("extensionPopup")
        self.setStyleSheet(
            "QFrame#extensionPopup { background:#202029; border:1px solid #434351; border-radius:10px; }"
        )
        self.ext_id = ""
        self._view: QWebEngineView | None = None
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)

        head = QFrame(self)
        head.setStyleSheet("background:#262632; border-top-left-radius:9px; border-top-right-radius:9px;")
        hrow = QHBoxLayout(head)
        hrow.setContentsMargins(10, 6, 6, 6)
        hrow.setSpacing(8)
        self._title = QLabel()
        self._title.setTextFormat(Qt.TextFormat.PlainText)
        self._title.setStyleSheet("font-weight:600; font-size:12px;")
        hrow.addWidget(self._title, 1)
        hrow.addWidget(button("close", "Fechar popup (Esc)", self.dismiss, 24, 14))
        layout.addWidget(head)

        self._body = QVBoxLayout()
        self._body.setContentsMargins(0, 0, 0, 0)
        layout.addLayout(self._body, 1)
        self.hide()

    def present(self, meta: ExtensionMeta, profile, anchor: QWidget, root: QWidget):
        self._clear_view()
        self.ext_id = meta.ext_id
        self._title.setText(meta.name)
        view = QWebEngineView(self)
        page = _ExtensionPage(profile, meta.ext_id, view)
        page.openExternal.connect(self.openUrl.emit)
        page.openInternal.connect(lambda u, eid=meta.ext_id: self.openInternal.emit(eid, u))
        page.windowCloseRequested.connect(self.dismiss)
        view.setPage(page)
        self._body.addWidget(view, 1)
        self._view = view
        view.load(QUrl(meta.popup_url))
        self.place(anchor, root)
        self.show()
        self.raise_()
        view.setFocus()

    def place(self, anchor: QWidget, root: QWidget):
        w = min(400, max(280, root.width() - 24))
        h = min(520, max(240, root.height() - 90))
        if anchor and anchor.isVisible():
            pos = anchor.mapTo(root, QPoint(anchor.width() - w, anchor.height() + 6))
            x = max(12, min(pos.x(), root.width() - w - 12))
            y = max(48, min(pos.y(), root.height() - h - 12))
        else:
            x = max(12, root.width() - w - 16)
            y = 86
        self.setGeometry(x, y, w, h)

    def _clear_view(self):
        if self._view is not None:
            self._view.stop()
            self._body.removeWidget(self._view)
            self._view.deleteLater()
            self._view = None
        self.ext_id = ""

    def dismiss(self):
        was_visible = self.isVisible()
        self.hide()
        self._clear_view()
        if was_visible:
            self.closed.emit()


class ExtensionOptionsDialog(QDialog):
    """Janela dedicada para options_page / options_ui.page de uma extensão."""

    openUrl = Signal(str)

    def __init__(self, meta: ExtensionMeta, profile, parent=None, url: str = ""):
        super().__init__(parent)
        self.ext_id = meta.ext_id
        self.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose, True)
        self.setWindowTitle(f"Opções — {meta.name}")
        self.resize(760, 560)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        self.view = QWebEngineView(self)
        page = _ExtensionPage(profile, meta.ext_id, self.view)
        page.openExternal.connect(self.openUrl.emit)
        page.windowCloseRequested.connect(self.close)
        self.view.setPage(page)
        layout.addWidget(self.view, 1)
        self.view.load(QUrl(url or meta.options_url))

    def closeEvent(self, event):
        if isValid(self.view):
            self.view.stop()
        super().closeEvent(event)


class ExtensionsDialog(QDialog):
    """Gerenciador completo de extensões instaladas no perfil normal."""

    openPopupRequested = Signal(str)
    openOptionsRequested = Signal(str)

    def __init__(self, manager: ExtensionManager, ensure_profile, parent=None):
        super().__init__(parent)
        self.manager = manager
        self._ensure_profile = ensure_profile
        self.setWindowTitle("Extensões do Brasa")
        self.setMinimumSize(620, 480)

        box = QVBoxLayout(self)
        box.setContentsMargins(22, 18, 22, 18)
        box.setSpacing(12)

        top = QHBoxLayout()
        title = QLabel("Extensões")
        title.setStyleSheet("font-size:18px; font-weight:650;")
        top.addWidget(title)
        top.addStretch()
        self.install_pkg_btn = QPushButton("Instalar .crx / .zip…")
        self.install_pkg_btn.setProperty("primary", True)
        self.install_pkg_btn.setAutoDefault(False)
        self.install_pkg_btn.clicked.connect(self._pick_package)
        self.install_dir_btn = QPushButton("Instalar pasta…")
        self.install_dir_btn.setAutoDefault(False)
        self.install_dir_btn.clicked.connect(self._pick_folder)
        top.addWidget(self.install_dir_btn)
        top.addWidget(self.install_pkg_btn)
        box.addLayout(top)

        self.scroll = QScrollArea(self)
        self.scroll.setWidgetResizable(True)
        self.scroll.setFrameShape(QFrame.Shape.NoFrame)
        self._container = QWidget()
        self._list_layout = QVBoxLayout(self._container)
        self._list_layout.setContentsMargins(0, 0, 4, 0)
        self._list_layout.setSpacing(10)
        self.scroll.setWidget(self._container)
        box.addWidget(self.scroll, 1)

        note = QLabel(
            "Compatível com extensões Chrome/Chromium (Manifest V2/V3) via Qt WebEngine. "
            "Extensões ficam automaticamente isoladas e desativadas em abas temporárias."
        )
        note.setWordWrap(True)
        note.setStyleSheet("color:#bcbccc; font-size:12px;")
        box.addWidget(note)

        footer = QHBoxLayout()
        footer.addStretch()
        close_btn = QPushButton("Fechar")
        close_btn.setAutoDefault(False)
        close_btn.clicked.connect(self.close)
        footer.addWidget(close_btn)
        box.addLayout(footer)

        self.manager.changed.connect(self.refresh)
        self.manager.installError.connect(self._show_error)

    def present(self):
        self._ensure_profile()
        self.refresh()
        self.show()
        self.raise_()
        self.activateWindow()

    def _show_error(self, msg: str):
        if self.isVisible():
            QMessageBox.warning(self, "Extensões", msg)

    def _pick_folder(self):
        self._ensure_profile()
        chosen = QFileDialog.getExistingDirectory(self, "Selecionar pasta da extensão", str(Path.home()))
        if not chosen:
            return
        try:
            self.manager.install_folder(chosen)
        except (ValueError, RuntimeError, OSError) as exc:
            QMessageBox.warning(self, "Instalar extensão", str(exc))

    def _pick_package(self):
        self._ensure_profile()
        chosen, _ = QFileDialog.getOpenFileName(
            self, "Selecionar pacote de extensão", str(Path.home()),
            "Pacotes de extensão (*.crx *.zip);;Todos os arquivos (*)",
        )
        if not chosen:
            return
        try:
            self.manager.install_package(chosen)
        except (ValueError, RuntimeError, OSError) as exc:
            QMessageBox.warning(self, "Instalar extensão", str(exc))

    def _confirm_remove(self, meta: ExtensionMeta):
        ans = QMessageBox.question(
            self, "Remover extensão",
            f"Remover “{meta.name}” permanentemente do Brasa?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if ans == QMessageBox.StandardButton.Yes:
            self.manager.uninstall(meta.ext_id)

    def refresh(self):
        while self._list_layout.count():
            item = self._list_layout.takeAt(0)
            w = item.widget()
            if w is not None:
                w.hide()
                w.deleteLater()
        items = self.manager.list_extensions()
        if not items:
            empty = QLabel("Nenhuma extensão instalada.\nUse “Instalar .crx / .zip…” ou “Instalar pasta…” para começar.")
            empty.setAlignment(Qt.AlignmentFlag.AlignCenter)
            empty.setStyleSheet("color:#9c9cb0; padding:36px;")
            self._list_layout.addWidget(empty)
            self._list_layout.addStretch()
            return
        for meta in items:
            card = QFrame()
            card.setStyleSheet("QFrame { background:#202029; border:1px solid #383845; border-radius:10px; }")
            cl = QVBoxLayout(card)
            cl.setContentsMargins(14, 12, 14, 12)
            cl.setSpacing(6)

            head = QHBoxLayout()
            head.setSpacing(10)
            ico_lbl = QLabel()
            ico_lbl.setFixedSize(32, 32)
            ico_lbl.setPixmap(extension_icon(meta.icon_path).pixmap(QSize(28, 28)))
            head.addWidget(ico_lbl)

            title_col = QVBoxLayout()
            title_col.setSpacing(2)
            ver = f"  v{meta.version}" if meta.version else ""
            name_lbl = QLabel(f"{meta.name}{ver}")
            name_lbl.setTextFormat(Qt.TextFormat.PlainText)
            name_lbl.setStyleSheet("font-weight:600; font-size:14px;")
            title_col.addWidget(name_lbl)
            id_lbl = QLabel(f"ID: {meta.ext_id}")
            id_lbl.setTextFormat(Qt.TextFormat.PlainText)
            id_lbl.setStyleSheet("color:#9393a8; font-size:11px;")
            title_col.addWidget(id_lbl)
            head.addLayout(title_col, 1)

            toggle = QCheckBox("Ativada")
            toggle.setChecked(meta.enabled)
            toggle.toggled.connect(lambda checked, eid=meta.ext_id: self.manager.set_enabled(eid, checked))
            head.addWidget(toggle)
            cl.addLayout(head)

            if meta.description:
                desc = QLabel(meta.description)
                desc.setTextFormat(Qt.TextFormat.PlainText)
                desc.setWordWrap(True)
                desc.setStyleSheet("color:#cfcfe0; font-size:12px;")
                cl.addWidget(desc)
            if meta.permissions:
                perm_txt = ", ".join(meta.permissions[:8]) + ("…" if len(meta.permissions) > 8 else "")
                perm = QLabel(f"Permissões: {perm_txt}")
                perm.setTextFormat(Qt.TextFormat.PlainText)
                perm.setWordWrap(True)
                perm.setStyleSheet("color:#9a9ab0; font-size:11px;")
                cl.addWidget(perm)
            if meta.error:
                err_lbl = QLabel(f"Erro: {meta.error}")
                err_lbl.setTextFormat(Qt.TextFormat.PlainText)
                err_lbl.setWordWrap(True)
                err_lbl.setStyleSheet("color:#ff8f7d; font-size:12px;")
                cl.addWidget(err_lbl)

            row = QHBoxLayout()
            row.setSpacing(8)
            if meta.popup_url:
                pop_btn = QPushButton("Abrir popup")
                pop_btn.setAutoDefault(False)
                pop_btn.setEnabled(meta.enabled)
                pop_btn.clicked.connect(lambda checked=False, eid=meta.ext_id: self.openPopupRequested.emit(eid))
                row.addWidget(pop_btn)
            if meta.options_url:
                opt_btn = QPushButton("Opções…")
                opt_btn.setAutoDefault(False)
                opt_btn.setEnabled(meta.enabled)
                opt_btn.clicked.connect(lambda checked=False, eid=meta.ext_id: self.openOptionsRequested.emit(eid))
                row.addWidget(opt_btn)
            row.addStretch()
            rem_btn = QPushButton("Remover")
            rem_btn.setAutoDefault(False)
            rem_btn.clicked.connect(lambda checked=False, m=meta: self._confirm_remove(m))
            row.addWidget(rem_btn)
            cl.addLayout(row)

            self._list_layout.addWidget(card)
        self._list_layout.addStretch()
