"""Main window and user actions for Brasa."""
from html import escape
import json
from pathlib import Path
import re
from threading import Thread
from time import monotonic, time
import unicodedata

from PySide6.QtCore import (
    QEvent, QLibraryInfo, QModelIndex, QPoint, QSignalBlocker, QStandardPaths, QTimer, Qt, QUrl, Signal,
)
from PySide6.QtGui import QAction, QKeySequence, QShortcut, QStandardItem, QStandardItemModel
from PySide6.QtWidgets import (
    QApplication, QDialog, QFileDialog, QFormLayout, QHBoxLayout, QLabel, QLineEdit, QListWidget,
    QListWidgetItem, QMainWindow, QMenu, QMessageBox, QPlainTextEdit, QPushButton, QStackedWidget,
    QTabBar, QTabWidget, QVBoxLayout, QWidget,
)
from PySide6.QtWebChannel import QWebChannel
from PySide6.QtWebEngineCore import (
    QWebEngineFileSystemAccessRequest, QWebEngineNewWindowRequest, QWebEnginePage,
    QWebEnginePermission, QWebEngineScript, qWebEngineChromiumVersion,
)
from PySide6.QtWebEngineWidgets import QWebEngineView
from shiboken6 import isValid

from adblock import (
    AdblockDialog, AdblockManager, _SURVEY_DOM_JS, cosmetic_css_js, normalize_host,
    remove_cosmetic_js,
)
from chrome import Chrome, SUGGESTION_FAV, SUGGESTION_TITLE, SUGGESTION_URL, SuggestionPopup
from design import COLORS, PRIVATE, SOFT, apply_style, button, icon
from downloads import DownloadManager
from engine import address, memory_mib, search_url, set_dns
from extensions import (
    ExtensionManager, ExtensionOptionsDialog, ExtensionPopup, ExtensionsDialog, extension_icon,
)
from home import Home
from library import Library, LibraryDialog
from pages import Page, Profiles, State, Tab
from passwords import (
    AutofillPopup, CredentialEditorDialog, PasswordBridge, PasswordDialog, PasswordStore,
    VaultError, copy_secret, credential_origin, ensure_vault_unlocked, fill_credentials_js,
    generate_password, is_secure_origin,
)
from preferences import (
    DURATIONS, LIMITS, Preferences, read_options, read_session, write_options, write_session,
)
from sync import SyncDialog, SyncManager, build_local_sync_snapshot, extract_synced_options
from translator import (
    SelectionTranslateCard, TranslationJob, _DETECT_PAGE_JS, _EXTRACT_DOM_JS, _RESTORE_DOM_JS,
    apply_dom_js, detect_language, language_name, same_language,
)
from widevine import create_widevine_dialog

_Perm = QWebEnginePermission.PermissionType
_PERMISSIONS = {
    _Perm.MediaAudioCapture: "usar o microfone",
    _Perm.MediaVideoCapture: "usar a câmera",
    _Perm.MediaAudioVideoCapture: "usar a câmera e o microfone",
    _Perm.DesktopVideoCapture: "compartilhar a tela",
    _Perm.DesktopAudioVideoCapture: "compartilhar a tela e o áudio",
    _Perm.Geolocation: "acessar sua localização",
    _Perm.Notifications: "exibir notificações",
    _Perm.ClipboardReadWrite: "ler e gravar na área de transferência",
}


def _fold(text: str) -> str:
    return "".join(c for c in unicodedata.normalize("NFKD", text.casefold()) if not unicodedata.combining(c))


def _has_devtools_pak() -> bool:
    data = QLibraryInfo.path(QLibraryInfo.LibraryPath.DataPath)
    return bool(data) and (Path(data) / "resources" / "qtwebengine_devtools_resources.pak").is_file()


class _DevToolsWindow(QMainWindow):
    def __init__(self, tab, parent=None):
        super().__init__(parent)
        self.tab = tab
        self.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose, True)
        self.resize(960, 620)
        self.setWindowTitle(f"DevTools — {tab.title}")
        self.view = QWebEngineView(self)
        # DevTools loads devtools:// URLs, so it uses a plain QWebEnginePage on the tab's profile.
        self.page = QWebEnginePage(tab.profile, self.view)
        self.view.setPage(self.page)
        self.setCentralWidget(self.view)
        tab.page.setDevToolsPage(self.page)

    def closeEvent(self, event):
        tab = self.tab
        if tab and tab.devtools is self:
            tab.devtools = None
            if not tab.closed and tab.page:
                tab.page.setDevToolsPage(None)
        self.view.stop()
        super().closeEvent(event)


class _InspectorWindow(QDialog):
    """Inspetor integrado de console/DOM quando qtwebengine_devtools_resources.pak está ausente."""

    def __init__(self, tab, parent=None):
        super().__init__(parent, Qt.WindowType.Window)
        self.tab = tab
        self.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose, True)
        self.resize(820, 520)
        self.setWindowTitle(f"Inspetor — {tab.title}")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(12, 10, 12, 10)
        layout.setSpacing(8)
        hint = QLabel("Pacote qt6-qtwebengine-devtools ausente — usando inspetor integrado.")
        hint.setStyleSheet("color:#bcbccc; font-size:12px;")
        layout.addWidget(hint)
        tabs = QTabWidget(self)
        console_tab = QWidget()
        cl = QVBoxLayout(console_tab)
        cl.setContentsMargins(8, 8, 8, 8)
        self.log = QPlainTextEdit()
        self.log.setReadOnly(True)
        cl.addWidget(self.log, 1)
        cmd_row = QHBoxLayout()
        self.cmd = QLineEdit()
        self.cmd.setPlaceholderText("Executar JavaScript na página… (Enter)")
        self.cmd.returnPressed.connect(self._eval)
        run_btn = QPushButton("Executar")
        run_btn.setAutoDefault(False)
        run_btn.clicked.connect(self._eval)
        cmd_row.addWidget(self.cmd, 1)
        cmd_row.addWidget(run_btn)
        cl.addLayout(cmd_row)
        tabs.addTab(console_tab, "Console")
        dom_tab = QWidget()
        dl = QVBoxLayout(dom_tab)
        dl.setContentsMargins(8, 8, 8, 8)
        self.dom = QPlainTextEdit()
        self.dom.setReadOnly(True)
        dl.addWidget(self.dom, 1)
        dom_row = QHBoxLayout()
        dom_row.addStretch()
        refresh_btn = QPushButton("Atualizar DOM")
        refresh_btn.setAutoDefault(False)
        refresh_btn.clicked.connect(self.refresh_dom)
        dom_row.addWidget(refresh_btn)
        dl.addLayout(dom_row)
        tabs.addTab(dom_tab, "DOM / HTML")
        layout.addWidget(tabs, 1)
        self._levels = {0: "LOG", 1: "AVISO", 2: "ERRO"}
        if tab.page:
            tab.page._capture_console = True
            tab.page.consoleMessage.connect(self._on_console)
        self.refresh_dom()

    def _on_console(self, level, message, line, source):
        tag = self._levels.get(level, "LOG")
        where = f" ({source}:{line})" if source else (f" (:{line})" if line else "")
        self.log.appendPlainText(f"[{tag}] {message}{where}")

    def _eval(self):
        expr = self.cmd.text().strip()
        if not expr or not self.tab or self.tab.closed or not self.tab.page:
            return
        self.log.appendPlainText(f"> {expr}")
        self.cmd.setText("")
        code = (
            "(() => { try { "
            f"const v = (0, eval)({json.dumps(expr)}); "
            "if (v === undefined) return 'undefined'; "
            "if (typeof v === 'object' && v !== null) return JSON.stringify(v, null, 2); "
            "return String(v); "
            "} catch (e) { return 'Erro: ' + e; } })()"
        )
        self.tab.page.runJavaScript(
            code, lambda res: isValid(self) and self.log.appendPlainText(f"< {res}")
        )

    def refresh_dom(self):
        if not self.tab or self.tab.closed or not self.tab.page:
            return
        self.tab.page.runJavaScript(
            "(document.documentElement ? document.documentElement.outerHTML : '').slice(0, 250000)",
            lambda html: isValid(self) and self.dom.setPlainText(str(html or "")),
        )

    def closeEvent(self, event):
        tab = self.tab
        if tab and tab.devtools is self:
            tab.devtools = None
            if not tab.closed and tab.page:
                tab.page._capture_console = False
                try:
                    tab.page.consoleMessage.disconnect(self._on_console)
                except RuntimeError:
                    pass
        super().closeEvent(event)


class Browser(QMainWindow):
    _measured = Signal(int)

    def __init__(self, directory, start_home=True):
        super().__init__()
        self.setMinimumSize(640, 460)
        self.resize(1280, 800)
        self.setWindowIcon(icon("logo"))
        self.path = directory / "preferencias.json"
        self.session_path = directory / "sessao.json"
        self.options = read_options(self.path)
        if not set_dns(self.options["dns"]):
            raise RuntimeError("O Qt não conseguiu configurar o DNS escolhido.")
        self.closing = False
        self.restored = False
        self._measuring = False
        self._library_dialog = None
        self._password_dialog = None
        self._adblock_dialog = None
        self._sync_dialog = None
        self._extensions_dialog = None
        self._widevine_dialog = None
        self._extension_popup = None
        self._extension_options = []
        self._applying_sync = False
        self._autofill = None
        self._password_bar_tab = None
        self._selection_card = None
        self._selection_text = ""
        self._selection_job = None
        self._selection_gen = 0
        self._selection_tab = None
        self._permission_dialog = None
        self._media_dialog = None
        self._auth_dialog = None
        self._fsa_dialog = None
        self._popup = None
        self._popup_model = None
        self._typed_address = ""
        self._suggestions = []
        self._suggestions_dirty = True
        self._last_session = None
        self._session_timer = QTimer(self, singleShot=True)
        self._session_timer.setInterval(2500)
        self._session_timer.timeout.connect(self._save_session)
        self.closed_tabs = []
        self.last_tab = None
        self.video = None
        self.was_fullscreen = False
        self.was_maximized = False
        self.pdf_dialog = None
        self.printing_tabs = []
        self.downloads = DownloadManager(self)
        self.downloads.configure(self.options["download_dir"], self.options["ask_download"])
        self.downloads.notice.connect(self.message)
        self.adblock = AdblockManager(directory, self)
        self.adblock.rulesReloaded.connect(self._on_adblock_reloaded)
        self.adblock.changed.connect(self._schedule_sync)
        self.extensions = ExtensionManager(directory, self)
        self.extensions.changed.connect(self.sync_extensions)
        self.extensions.notice.connect(self.message)
        self.extensions.installError.connect(self.message)
        self.extensions.extensionRemoved.connect(self._close_extension_ui)
        self.extensions.extensionDisabled.connect(self._close_extension_ui)
        self.profiles = Profiles(
            self, self.downloads, self.options["filter"], self.adblock,
            on_normal_profile=self.extensions.attach,
        )
        self.library = Library(directory, self)
        self.library.changed.connect(self._on_bookmarks_changed)
        self.library.historyChanged.connect(self._mark_suggestions)
        self.passwords = PasswordStore(directory, self)
        self.passwords.changed.connect(self.sync_key)
        self.passwords.changed.connect(self._schedule_sync)
        self.passwords.lockChanged.connect(self.sync_key)
        self.sync_manager = SyncManager(
            directory, self,
            snapshot_fn=self._sync_snapshot,
            apply_fn=self._apply_sync_state,
        )
        self.sync_manager.notice.connect(self.message)
        self._measured.connect(self._apply_memory)
        root = QWidget()
        self.setCentralWidget(root)
        layout = QVBoxLayout(root)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        self.ui = Chrome(self)
        self.ui.address.installEventFilter(self)
        self.strip = self.ui.strip
        layout.addWidget(self.ui)
        self.downloads.activeChanged.connect(self.ui.download_status)
        self.stack = QStackedWidget()
        layout.addWidget(self.stack, 1)
        self.home = Home()
        self.home.installEventFilter(self)
        self.home.search.installEventFilter(self)
        self.home.navigate.connect(self.navigate)
        self.home.customize.connect(self.preferences)
        self.home.linksChanged.connect(lambda links: self.save({**self.options, "links": links}))
        self.stack.addWidget(self.home)
        self.notice = QLabel(root)
        self.notice.setTextFormat(Qt.PlainText)
        self.notice.setStyleSheet("background:#242433; color:white; border:1px solid #515161;"
                                  "border-radius:8px; padding:9px 16px;")
        self.notice.hide()
        self.notice_timer = QTimer(self, singleShot=True)
        self.notice_timer.timeout.connect(self.notice.hide)
        self.hover = QLabel(root)
        self.hover.setTextFormat(Qt.PlainText)
        self.hover.setStyleSheet("background:#21212a; color:#d8d8e6; border:1px solid #434351;"
                                 "border-radius:6px; padding:3px 9px; font-size:12px;")
        self.hover.hide()
        self.refresh_style()
        self.shortcuts()
        self._restore_session(start_home)
        self.sync_bookmarks_bar()
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.tick)
        self.ram_timer = QTimer(self)
        self.ram_timer.timeout.connect(self._poll_memory)
        self._sync_ram_timer()
        QTimer.singleShot(450, self.measure)
        if self.sync_manager.enabled and self.sync_manager.config.get("auto_sync"):
            QTimer.singleShot(5000, self.sync_manager._auto_trigger)

    @property
    def library_dialog(self):
        if self._library_dialog is None:
            self._library_dialog = LibraryDialog(self.library, self)
            self._library_dialog.navigate.connect(self.navigate)
            self._library_dialog.openNewTab.connect(self.open_in_tab)
            self._library_dialog.openTemporary.connect(self.open_temporary)
        return self._library_dialog

    @property
    def password_dialog(self):
        if self._password_dialog is None:
            self._password_dialog = PasswordDialog(self.passwords, self)
            self._password_dialog.notice.connect(self.message)
        return self._password_dialog

    @property
    def adblock_dialog(self):
        if self._adblock_dialog is None:
            self._adblock_dialog = AdblockDialog(self.adblock, self._current_blocked_logs, self)
            self._adblock_dialog.notice.connect(self.message)
        return self._adblock_dialog

    @property
    def sync_dialog(self):
        if self._sync_dialog is None:
            self._sync_dialog = SyncDialog(self.sync_manager, self)
        return self._sync_dialog

    @property
    def extensions_dialog(self):
        if self._extensions_dialog is None:
            dlg = ExtensionsDialog(self.extensions, self._ensure_normal_profile, self)
            dlg.openPopupRequested.connect(self.open_extension_popup)
            dlg.openOptionsRequested.connect(self.open_extension_options)
            self._extensions_dialog = dlg
        return self._extensions_dialog

    @property
    def widevine_dialog(self):
        if self._widevine_dialog is None:
            dlg = create_widevine_dialog(
                self.path.parent,
                lambda: self.options,
                self._ensure_normal_profile,
                self.save,
                self,
            )
            dlg.notice.connect(self.message)
            self._widevine_dialog = dlg
        return self._widevine_dialog

    def _ensure_normal_profile(self):
        profile = self.profiles.get(False)
        self.extensions.attach(profile)
        return profile

    def sync_extensions(self):
        if self.closing or not hasattr(self, "ui"):
            return
        tab = self.current
        if tab and tab.private:
            self._hide_extension_popup()
            self.ui.extensions.hide()
            return
        show = bool(tab and self.extensions.has_known_extensions())
        self.ui.extensions.setVisible(show)

    def _hide_extension_popup(self):
        if self._extension_popup is not None and isValid(self._extension_popup):
            self._extension_popup.dismiss()

    def _close_extension_ui(self, ext_id=None):
        if self._extension_popup is not None and isValid(self._extension_popup):
            if ext_id is None or self._extension_popup.ext_id == ext_id:
                self._extension_popup.dismiss()
        remaining = []
        for dlg in list(self._extension_options):
            if not isValid(dlg):
                continue
            if ext_id is None or dlg.ext_id == ext_id:
                dlg.close()
            else:
                remaining.append(dlg)
        self._extension_options = remaining

    def open_extension_popup(self, ext_id):
        if self.closing or not ext_id:
            return
        if self.current and self.current.private:
            self.message("Extensões ficam desativadas em abas temporárias.")
            return
        profile = self._ensure_normal_profile()
        meta = self.extensions.get_extension(ext_id)
        if not meta or not meta.enabled or not meta.popup_url:
            self.message("Esta extensão não possui popup ativo.")
            return
        if (self._extension_popup is not None and isValid(self._extension_popup)
                and self._extension_popup.isVisible() and self._extension_popup.ext_id == ext_id):
            self._extension_popup.dismiss()
            return
        if self._extension_popup is None:
            popup = ExtensionPopup(self.centralWidget())
            popup.openUrl.connect(self.open_in_tab)
            popup.openInternal.connect(self.open_extension_options)
            self._extension_popup = popup
        anchor = self.ui.extensions if self.ui.extensions.isVisible() else self.ui.more
        self._extension_popup.present(meta, profile, anchor, self.centralWidget())

    def open_extension_options(self, ext_id, url=""):
        if self.closing or not ext_id:
            return
        profile = self._ensure_normal_profile()
        meta = self.extensions.get_extension(ext_id)
        target_url = url or (meta.options_url if meta else "")
        if not meta or not meta.enabled or not target_url:
            self.message("Esta extensão não possui página de opções ativa.")
            return
        self._extension_options = [d for d in self._extension_options if isValid(d)]
        for dlg in self._extension_options:
            if dlg.ext_id == ext_id and not url:
                dlg.show()
                dlg.raise_()
                dlg.activateWindow()
                return
        dlg = ExtensionOptionsDialog(meta, profile, self, url=target_url)
        dlg.openUrl.connect(self.open_in_tab)
        dlg.destroyed.connect(
            lambda _obj=None, d=dlg: d in self._extension_options and self._extension_options.remove(d)
        )
        self._extension_options.append(dlg)
        dlg.show()
        dlg.raise_()
        dlg.activateWindow()

    def extension_menu(self):
        self._hide_extension_popup()
        menu = QMenu(self)
        if self.current and self.current.private:
            menu.addAction("Extensões desativadas em abas temporárias").setEnabled(False)
        else:
            self._ensure_normal_profile()
            items = self.extensions.list_extensions()
            if items:
                for meta in items:
                    label = meta.name.replace("&", "&&")
                    if not meta.enabled:
                        label += " (desativada)"
                    ico = extension_icon(meta.icon_path)
                    if meta.enabled and meta.popup_url:
                        menu.addAction(
                            ico, label,
                            lambda checked=False, eid=meta.ext_id: self.open_extension_popup(eid),
                        )
                    elif meta.enabled and meta.options_url:
                        menu.addAction(
                            ico, label,
                            lambda checked=False, eid=meta.ext_id: self.open_extension_options(eid),
                        )
                    else:
                        menu.addAction(
                            ico, label,
                            lambda checked=False: self.extensions_dialog.present(),
                        )
            else:
                menu.addAction("Nenhuma extensão instalada").setEnabled(False)
        menu.addSeparator()
        menu.addAction(icon("puzzle"), "Gerenciar extensões…\tCtrl+Shift+X",
                       lambda: self.extensions_dialog.present())
        anchor = self.ui.extensions if self.ui.extensions.isVisible() else self.ui.more
        self.show_menu(menu, anchor)

    def _schedule_sync(self):
        if not self.closing and not self._applying_sync:
            self.sync_manager.schedule_auto_sync()

    def _sync_snapshot(self):
        cats = self.sync_manager.categories()
        if cats.get("passwords"):
            self._try_unlock_keyring()
        return build_local_sync_snapshot(
            self.options, self.library, self.adblock, self.passwords,
            include_passwords=bool(cats.get("passwords")),
        )

    def _apply_sync_state(self, merged: dict):
        if self.closing or not isinstance(merged, dict):
            return
        cats = self.sync_manager.categories()
        self._applying_sync = True
        try:
            if cats.get("bookmarks") and isinstance(merged.get("bookmarks"), dict):
                rows = [
                    (url, str(item["val"]), int(item.get("ts") or 0) // 1000)
                    for url, item in sorted(
                        merged["bookmarks"].items(), key=lambda kv: int(kv[1].get("ts") or 0)
                    )
                    if isinstance(item, dict) and "val" in item
                ]
                self.library.apply_synced_bookmarks(rows)
            if cats.get("prefs") and isinstance(merged.get("prefs"), dict):
                updated = extract_synced_options(self.options, merged["prefs"])
                if updated is not None:
                    if updated["dns"] != self.options["dns"] and not set_dns(updated["dns"]):
                        updated["dns"] = self.options["dns"]
                    self.save(updated)
            if cats.get("rules"):
                if isinstance(merged.get("zoom"), dict):
                    zoom_vals = {
                        h: item["val"] for h, item in merged["zoom"].items()
                        if isinstance(item, dict) and "val" in item
                    }
                    if self.library.apply_synced_zoom(zoom_vals):
                        for tab in self.tabs:
                            self._apply_zoom(tab)
                if isinstance(merged.get("never_translate"), dict):
                    self.library.apply_synced_never_translate(list(merged["never_translate"].keys()))
                if isinstance(merged.get("adblock_allowlist"), dict):
                    self.adblock.set_allowlist(set(merged["adblock_allowlist"].keys()))
                if isinstance(merged.get("adblock_custom"), dict):
                    rule_entry = merged["adblock_custom"].get("rules")
                    if isinstance(rule_entry, dict) and isinstance(rule_entry.get("val"), str):
                        self.adblock.set_custom_rules(rule_entry["val"])
            if cats.get("passwords") and self.passwords.unlocked and isinstance(merged.get("passwords"), dict):
                pw = merged["passwords"]
                entries = []
                for eid, item in (pw.get("entries") or {}).items():
                    if not isinstance(item, dict) or not isinstance(item.get("val"), dict):
                        continue
                    v = item["val"]
                    entries.append({
                        "id": eid,
                        "origin": v.get("origin", ""),
                        "username": v.get("username", ""),
                        "password": v.get("password", ""),
                        "created": int(v.get("created") or 0),
                        "updated": int(item.get("ts") or 0) // 1000,
                    })
                never = list((pw.get("never") or {}).keys())
                self.passwords.apply_sync_state(entries, never)
        finally:
            self._applying_sync = False

    def _hide_autofill(self):
        if self._autofill and self._autofill.isVisible():
            self._autofill.hide()

    def _dismiss_password_bar(self):
        self._password_bar_tab = None
        if self.ui.passwordbar.isVisible():
            self.ui.passwordbar.dismiss()

    def _translate_enabled(self):
        return self.options["translate_provider"] != "Desativado"

    def _cancel_tab_translation(self, tab):
        if not tab:
            return
        tab.translate_gen += 1
        if tab.translate_job is not None:
            tab.translate_job.cancel()
            tab.translate_job.deleteLater()
            tab.translate_job = None

    def _cancel_selection_job(self):
        self._selection_gen += 1
        if self._selection_job is not None:
            self._selection_job.cancel()
            self._selection_job.deleteLater()
            self._selection_job = None

    def _hide_selection_card(self):
        self._cancel_selection_job()
        self._selection_text = ""
        self._selection_tab = None
        if self._selection_card and self._selection_card.isVisible():
            self._selection_card.hide()

    def _dismiss_translate_bar(self, mark_dismissed=False):
        if mark_dismissed and self.current:
            self.current.translate_dismissed = True
        if self.ui.translatebar.isVisible():
            self.ui.translatebar.hide()

    def _on_translate_bar_dismissed(self):
        if self.current:
            self.current.translate_dismissed = True

    def sync_translate(self):
        if self.closing:
            return
        tab = self.current
        if not tab or tab.home or not tab.url or not self._translate_enabled():
            self.ui.translate.hide()
            return
        tgt = language_name(tab.translated_to or self.options["translate_lang"])
        if tab.translated_to:
            self.ui.translate.setIcon(icon("translate", self.accent))
            self.ui.translate.setToolTip(f"Página traduzida para {tgt} · Ctrl+Shift+Y")
        elif tab.translate_job is not None:
            self.ui.translate.setIcon(icon("translate", self.accent))
            self.ui.translate.setToolTip("Traduzindo página…")
        elif tab.page_lang and not same_language(tab.page_lang, self.options["translate_lang"]):
            src = language_name(tab.page_lang)
            self.ui.translate.setIcon(icon("translate"))
            self.ui.translate.setToolTip(f"Traduzir de {src} para {tgt} (Ctrl+Shift+Y)")
        else:
            self.ui.translate.setIcon(icon("translate"))
            self.ui.translate.setToolTip("Traduzir página (Ctrl+Shift+Y)")
        self.ui.translate.show()

    def _show_translate_bar(self, tab, error="", progress=None):
        if self.closing or not tab or tab.closed or tab is not self.current or tab.home:
            return
        if tab.translate_job is not None:
            state = "translating"
        elif error:
            state = "error"
        elif tab.translated_to:
            state = "translated"
        else:
            state = "idle"
        host = QUrl(tab.url).host().lower().rstrip(".")
        never_site = bool(not tab.private and host and self.library.never_translate_host(host))
        target = tab.translated_to or self.options["translate_lang"]
        self.ui.translatebar.present(
            state=state, source_lang=tab.page_lang, target_lang=target,
            provider=self.options["translate_provider"], private=tab.private,
            host=host, never_site=never_site, progress=progress, error=error,
        )

    def _probe_page_language(self, tab):
        if (self.closing or not tab or tab.closed or tab.home or tab.private
                or tab is not self.current or not tab.page or not self._translate_enabled()
                or tab.url == ""):
            return
        gen = tab.translate_gen
        url = tab.url

        def on_info(raw):
            if self.closing or tab.closed or tab.translate_gen != gen or tab.url != url:
                return
            try:
                info = json.loads(raw) if isinstance(raw, str) and raw else raw
            except ValueError:
                return
            if not isinstance(info, dict):
                return
            sample = f"{info.get('title', '')} {info.get('sample', '')}"
            lang = detect_language(sample, str(info.get("lang", "")))
            tab.page_lang = lang
            if tab is not self.current:
                return
            self.sync_translate()
            if (self.options["translate_offer"] and lang
                    and not same_language(lang, self.options["translate_lang"])
                    and not tab.translated_to and not tab.translate_dismissed
                    and tab.translate_job is None):
                host = QUrl(tab.url).host().lower().rstrip(".")
                if not self.library.never_translate_host(host):
                    self._show_translate_bar(tab)

        tab.page.runJavaScript(_DETECT_PAGE_JS, QWebEngineScript.ScriptWorldId.ApplicationWorld, on_info)

    def toggle_translate_bar(self, tab=None):
        target = self.current if tab is None else tab
        if self.closing or not target or target.closed or target.home or not target.page:
            return
        if not self._translate_enabled():
            self.message("Ative um provedor de tradução em Personalizar.")
            return
        if target is self.current and self.ui.translatebar.isVisible():
            self._dismiss_translate_bar(mark_dismissed=True)
            return
        target.translate_dismissed = False
        self._show_translate_bar(target)

    def translate_current_page(self, target_lang=None):
        tab = self.current
        if self.closing or not tab or tab.closed or tab.home or not tab.page:
            return
        if not self._translate_enabled():
            self.message("Ative um provedor de tradução em Personalizar.")
            return
        target = target_lang or self.options["translate_lang"]
        provider = self.options["translate_provider"]
        custom_url = self.options["translate_url"]
        self._cancel_tab_translation(tab)
        gen = tab.translate_gen
        host = QUrl(tab.url).host().lower().rstrip(".")
        self.ui.translatebar.present(
            state="translating", source_lang=tab.page_lang, target_lang=target,
            provider=provider, private=tab.private, host=host,
        )

        def on_extracted(raw):
            if self.closing or tab.closed or tab.translate_gen != gen or not tab.page:
                return
            try:
                data = json.loads(raw) if isinstance(raw, str) and raw else raw
            except ValueError:
                data = None
            segments = data.get("segments") if isinstance(data, dict) else []
            if not segments:
                self._show_translate_bar(tab, error="Nenhum texto traduzível encontrado nesta página.")
                self.sync_translate()
                return
            job = TranslationJob(
                gen, segments, target, provider,
                source=tab.page_lang or "auto", custom_url=custom_url, parent=self,
            )
            tab.translate_job = job
            job.batchReady.connect(
                lambda jid, m, det, s, tot: self._on_translate_batch(tab, jid, m, det, s, tot)
            )
            job.finished.connect(lambda jid, det: self._on_translate_finished(tab, target, jid, det))
            job.failed.connect(lambda jid, err: self._on_translate_failed(tab, jid, err))
            job.start()
            self.sync_translate()

        tab.page.runJavaScript(_EXTRACT_DOM_JS, QWebEngineScript.ScriptWorldId.ApplicationWorld, on_extracted)

    def _on_translate_batch(self, tab, job_id, mapping, detected, step, total):
        if self.closing or tab.closed or tab.translate_gen != job_id or not tab.page:
            return
        if detected and not tab.page_lang:
            tab.page_lang = detected
        tab.page.runJavaScript(apply_dom_js(mapping), QWebEngineScript.ScriptWorldId.ApplicationWorld)
        if tab is self.current and self.ui.translatebar.isVisible():
            self._show_translate_bar(tab, progress=(step, total))

    def _on_translate_finished(self, tab, target, job_id, detected):
        if self.closing or tab.closed or tab.translate_gen != job_id:
            return
        if tab.translate_job is not None:
            tab.translate_job.deleteLater()
            tab.translate_job = None
        if detected:
            tab.page_lang = detected
        tab.translated_to = target
        if tab is self.current:
            self._show_translate_bar(tab)
            self.sync_translate()

    def _on_translate_failed(self, tab, job_id, error):
        if self.closing or tab.closed or tab.translate_gen != job_id:
            return
        if tab.translate_job is not None:
            tab.translate_job.deleteLater()
            tab.translate_job = None
        if tab is self.current:
            self._show_translate_bar(tab, error=error)
            self.sync_translate()

    def cancel_current_translation(self):
        tab = self.current
        if not tab or tab.closed:
            return
        self._cancel_tab_translation(tab)
        tab.translated_to = ""
        if tab.page:
            tab.page.runJavaScript(_RESTORE_DOM_JS, QWebEngineScript.ScriptWorldId.ApplicationWorld)
        if tab is self.current:
            self._show_translate_bar(tab)
            self.sync_translate()

    def restore_current_page(self, tab=None):
        target = self.current if tab is None else tab
        if self.closing or not target or target.closed or target.home or not target.page:
            return
        self._cancel_tab_translation(target)
        target.translated_to = ""
        target.page.runJavaScript(_RESTORE_DOM_JS, QWebEngineScript.ScriptWorldId.ApplicationWorld)
        if target is self.current:
            self._show_translate_bar(target)
            self.sync_translate()
            self.message("Texto original restaurado.")

    def never_translate_current_site(self):
        tab = self.current
        if not tab or tab.private or tab.home or not tab.url:
            return
        host = QUrl(tab.url).host().lower().rstrip(".")
        if host:
            already = self.library.never_translate_host(host)
            self.library.set_never_translate(host, not already)
            if already:
                self._show_translate_bar(tab)
                self.message(f"Tradução automática reativada para {host}.")
            else:
                tab.translate_dismissed = True
                self.ui.translatebar.hide()
                self.message(f"Tradução automática desativada para {host}.")
            self._schedule_sync()

    def translate_selection(self, text, tab=None, target_lang=None):
        source_tab = self.current if tab is None else tab
        snippet = (text or "").strip()[:4000]
        if self.closing or not snippet or not source_tab or source_tab.closed:
            return
        if not self._translate_enabled():
            self.message("Ative um provedor de tradução em Personalizar.")
            return
        if self._selection_card is None:
            card = SelectionTranslateCard(self.centralWidget())
            card.retranslateRequested.connect(
                lambda code: self.translate_selection(self._selection_text, self._selection_tab, code)
            )
            card.copied.connect(lambda: self.message("Tradução copiada."))
            card.closed.connect(self._cancel_selection_job)
            self._selection_card = card
        self._cancel_selection_job()
        self._selection_text = snippet
        self._selection_tab = source_tab
        self._selection_gen += 1
        gen = self._selection_gen
        target = target_lang or self.options["translate_lang"]
        provider = self.options["translate_provider"]
        self._selection_card.show_loading(target, provider)
        self._selection_card.place(self.stack, self.centralWidget())
        src_hint = source_tab.page_lang or detect_language(snippet) or "auto"
        job = TranslationJob(
            gen, [snippet], target, provider,
            source=src_hint, custom_url=self.options["translate_url"], single=True, parent=self,
        )
        self._selection_job = job

        def on_done(jid, mapping, detected, _step, _total):
            if self.closing or self._selection_gen != jid:
                return
            if self._selection_job is job:
                self._selection_job = None
            job.deleteLater()
            translated = mapping.get(snippet, "")
            self._selection_card.show_result(translated, detected or src_hint, target, provider)
            self._selection_card.place(self.stack, self.centralWidget())

        def on_fail(jid, err):
            if self.closing or self._selection_gen != jid:
                return
            if self._selection_job is job:
                self._selection_job = None
            job.deleteLater()
            self._selection_card.show_error(err)
            self._selection_card.place(self.stack, self.centralWidget())

        job.batchReady.connect(on_done)
        job.failed.connect(on_fail)
        job.start()

    def _try_unlock_keyring(self):
        if self.passwords.exists and self.passwords.locked and self.passwords.mode == "keyring":
            try:
                self.passwords.unlock_keyring()
            except VaultError:
                pass

    def sync_key(self):
        if self.closing:
            return
        tab = self.current
        if not tab or tab.private or tab.home or not tab.url:
            self.ui.key.hide()
            return
        origin = credential_origin(tab.url)
        entries = self.passwords.for_origin(origin) if (origin and self.passwords.unlocked) else []
        if entries:
            host = QUrl(origin).host() or origin
            self.ui.key.setIcon(icon("key", self.accent))
            self.ui.key.setToolTip(f"Senhas salvas para {host} ({len(entries)}) · Ctrl+Shift+L")
            self.ui.key.show()
        elif tab.has_login_form or self.passwords.locked:
            self.ui.key.setIcon(icon("key"))
            self.ui.key.setToolTip(
                "Cofre de senhas bloqueado · Clique para desbloquear"
                if self.passwords.locked else "Senhas e gerador (Ctrl+Shift+L)"
            )
            self.ui.key.show()
        else:
            self.ui.key.hide()

    def _on_form_detected(self, tab, origin):
        if self.closing or tab.closed or tab.private:
            return
        actual = credential_origin(tab.url)
        if not actual or credential_origin(origin) != actual:
            return
        tab.has_login_form = True
        self._try_unlock_keyring()
        if tab is self.current:
            self.sync_key()

    def _on_field_focused(self, tab, origin, kind, x, y, w, h):
        if (self.closing or tab.closed or tab.private or tab is not self.current
                or tab.home or not tab.view or not self.options["passwords"]):
            return
        actual = credential_origin(tab.url)
        if not actual or credential_origin(origin) != actual:
            return
        if kind == "password" and not tab.has_login_form:
            tab.has_login_form = True
            self.sync_key()
        if not is_secure_origin(actual):
            self._hide_autofill()
            return
        self._try_unlock_keyring()
        locked = self.passwords.locked
        entries = self.passwords.for_origin(actual) if self.passwords.unlocked else []
        if not locked and not entries:
            self._hide_autofill()
            return
        if self._autofill is None:
            popup = AutofillPopup(self.centralWidget())
            popup.fillRequested.connect(lambda u, p: self._fill_tab(self.current, u, p))
            popup.generateRequested.connect(self._fill_generated)
            popup.unlockRequested.connect(self._unlock_for_autofill)
            self._autofill = popup
        zoom = tab.view.zoomFactor()
        self._autofill.present(
            entries, locked=locked, allow_generate=(kind == "password"),
            anchor_widget=tab.view, root=self.centralWidget(),
            rect=(x * zoom, y * zoom, w * zoom, h * zoom),
        )

    def _on_credentials_submitted(self, tab, origin, username, password):
        if (self.closing or tab.closed or tab.private or tab is not self.current
                or not self.options["passwords"]):
            return
        actual = credential_origin(tab.url)
        if not actual or credential_origin(origin) != actual:
            return
        pwd = (password or "")[:1024]
        user = (username or "").strip()[:320]
        if not pwd:
            return
        self._try_unlock_keyring()
        updating = False
        if self.passwords.unlocked:
            if self.passwords.is_never(actual) or self.passwords.matches_exact(actual, user, pwd):
                return
            updating = self.passwords.has_username(actual, user) is not None
        self._password_bar_tab = tab
        self.ui.passwordbar.offer(actual, user, pwd, updating=updating)

    def save_offered_password(self, origin, username, password):
        self._password_bar_tab = None
        if not ensure_vault_unlocked(self.passwords, self, create_if_missing=True):
            return
        try:
            self.passwords.save_credential(origin, username, password)
            self.sync_key()
            self.message("Senha salva no cofre.")
        except (VaultError, ValueError, OSError) as exc:
            QMessageBox.warning(self, "Salvar senha", str(exc))

    def never_save_origin(self, origin):
        self._password_bar_tab = None
        if not ensure_vault_unlocked(self.passwords, self, create_if_missing=True):
            return
        try:
            self.passwords.add_never(origin)
            self.message("O Brasa não oferecerá salvar senhas neste site.")
        except (VaultError, OSError) as exc:
            QMessageBox.warning(self, "Senhas", str(exc))

    def _fill_tab(self, tab, username, password, generated=False):
        self._hide_autofill()
        if self.closing or not tab or tab.closed or tab.private or tab.home or not tab.page:
            return
        tab.page.runJavaScript(
            fill_credentials_js(username, password, generated),
            QWebEngineScript.ScriptWorldId.ApplicationWorld,
        )

    def _fill_generated(self, tab=None):
        self._hide_autofill()
        target = self.current if tab is None else tab
        pwd = generate_password()
        if target and not target.closed and not target.private and not target.home and target.page:
            def after(ok):
                if not isValid(self) or self.closing:
                    return
                copy_secret(pwd)
                self.message(
                    "Senha forte preenchida e copiada (limpa em 30 s)."
                    if ok else "Senha forte copiada (limpa em 30 s)."
                )
            target.page.runJavaScript(
                fill_credentials_js("", pwd, True),
                QWebEngineScript.ScriptWorldId.ApplicationWorld,
                after,
            )
        else:
            copy_secret(pwd)
            self.message("Senha forte copiada (limpa em 30 s).")

    def _unlock_for_autofill(self):
        self._hide_autofill()
        if ensure_vault_unlocked(self.passwords, self, create_if_missing=False):
            self.sync_key()

    def _add_password_for_current(self):
        tab = self.current
        if not tab or tab.private or tab.home:
            return
        origin = credential_origin(tab.url)
        if not ensure_vault_unlocked(self.passwords, self, create_if_missing=True):
            return
        dlg = CredentialEditorDialog(self, default_origin=origin)
        if dlg.exec() == QDialog.DialogCode.Accepted and dlg.result_data:
            orig, user, pwd = dlg.result_data
            try:
                self.passwords.save_credential(orig, user, pwd)
                self.sync_key()
                self.message("Senha salva no cofre.")
            except (VaultError, ValueError, OSError) as exc:
                QMessageBox.warning(self, "Salvar senha", str(exc))
        dlg.deleteLater()

    def trigger_autofill(self):
        tab = self.current
        if self.closing or not tab or tab.private or tab.home or not tab.view:
            return
        origin = credential_origin(tab.url)
        if not origin:
            return
        if self.passwords.locked:
            if not ensure_vault_unlocked(self.passwords, self, create_if_missing=False):
                return
        if not is_secure_origin(origin):
            self.message("Preenchimento automático desativado em HTTP sem criptografia.")
            return
        entries = self.passwords.for_origin(origin) if self.passwords.unlocked else []
        if len(entries) == 1:
            self._fill_tab(tab, entries[0]["username"], entries[0]["password"])
            self.message(f"Credenciais preenchidas ({entries[0]['username'] or 'conta salva'}).")
        else:
            self.password_menu()

    def password_menu(self):
        self._hide_autofill()
        tab = self.current
        menu = QMenu(self)
        if self.passwords.locked:
            menu.addAction(icon("lock"), "Desbloquear cofre de senhas…", self._unlock_for_autofill)
            menu.addSeparator()
        elif tab and not tab.private and not tab.home and tab.url:
            origin = credential_origin(tab.url)
            entries = self.passwords.for_origin(origin) if (origin and self.passwords.unlocked) else []
            if entries:
                if is_secure_origin(origin):
                    for item in entries[:8]:
                        label = (item["username"] or "(sem usuário)").replace("&", "&&")
                        menu.addAction(
                            icon("key", self.accent), f"Preencher  ·  {label}",
                            lambda checked=False, u=item["username"], p=item["password"]: self._fill_tab(tab, u, p),
                        )
                else:
                    menu.addAction("HTTP sem criptografia — copie no gerenciador").setEnabled(False)
                menu.addSeparator()
            menu.addAction(icon("tune"), "Gerar senha forte", lambda: self._fill_generated(tab))
            menu.addAction(icon("plus"), "Salvar senha para este site…", self._add_password_for_current)
            menu.addSeparator()
        menu.addAction(icon("key"), "Gerenciar senhas…\tCtrl+Shift+P", lambda: self.password_dialog.present())
        if self.passwords.unlocked and self.passwords.mode == "scrypt":
            menu.addAction(icon("lock"), "Bloquear cofre", lambda: (
                self.passwords.lock(), self.message("Cofre de senhas bloqueado.")
            ))
        anchor = self.ui.key if self.ui.key.isVisible() else self.ui.more
        self.show_menu(menu, anchor)

    def _mark_suggestions(self):
        self._suggestions_dirty = True

    def _on_bookmarks_changed(self):
        self.sync_star()
        self._mark_suggestions()
        if self.ui.bookmarks.isVisible():
            self.ui.bookmarks.set_bookmarks(self.library.bookmarks())
        else:
            self.ui.bookmarks._dirty = True
        self._schedule_sync()

    def sync_bookmarks_bar(self):
        tab = self.current
        show = bool(self.options["bookmarks_bar"] and tab and not tab.private)
        if show and self.ui.bookmarks._dirty:
            self.ui.bookmarks.set_bookmarks(self.library.bookmarks())
        self.ui.bookmarks.setVisible(show)

    def toggle_bookmarks_bar(self):
        enabled = not self.options["bookmarks_bar"]
        self.save({**self.options, "bookmarks_bar": enabled})
        if enabled and self.current and self.current.private:
            self.message("Barra de favoritos oculta nas abas temporárias.")

    def remove_bookmark(self, url):
        if self.library.remove_bookmark(url):
            self.message("Favorito removido.")

    def _hide_suggestions(self):
        if self._popup and self._popup.isVisible():
            self._popup.hide()

    def submit_address(self):
        target = self.ui.address.text()
        if self._popup and self._popup.isVisible():
            idx = self._popup.currentIndex()
            if idx.isValid() and idx.data(SUGGESTION_URL):
                target = idx.data(SUGGESTION_URL)
            self._popup.hide()
        self.navigate(target)

    def sync_completer(self):
        tab = self.current
        if self.closing or not tab:
            return
        # Never expose normal browsing history/bookmarks in temporary tab suggestions.
        if tab.private:
            self._hide_suggestions()
            return
        if self._popup is None:
            self._popup_model = QStandardItemModel(self)
            popup = SuggestionPopup(self.centralWidget())
            popup.setModel(self._popup_model)
            popup.chosen.connect(self.navigate)
            self._popup = popup
        if self._suggestions_dirty:
            self._suggestions = [
                (url, title, fav, _fold(f"{title} {url}"), _fold(title), _fold(QUrl(url).host()))
                for url, title, fav in self.library.suggestions()
            ]
            self._suggestions_dirty = False

    def filter_suggestions(self, text):
        tab = self.current
        if self.closing or not tab or tab.private:
            self._hide_suggestions()
            return
        self._typed_address = text
        self.sync_completer()
        self._popup_model.clear()
        tokens = _fold(text).split()
        if not tokens:
            self._popup.hide()
            return
        first = tokens[0]
        primary, secondary = [], []
        for url, title, fav, hay, ftitle, fhost in self._suggestions:
            if all(tok in hay for tok in tokens):
                if fhost.startswith(first) or ftitle.startswith(first) or first in fhost:
                    primary.append((url, title, fav))
                else:
                    secondary.append((url, title, fav))
        for url, title, fav in (primary + secondary)[:8]:
            item = QStandardItem(title or url)
            item.setData(url, SUGGESTION_URL)
            item.setData(title, SUGGESTION_TITLE)
            item.setData(fav, SUGGESTION_FAV)
            self._popup_model.appendRow(item)
        if self._popup_model.rowCount():
            self._popup.setCurrentIndex(QModelIndex())
            self._popup.place(self.ui.address.parentWidget(), self.centralWidget())
        else:
            self._popup.hide()

    @property
    def current(self):
        return self.strip.tabData(self.strip.currentIndex())

    @property
    def tabs(self):
        return [self.strip.tabData(i) for i in range(self.strip.count())]

    def _tab_index(self, tab):
        for i in range(self.strip.count()):
            if self.strip.tabData(i) is tab:
                return i
        return -1

    def pin_count(self):
        return sum(1 for i in range(self.strip.count()) if self.strip.tabData(i).pinned)

    def _dismiss_dialogs(self, tab=None):
        for attr in ("pdf_dialog", "_permission_dialog", "_media_dialog", "_auth_dialog", "_fsa_dialog"):
            active = getattr(self, attr)
            if active and (tab is None or active[0] is tab):
                active[1].reject()

    def _close_devtools(self, tab):
        if tab and tab.devtools is not None:
            dev = tab.devtools
            tab.devtools = None
            if not tab.closed and tab.page:
                tab.page.setDevToolsPage(None)
                tab.page._capture_console = False
            dev.close()
            dev.deleteLater()

    def _temp_expiry(self):
        return time() + 60 * DURATIONS[self.options["minutes"]]

    def _sync_ram_timer(self):
        self.ram_timer.start(4000 if LIMITS[self.options["limit"]] else 8000)

    def _poll_memory(self):
        if self.isMinimized() and not LIMITS[self.options["limit"]]:
            return
        self.measure()

    def message(self, text):
        self.notice.setText(self.notice.fontMetrics().elidedText(text, Qt.ElideRight, self.width() - 100))
        self.notice.adjustSize()
        self.notice.move((self.width() - self.notice.width()) // 2, self.stack.y() + 16)
        self.notice.show()
        self.notice.raise_()
        self.notice_timer.start(3500)

    def hover_link(self, tab, url):
        if tab.closed or self.closing or tab is not self.current or tab.home or not url:
            self.hover.hide()
            return
        parsed = QUrl(url)
        text = parsed.toDisplayString() if parsed.isValid() and parsed.scheme() in ("http", "https") else url
        text = " ".join(text.split())
        if not text:
            self.hover.hide()
            return
        limit = max(120, min(560, self.width() - 32))
        self.hover.setText(self.hover.fontMetrics().elidedText(text, Qt.ElideMiddle, limit))
        self.hover.adjustSize()
        self.hover.move(8, self.height() - self.hover.height() - 8)
        self.hover.show()
        self.hover.raise_()

    def eventFilter(self, obj, event):
        kind = event.type()
        if obj is self.ui.address and kind == QEvent.Type.KeyPress:
            if self._popup and self._popup.isVisible():
                key = event.key()
                if key in (Qt.Key.Key_Down, Qt.Key.Key_Up):
                    url = self._popup.step(1 if key == Qt.Key.Key_Down else -1)
                    if url is not None:
                        self.ui.address.setText(url or self._typed_address)
                    return True
        elif kind == QEvent.Type.ChildAdded:
            child = event.child()
            if not self.closing and isinstance(child, QWidget):
                child.installEventFilter(self)
        elif kind in (QEvent.Type.MouseButtonPress, QEvent.Type.MouseButtonDblClick):
            if event.button() == Qt.BackButton:
                self.back()
                return True
            if event.button() == Qt.ForwardButton:
                self.forward()
                return True
        elif kind == QEvent.Type.MouseButtonRelease:
            # QtWebEngine also navigates on Back/Forward release; swallow it to avoid double jumps.
            if event.button() in (Qt.BackButton, Qt.ForwardButton):
                return True
        return super().eventFilter(obj, event)

    def changeEvent(self, event):
        super().changeEvent(event)
        if event.type() == QEvent.Type.ActivationChange and not self.isActiveWindow():
            self._hide_suggestions()
            self._hide_autofill()
            self._hide_extension_popup()

    def mousePressEvent(self, event):
        if event.button() == Qt.BackButton:
            self.back()
            return
        if event.button() == Qt.ForwardButton:
            self.forward()
            return
        super().mousePressEvent(event)

    def resizeEvent(self, event):
        super().resizeEvent(event)
        if self.notice.isVisible():
            self.notice.move((self.width() - self.notice.width()) // 2, self.stack.y() + 16)
        if self.hover.isVisible():
            self.hover.move(8, self.height() - self.hover.height() - 8)
        if self._popup and self._popup.isVisible():
            self._popup.place(self.ui.address.parentWidget(), self.centralWidget())
        if self._selection_card and self._selection_card.isVisible():
            self._selection_card.place(self.stack, self.centralWidget())
        if self._extension_popup and self._extension_popup.isVisible():
            anchor = self.ui.extensions if self.ui.extensions.isVisible() else self.ui.more
            self._extension_popup.place(anchor, self.centralWidget())
        self._hide_autofill()

    def new_tab(self, expires=None, background=False, index=None, home=True, pinned=False):
        pin = bool(pinned and expires is None)
        tab = Tab(expires=expires, home=home, pinned=pin)
        with QSignalBlocker(self.strip):
            pins = self.pin_count()
            if pin:
                pos = pins if index is None else min(max(0, index), pins)
                i = self.strip.insertTab(pos, icon("logo"), "")
            elif index is None or index >= self.strip.count():
                i = self.strip.addTab(icon("logo"), tab.title)
            else:
                i = self.strip.insertTab(max(pins, index), icon("logo"), tab.title)
            self.strip.setTabData(i, tab)
            if not pin:
                close = button("close", "Fechar aba (Ctrl+W)", lambda: self.remove(tab), 22, 14)
                self.strip.setTabButton(i, QTabBar.ButtonPosition.RightSide, close)
            if not background:
                self.strip.setCurrentIndex(i)
        if expires is not None and not self.timer.isActive():
            self.timer.start(1000)
        if not background and tab == self.current:
            self.activate()
        self.tab_info(tab)
        return tab

    def on_tab_moved(self, _from_idx, to_idx):
        tab = self.strip.tabData(to_idx)
        if not tab:
            return
        pins = self.pin_count()
        if tab.pinned and to_idx >= pins:
            with QSignalBlocker(self.strip):
                self.strip.moveTab(to_idx, pins - 1)
        elif not tab.pinned and to_idx < pins:
            with QSignalBlocker(self.strip):
                self.strip.moveTab(to_idx, pins)
        self.schedule_session()

    def toggle_pin(self, tab=None):
        target = self.current if tab is None else tab
        if not target or target.closed:
            return
        if target.private:
            self.message("Abas temporárias não podem ser fixadas.")
            return
        i = self._tab_index(target)
        if i < 0:
            return
        pins = self.pin_count()
        if target.pinned:
            target.pinned = False
            dest = max(0, pins - 1)
            with QSignalBlocker(self.strip):
                if i != dest:
                    self.strip.moveTab(i, dest)
                close = button("close", "Fechar aba (Ctrl+W)", lambda: self.remove(target), 22, 14)
                self.strip.setTabButton(dest, QTabBar.ButtonPosition.RightSide, close)
        else:
            target.pinned = True
            dest = pins
            with QSignalBlocker(self.strip):
                old = self.strip.tabButton(i, QTabBar.ButtonPosition.RightSide)
                self.strip.setTabButton(i, QTabBar.ButtonPosition.RightSide, None)
                if old and isValid(old):
                    old.hide()
                    old.deleteLater()
                if i != dest:
                    self.strip.moveTab(i, dest)
        self.tab_info(target)
        self.strip.updateGeometry()
        self.schedule_session()

    def open_tab(self, text, expires=None, background=False, index=None):
        try:
            url = address(text, self.options["provider"])
        except ValueError as e:
            self.message(str(e))
            return None
        tab = self.new_tab(expires, background=True, index=index, home=False)
        self.ensure_view(tab)
        tab.view.load(url)
        if not background:
            idx = self._tab_index(tab)
            if self.strip.currentIndex() == idx:
                self.activate()
            else:
                self.strip.setCurrentIndex(idx)
            self.ui.address.setText(url.toDisplayString())
            self.ui.address.setCursorPosition(0)
        else:
            self.tab_info(tab)
        if not tab.private:
            self.schedule_session()
        return tab

    def _session_snapshot(self):
        saved = []
        active = 0
        for tab in self.tabs:
            if not tab.private and tab.url:
                if tab is self.current:
                    active = len(saved)
                saved.append((tab.title, tab.url, tab.pinned))
        return active, saved

    def schedule_session(self):
        if not self.closing and self.options["restore"]:
            self._session_timer.start()

    def _save_session(self, force=False):
        self._session_timer.stop()
        if not self.options["restore"]:
            if force or self._last_session is not None:
                self._last_session = None
                write_session(self.session_path, [])
            return
        active, saved = self._session_snapshot()
        key = (active, tuple(saved))
        if not force and key == self._last_session:
            return
        try:
            write_session(self.session_path, saved, active)
            self._last_session = key
        except OSError:
            pass

    def _restore_session(self, start_home=True):
        if self.options["restore"]:
            items, active = read_session(self.session_path)
            if items:
                with QSignalBlocker(self.strip):
                    for title, url, pinned in items:
                        tab = self.new_tab(background=True, home=False, pinned=pinned)
                        tab.pending_title = title
                        tab.pending_url = url
                        self.tab_info(tab)
                    self.strip.setCurrentIndex(active)
                self.restored = True
                self._last_session = (active, tuple(items))
                self.activate()
                return
        self._last_session = (0, ())
        if start_home:
            self.new_tab()

    def temporary(self):
        return self.new_tab(self._temp_expiry())

    def tick(self):
        now = time()
        has_private = False
        for tab in self.tabs:
            if tab.private:
                if now >= tab.expires:
                    self.remove(tab)
                    self.message("Aba temporária encerrada.")
                else:
                    has_private = True
                    self.tab_info(tab)
        if not has_private:
            self.timer.stop()

    def close_current(self):
        tab = self.current
        if tab and tab.pinned:
            self.message("Desafixe a aba antes de fechar.")
            return
        self.remove(tab)

    def remove(self, tab):
        if tab and not tab.closed:
            self.close_tab(self._tab_index(tab))

    def close_tab(self, index):
        if index < 0 or index >= self.strip.count():
            return
        tab = self.strip.tabData(index)
        if self.video is tab:
            self.exit_video()
        self._dismiss_dialogs(tab)
        self._close_devtools(tab)
        self._cancel_tab_translation(tab)
        if self._password_bar_tab is tab:
            self._dismiss_password_bar()
        if self._selection_tab is tab:
            self._hide_selection_card()
        if not tab.private and tab.url:
            self.closed_tabs = (self.closed_tabs + [tab.url])[-15:]
        active = tab is self.current
        with QSignalBlocker(self.strip):
            self.strip.removeTab(index)
        if self.strip.count() == 0:
            self.new_tab()
        elif active:
            self.activate()
        if tab.view:
            self.stack.removeWidget(tab.view)
        if tab.printing:
            # Qt WebEngine can crash if a page is destroyed mid-printToPdf; defer disposal until done.
            tab.closed = True
            tab.view.hide()
            self.printing_tabs.append(tab)
        else:
            tab.dispose(self.profiles)
        if tab.private and not any(t.private for t in self.tabs):
            self.timer.stop()
        if not tab.private:
            self.schedule_session()

    def reopen(self):
        if self.closed_tabs:
            self.open_tab(self.closed_tabs.pop())
        else:
            self.message("Nenhuma aba para reabrir.")

    def activate(self, index=None):
        tab = self.current
        if not tab or self.closing:
            return
        if self.video and self.video is not tab:
            self.exit_video()
        prev = self.last_tab
        if (prev and (prev is not tab or tab.home) and not prev.closed
                and self._tab_index(prev) >= 0 and prev.view is self.stack.currentWidget()):
            prev.probe_unsaved()
        if self.last_tab is not tab or tab.home:
            self.end_find()
            self._hide_suggestions()
            self._hide_autofill()
            self._hide_extension_popup()
            self._dismiss_translate_bar()
            self._hide_selection_card()
            if self._password_bar_tab is not tab or tab.home:
                self._dismiss_password_bar()
            # clear() retains undo history across tabs, including temporary tabs.
            self.ui.field.setText("")
            self.home.search.setText("")
            self.notice.hide()
            self.hover.hide()
        self.last_tab = tab
        if tab.home:
            self.home.setup(self.options, tab.private)
            self.stack.setCurrentWidget(self.home)
            self.home.search.setFocus()
        else:
            if tab.view is None and tab.pending_url:
                url = tab.pending_url
                tab.pending_url = ""
                tab.pending_title = ""
                self.ensure_view(tab)
                tab.view.load(QUrl(url))
            if tab.view is None:
                return
            tab.clear_unsaved()
            if tab.page.lifecycleState() != State.Active:
                tab.page.setLifecycleState(State.Active)
            self.stack.setCurrentWidget(tab.view)
            tab.view.setFocus()
        self.sync_address(force=True)
        self.sync_bookmarks_bar()
        self.tab_info(tab)
        if (not tab.home and not tab.private and tab.view and tab.progress == 100
                and not tab.load_failed and not tab.page_lang and not tab.page.isLoading()):
            self._probe_page_language(tab)
        if not tab.private:
            self.schedule_session()

    def ensure_view(self, tab):
        if tab.view is not None:
            return
        profile = self.profiles.get(tab.private)
        tab.profile = profile
        view = tab.view = QWebEngineView(self.stack)
        page = Page(profile, view)
        view.setPage(page)
        if not tab.private:
            bridge = PasswordBridge(page)
            channel = QWebChannel(page)
            channel.registerObject("brasaPasswords", bridge)
            page.setWebChannel(channel, QWebEngineScript.ScriptWorldId.ApplicationWorld)
            tab.channel = channel
            bridge.formDetectedSignal.connect(lambda o: self._on_form_detected(tab, o))
            bridge.fieldFocusedSignal.connect(
                lambda o, k, x, y, w, h: self._on_field_focused(tab, o, k, x, y, w, h)
            )
            bridge.dismissPopupSignal.connect(self._hide_autofill)
            bridge.credentialsSubmittedSignal.connect(
                lambda o, u, p: self._on_credentials_submitted(tab, o, u, p)
            )
        view.setContextMenuPolicy(Qt.CustomContextMenu)
        view.customContextMenuRequested.connect(lambda pt: self.page_menu(tab, pt))
        view.installEventFilter(self)
        for child in view.findChildren(QWidget):
            child.installEventFilter(self)
        self.stack.addWidget(view)
        page.titleChanged.connect(lambda _: self.tab_info(tab))
        page.iconChanged.connect(lambda _: self.tab_info(tab))
        page.urlChanged.connect(lambda _: self.changed_url(tab))
        page.loadStarted.connect(lambda: self.started(tab))
        page.loadProgress.connect(lambda pct: self.progress(tab, pct))
        page.loadFinished.connect(lambda ok: self.finished(tab, ok))
        page.lifecycleStateChanged.connect(lambda state: self.lifecycle_changed(tab, state))
        page.newWindowRequested.connect(lambda request: self.popup(tab, request))
        page.windowCloseRequested.connect(lambda: self.remove(tab))
        page.findTextFinished.connect(lambda result: self.find_result(tab, result))
        page.fullScreenRequested.connect(lambda request: self.web_fullscreen(tab, request))
        page.permissionRequested.connect(lambda permission: self.permission_request(tab, permission))
        page.desktopMediaRequested.connect(lambda request: self.desktop_media_request(tab, request))
        page.authenticationRequired.connect(lambda url, auth: self.auth_request(tab, url, auth))
        page.proxyAuthenticationRequired.connect(lambda url, auth, host: self.auth_request(tab, url, auth, host))
        page.fileSystemAccessRequested.connect(lambda request: self.fs_access_request(tab, request))
        page.linkHovered.connect(lambda url: self.hover_link(tab, url))
        page.certificateError.connect(lambda error: self.cert_error(tab, error))
        page.recentlyAudibleChanged.connect(lambda _: self.tab_info(tab))
        page.audioMutedChanged.connect(lambda _: self.tab_info(tab))
        page.printRequested.connect(lambda: self.print_pdf(tab))
        page.pdfPrintingFinished.connect(lambda path, ok: self.pdf_done(tab, path, ok))
        page.renderProcessTerminated.connect(lambda *_: self.crashed(tab))

    def popup(self, source, request):
        if source.closed or not request.isUserInitiated():
            return
        dest = QWebEngineNewWindowRequest.DestinationType
        background = request.destination() == dest.InNewBackgroundTab
        url = request.requestedUrl()
        valid_web = url.scheme() in ("http", "https") and bool(url.host()) and "@" not in url.authority()
        if source.private:
            if not valid_web:
                return
        elif not valid_web and url.toString() not in ("", "about:blank"):
            return
        idx = self._tab_index(source)
        child = self.new_tab(source.expires, background=True, index=idx + 1 if idx >= 0 else None, home=False)
        self.ensure_view(child)
        if not background:
            self.strip.setCurrentIndex(self._tab_index(child))
        else:
            self.tab_info(child)
        if source.private:
            # A private child has its own isolated profile, but the same deadline.
            child.view.load(url)
        else:
            request.openIn(child.page)
            self.schedule_session()

    def navigate(self, text):
        tab = self.current
        try:
            url = address(text, self.options["provider"])
        except ValueError as e:
            self.message(str(e))
            return
        self.ensure_view(tab)
        self.end_find()
        tab.home = False
        tab.before_first = False
        self.home.search.setText("")
        self.activate()
        tab.view.load(url)
        self.ui.address.setText(url.toDisplayString())
        self.ui.address.setCursorPosition(0)
        if not tab.private:
            self.schedule_session()

    def _apply_zoom(self, tab):
        if tab.closed or tab.home or not tab.view or tab.private:
            return
        host = tab.view.url().host().lower().rstrip(".")
        target = self.library.zoom_for(host) if host else 1.0
        if abs(tab.view.zoomFactor() - target) > 0.005:
            tab.view.setZoomFactor(target)

    def changed_url(self, tab):
        if not tab.closed:
            self._apply_zoom(tab)
            if self.ui.passwordbar.isVisible() and self._password_bar_tab is tab:
                if credential_origin(tab.url) != self.ui.passwordbar.origin:
                    self._dismiss_password_bar()
            if not tab.private:
                self.schedule_session()
            if tab is self.current:
                self.sync_address()
                self.tab_info(tab)

    def started(self, tab):
        tab.clear_unsaved()
        tab.load_failed = False
        tab.has_login_form = False
        self._cancel_tab_translation(tab)
        tab.page_lang = ""
        tab.translated_to = ""
        tab.translate_dismissed = False
        self.progress(tab, 1)
        if not tab.closed and tab is self.current:
            self._hide_autofill()
            self._dismiss_translate_bar()
            self._hide_selection_card()
            self.sync_address()

    def cert_error(self, tab, error):
        error.rejectCertificate()
        if tab.closed or self.closing or not error.isMainFrame():
            return
        tab.load_failed = True
        if tab is self.current:
            self.sync_address()
            self.message(f"Conexão bloqueada: {error.description()}")

    def permission_request(self, tab, permission):
        if (self.closing or tab.closed or tab.home or tab is not self.current
                or self._permission_dialog or not permission.isValid()):
            permission.deny()
            return
        label = _PERMISSIONS.get(permission.permissionType())
        origin = permission.origin()
        if not label or origin.scheme() not in ("http", "https") or not origin.host():
            permission.deny()
            return
        site = origin.toDisplayString().rstrip("/")
        box = QMessageBox(QMessageBox.Icon.Question, "Permissão do site",
                          f"{site} deseja {label}?", parent=self)
        allow = box.addButton("Permitir", QMessageBox.ButtonRole.AcceptRole)
        deny = box.addButton("Negar", QMessageBox.ButtonRole.RejectRole)
        box.setDefaultButton(deny)
        self._permission_dialog = (tab, box)
        box.exec()
        self._permission_dialog = None
        granted = box.clickedButton() is allow
        box.deleteLater()
        if not isValid(permission):
            return
        if granted and not self.closing and not tab.closed:
            permission.grant()
        else:
            permission.deny()

    def desktop_media_request(self, tab, request):
        if (self.closing or tab.closed or tab.home or tab is not self.current
                or self._media_dialog):
            request.cancel()
            return
        screens = request.screensModel()
        windows = request.windowsModel()
        dialog = QDialog(self)
        dialog.setWindowTitle("Compartilhar tela ou janela")
        dialog.setMinimumWidth(420)
        layout = QVBoxLayout(dialog)
        layout.setContentsMargins(20, 18, 20, 18)
        layout.setSpacing(10)
        site = tab.view.url().host() if tab.view else ""
        info = QLabel(f"Escolha o que deseja compartilhar com {site or 'este site'}:")
        info.setTextFormat(Qt.TextFormat.PlainText)
        info.setWordWrap(True)
        layout.addWidget(info)
        items = QListWidget(dialog)
        for kind, prefix, model in (("screen", "Tela", screens), ("window", "Janela", windows)):
            for r in range(model.rowCount()):
                name = str(model.data(model.index(r, 0), Qt.ItemDataRole.DisplayRole) or f"{prefix} {r + 1}")
                entry = QListWidgetItem(f"{prefix} · {name}")
                entry.setData(Qt.ItemDataRole.UserRole, (kind, r))
                items.addItem(entry)
        if items.count():
            items.setCurrentRow(0)
            layout.addWidget(items, 1)
        else:
            empty = QLabel("Nenhuma tela ou janela disponível para compartilhamento.")
            empty.setAlignment(Qt.AlignmentFlag.AlignCenter)
            layout.addWidget(empty, 1)
        buttons = QHBoxLayout()
        buttons.addStretch()
        cancel = QPushButton("Cancelar")
        cancel.setDefault(True)
        cancel.clicked.connect(dialog.reject)
        share = QPushButton("Compartilhar")
        share.setProperty("primary", True)
        share.setAutoDefault(False)
        share.setEnabled(bool(items.count()))
        share.clicked.connect(dialog.accept)
        items.itemDoubleClicked.connect(lambda _: dialog.accept())
        buttons.addWidget(cancel)
        buttons.addWidget(share)
        layout.addLayout(buttons)
        self._media_dialog = (tab, dialog)
        accepted = dialog.exec() == QDialog.DialogCode.Accepted
        chosen = items.currentItem().data(Qt.ItemDataRole.UserRole) if (accepted and items.currentItem()) else None
        self._media_dialog = None
        dialog.deleteLater()
        if not isValid(request):
            return
        if accepted and chosen and not self.closing and not tab.closed:
            kind, row = chosen
            model = screens if kind == "screen" else windows
            if 0 <= row < model.rowCount():
                if kind == "screen":
                    request.selectScreen(model.index(row, 0))
                else:
                    request.selectWindow(model.index(row, 0))
                return
        request.cancel()

    def auth_request(self, tab, url, authenticator, proxy_host=""):
        if (self.closing or tab.closed or tab.home or tab is not self.current
                or self._auth_dialog):
            # PySide6 cannot reset QAuthenticator to null; stop() aborts the 401 retry loop.
            if not tab.closed and tab.view:
                tab.view.stop()
            return
        dialog = QDialog(self)
        dialog.setWindowTitle("Autenticação de proxy" if proxy_host else "Autenticação necessária")
        dialog.setMinimumWidth(380)
        layout = QVBoxLayout(dialog)
        layout.setContentsMargins(20, 18, 20, 18)
        layout.setSpacing(10)
        target = proxy_host or url.host() or url.toDisplayString()
        realm = " ".join(authenticator.realm().split())[:120]
        prompt = f"{target} exige usuário e senha." + (f"\nÁrea: {realm}" if realm else "")
        head = QLabel(prompt)
        head.setTextFormat(Qt.TextFormat.PlainText)
        head.setWordWrap(True)
        layout.addWidget(head)
        if not proxy_host and url.scheme() != "https":
            warn = QLabel("Conexão sem criptografia (HTTP): as credenciais serão enviadas em texto claro.")
            warn.setWordWrap(True)
            warn.setStyleSheet("color:#ff9e7d; font-size:12px;")
            layout.addWidget(warn)
        form = QFormLayout()
        user_edit = QLineEdit()
        pwd_edit = QLineEdit()
        pwd_edit.setEchoMode(QLineEdit.EchoMode.Password)
        if not tab.private and not proxy_host and self.options["passwords"]:
            origin = credential_origin(url.toString())
            if origin and is_secure_origin(origin):
                self._try_unlock_keyring()
                saved = self.passwords.for_origin(origin) if self.passwords.unlocked else []
                if saved:
                    user_edit.setText(saved[0]["username"])
                    pwd_edit.setText(saved[0]["password"])
        form.addRow("Usuário", user_edit)
        form.addRow("Senha", pwd_edit)
        layout.addLayout(form)
        buttons = QHBoxLayout()
        buttons.addStretch()
        cancel = QPushButton("Cancelar")
        cancel.setAutoDefault(False)
        cancel.clicked.connect(dialog.reject)
        ok_btn = QPushButton("Entrar")
        ok_btn.setProperty("primary", True)
        ok_btn.setDefault(True)
        ok_btn.clicked.connect(dialog.accept)
        buttons.addWidget(cancel)
        buttons.addWidget(ok_btn)
        layout.addLayout(buttons)
        user_edit.setFocus()
        self._auth_dialog = (tab, dialog)
        accepted = dialog.exec() == QDialog.DialogCode.Accepted
        user, pwd = user_edit.text(), pwd_edit.text()
        user_edit.setText("")
        pwd_edit.setText("")
        self._auth_dialog = None
        dialog.deleteLater()
        if accepted and not self.closing and not tab.closed and isValid(authenticator):
            authenticator.setUser(user)
            authenticator.setPassword(pwd)
        elif not tab.closed and tab.view:
            # PySide6 cannot reset QAuthenticator to null; stop() aborts the 401 retry loop.
            tab.view.stop()

    def fs_access_request(self, tab, request):
        if (self.closing or tab.closed or tab.home or tab is not self.current
                or self._fsa_dialog):
            request.reject()
            return
        origin = request.origin()
        if origin.scheme() not in ("http", "https") or not origin.host():
            request.reject()
            return
        site = origin.toDisplayString().rstrip("/")
        is_dir = request.handleType() == QWebEngineFileSystemAccessRequest.HandleType.Directory
        kind = "a pasta" if is_dir else "o arquivo"
        flags = request.accessFlags()
        can_read = bool(flags & QWebEngineFileSystemAccessRequest.AccessFlag.Read)
        can_write = bool(flags & QWebEngineFileSystemAccessRequest.AccessFlag.Write)
        mode = "ler e gravar em" if (can_read and can_write) else ("gravar em" if can_write else "ler")
        local = request.filePath().toLocalFile() or request.filePath().toDisplayString()
        box = QMessageBox(
            QMessageBox.Icon.Question, "Acesso a arquivos",
            f"{site} deseja {mode} {kind}:\n{local}", parent=self,
        )
        box.setTextFormat(Qt.TextFormat.PlainText)
        allow = box.addButton("Permitir", QMessageBox.ButtonRole.AcceptRole)
        deny = box.addButton("Negar", QMessageBox.ButtonRole.RejectRole)
        box.setDefaultButton(deny)
        self._fsa_dialog = (tab, box)
        box.exec()
        self._fsa_dialog = None
        granted = box.clickedButton() is allow
        box.deleteLater()
        if not isValid(request):
            return
        if granted and not self.closing and not tab.closed:
            request.accept()
        else:
            request.reject()

    def open_devtools(self, tab=None, inspect=False):
        target = self.current if tab is None else tab
        if self.closing or not target or target.closed or target.home or not target.page:
            return
        if target.devtools is not None and isValid(target.devtools):
            target.devtools.show()
            target.devtools.raise_()
            target.devtools.activateWindow()
            if inspect:
                if isinstance(target.devtools, _DevToolsWindow):
                    target.page.triggerAction(Page.WebAction.InspectElement)
                else:
                    target.devtools.refresh_dom()
            return
        if _has_devtools_pak():
            dev = _DevToolsWindow(target, self)
            target.devtools = dev
            dev.show()
            if inspect:
                target.page.triggerAction(Page.WebAction.InspectElement)
        else:
            dev = _InspectorWindow(target, self)
            target.devtools = dev
            dev.show()

    def toggle_devtools(self):
        tab = self.current
        if not tab or tab.closed or tab.home or not tab.page:
            return
        if tab.devtools is not None and isValid(tab.devtools):
            self._close_devtools(tab)
        else:
            self.open_devtools(tab)

    def lifecycle_changed(self, tab, state):
        if tab.closed:
            return
        tab.frozen_at = monotonic() if state == State.Frozen else None
        if state == State.Discarded:
            tab.clear_unsaved()
        self.tab_info(tab)

    def progress(self, tab, pct):
        was_busy = not tab.home and tab.progress < 100
        tab.progress = pct
        if not tab.closed and tab is self.current:
            busy = not tab.home and pct < 100
            if busy != was_busy:
                self.sync_nav()
            else:
                self.ui.progress.setValue(pct if busy else 0)

    def finished(self, tab, ok):
        if tab.closed or self.closing:
            return
        tab.progress = 100
        tab.load_failed = not ok
        self._apply_zoom(tab)
        if ok and not tab.private:
            self.library.remember(tab.view.url().toString(QUrl.FullyEncoded), tab.view.title())
            self.schedule_session()
        if not ok:
            tab.clear_unsaved()
        else:
            self._apply_cosmetic(tab)
            if tab is not self.current and not tab.home:
                tab.probe_unsaved()
        self.tab_info(tab)
        if tab is self.current:
            self.sync_address()
            if ok and not tab.home and not tab.private:
                self._probe_page_language(tab)

    def crashed(self, tab):
        tab.clear_unsaved()
        tab.progress = 100
        tab.load_failed = True
        tab.printing = False
        self._cancel_tab_translation(tab)
        tab.page_lang = ""
        tab.translated_to = ""
        if tab in self.printing_tabs:
            self.printing_tabs.remove(tab)
            tab.dispose(self.profiles)
            return
        if self.video is tab:
            self.leave_video()
        self._close_devtools(tab)
        if not tab.closed and not self.closing and tab is self.current:
            self.hover.hide()
            self.sync_address()
            self.sync_nav()
            if not tab.home:
                self.message("Esta página parou de responder. Use Ctrl+R para recarregar.")

    def tab_info(self, tab):
        i = self._tab_index(tab)
        if tab.closed or self.closing or i < 0:
            return
        title = tab.title
        marker = icon("logo") if tab.home else (tab.view.icon() if tab.view else icon("globe"))
        if marker.isNull():
            marker = icon("globe")
        if tab.private:
            marker = icon("hourglass", PRIVATE)
            title = f"{tab.remaining}   {title}"
        tip = title[:180]
        if tab.sleeping and not tab.home:
            marker = icon("sleep")
            tip += " — Suspensa"
        elif tab.frozen and not tab.home:
            marker = icon("pause")
            tip += " — Pausada"
        elif not tab.home and tab.page and tab.page.isAudioMuted():
            marker = icon("muted", PRIVATE if tab.private else SOFT)
            tip += " — Sem som"
        elif not tab.home and tab.page and tab.page.recentlyAudible():
            marker = icon("sound", PRIVATE if tab.private else self.accent)
            tip += " — Áudio"
        if tab.pinned:
            tip += " — Fixada"
        label = "" if tab.pinned else title.replace("&", "&&")
        if self.strip.tabText(i) != label:
            self.strip.setTabText(i, label)
        tooltip = escape(tip)
        if self.strip.tabToolTip(i) != tooltip:
            self.strip.setTabToolTip(i, tooltip)
        self.strip.setTabIcon(i, marker)
        if tab.devtools is not None and isValid(tab.devtools):
            prefix = "DevTools" if isinstance(tab.devtools, _DevToolsWindow) else "Inspetor"
            tab.devtools.setWindowTitle(f"{prefix} — {title}")
        if tab is self.current:
            win_title = ("Aba temporária" if tab.private else title) + " — Brasa"
            if self.windowTitle() != win_title:
                self.setWindowTitle(win_title)
            self.sync_nav()

    def sync_nav(self):
        tab = self.current
        view = tab.view
        if tab.home:
            self.ui.back.setEnabled(bool(view) and not tab.before_first)
            self.ui.forward.setEnabled(tab.before_first)
        else:
            self.ui.back.setEnabled(True)
            self.ui.forward.setEnabled(bool(view) and view.history().canGoForward())
        busy = not tab.home and tab.progress < 100
        self.ui.reload.setEnabled(not tab.home)
        self.ui.reload.setIcon(icon("close" if busy else "reload"))
        self.ui.reload.setToolTip("Parar (Esc)" if busy else "Recarregar (Ctrl+R)")
        self.ui.progress.setValue(tab.progress if busy else 0)
        self.sync_star()

    def sync_address(self, force=False):
        tab = self.current
        if self.closing or not tab:
            return
        url = tab.view.url() if tab.view else QUrl(tab.pending_url)
        if force or not self.ui.address.hasFocus():
            self._hide_suggestions()
            self.ui.address.setText("" if tab.home else url.toDisplayString())
            self.ui.address.setCursorPosition(0)
        if tab.home:
            marker, tip = "search", "Pesquisar ou digitar endereço"
        elif url.scheme() == "https":
            if tab.load_failed:
                marker, tip = "info", "Falha ao carregar com HTTPS"
            else:
                marker, tip = "lock", "Endereço HTTPS"
        else:
            marker, tip = "globe", "Endereço sem HTTPS"
        self.ui.indicator.setPixmap(icon(marker).pixmap(17, 17))
        self.ui.indicator.setToolTip(tip)
        self.sync_key()
        self.sync_translate()
        self._sync_shield()
        self.sync_extensions()

    def sync_star(self):
        tab = self.current
        enabled = not tab.private and bool(tab.url)
        saved = enabled and self.library.contains(tab.url)
        self.ui.star.setEnabled(enabled)
        self.ui.star.setIcon(icon("star", self.accent, True) if saved else icon("star"))
        self.ui.star.setToolTip("Remover dos favoritos (Ctrl+D)" if saved else "Adicionar aos favoritos (Ctrl+D)")

    def star(self):
        tab = self.current
        if self.ui.star.isEnabled():
            added = self.library.toggle(tab.url, tab.title)
            self.message("Página adicionada aos favoritos." if added else "Favorito removido.")
        elif tab.private:
            self.message("Favoritos desativados nas abas temporárias.")

    def go_home(self):
        if self.video:
            self.exit_video()
        self._close_devtools(self.current)
        self.current.before_first = False
        self.current.home = True
        self.activate()

    def back(self):
        tab = self.current
        if tab.home and tab.view and not tab.before_first:
            tab.home = False
            self.activate()
        elif not tab.home:
            if tab.view.history().canGoBack():
                tab.view.back()
            else:
                tab.before_first = True
                tab.home = True
                self.activate()

    def forward(self):
        if self.current.home and self.current.before_first:
            self.current.before_first = False
            self.current.home = False
            self.activate()
        elif not self.current.home:
            self.current.view.forward()

    def reload_or_stop(self, force=False, bypass_cache=False):
        tab = self.current
        if not tab.home:
            if tab.page.isLoading() and not force:
                tab.view.stop()
            elif bypass_cache:
                tab.page.triggerAction(Page.WebAction.ReloadAndBypassCache)
            else:
                tab.view.reload()

    def zoom(self, step):
        tab = self.current
        if not tab.home and tab.view:
            view = tab.view
            value = round(min(5.0, max(0.25, view.zoomFactor() + step)), 2) if step else 1.0
            view.setZoomFactor(value)
            if not tab.private:
                host = view.url().host().lower().rstrip(".")
                if host:
                    value = self.library.set_zoom(host, value)
                    for other in self.tabs:
                        if (other is not tab and not other.private and not other.home and other.view
                                and other.view.url().host().lower().rstrip(".") == host):
                            other.view.setZoomFactor(value)
                    self._schedule_sync()
            self.message(f"Zoom de {value:.0%}")

    def locate(self):
        self.exit_video()
        self.ui.address.setFocus()
        self.ui.address.selectAll()

    def begin_find(self):
        self.exit_video()
        if self.current.home:
            self.home.search.setFocus()
        else:
            selected = " ".join(self.current.page.selectedText().split())[:120]
            self.ui.findbar.show()
            if selected:
                self.ui.field.setText(selected)
            self.ui.field.setFocus()
            self.ui.field.selectAll()

    def find_text(self, reverse=False):
        if not self.current.home and self.ui.findbar.isVisible():
            text = self.ui.field.text()
            if not text:
                self.ui.matches.clear()
            flags = Page.FindFlag.FindBackward if reverse else Page.FindFlag(0)
            self.current.page.findText(text, flags)

    def find_result(self, tab, result):
        if not tab.closed and tab is self.current and self.ui.findbar.isVisible():
            if self.ui.field.text():
                self.ui.matches.setText(f"{result.activeMatch()} / {result.numberOfMatches()}")
            else:
                self.ui.matches.clear()

    def end_find(self):
        if not self.ui.findbar.isHidden():
            self.ui.findbar.hide()
            self.ui.matches.clear()
            tab = self.last_tab
            if tab and not tab.closed and tab.view:
                tab.page.findText("")
                tab.view.setFocus()

    def measure(self):
        if self.closing or self._measuring:
            return
        self._measuring = True

        def worker():
            try:
                amount = memory_mib()
            except OSError:
                amount = -1
            if not self.closing and isValid(self):
                try:
                    self._measured.emit(amount)
                except RuntimeError:
                    pass

        Thread(target=worker, daemon=True).start()

    def _apply_memory(self, amount):
        self._measuring = False
        if self.closing or amount < 0:
            return
        text = f"{amount / 1024:.1f} GiB".replace(".", ",") if amount >= 1024 else f"{amount} MiB"
        self.ui.meter.setText(" " + text)
        self.ui.meter.setToolTip(f"Uso de RAM estimado em {amount} MiB. Gerenciar abas inativas")
        limit = LIMITS[self.options["limit"]]
        if limit and amount > limit:
            self.suspend(automatic=True)

    def candidates(self, automatic):
        return [t for t in self.tabs if t is not self.current and t.can_sleep(automatic)]

    def suspend(self, automatic=False):
        candidates = self.candidates(automatic)
        if not automatic:
            if not candidates:
                self.message("Nenhuma aba disponível para suspender.")
                return
            prompt = QMessageBox.question(
                self, "Suspender abas",
                "As abas inativas serão recarregadas quando você voltar a elas. "
                "Isso pode apagar dados não salvos. Suspender agora?",
                QMessageBox.Yes | QMessageBox.No, QMessageBox.No)
            if prompt != QMessageBox.Yes:
                return
            candidates = self.candidates(False)
            for tab in candidates:
                tab.page.setLifecycleState(State.Discarded)
            if candidates:
                self.message(f"Abas suspensas\u2002·\u2002{len(candidates)}")
            return
        discarded = frozen = 0
        for tab in candidates:
            if tab.frozen:
                tab.page.setLifecycleState(State.Discarded)
                discarded += 1
            else:
                tab.page.setLifecycleState(State.Frozen)
                frozen += 1
        if discarded:
            self.message(f"Abas suspensas\u2002·\u2002{discarded}")
        elif frozen:
            self.message(f"Abas pausadas\u2002·\u2002{frozen}")

    def memory_menu(self):
        menu = QMenu(self)
        frozen = sum(t.frozen for t in self.tabs)
        sleeping = sum(t.sleeping for t in self.tabs)
        menu.addAction(f"RAM estimada  ·  {self.ui.meter.text().strip()}").setEnabled(False)
        menu.addAction(f"Abas pausadas  ·  {frozen}").setEnabled(False)
        menu.addAction(f"Abas suspensas  ·  {sleeping}").setEnabled(False)
        menu.addSeparator()
        action = menu.addAction(icon("sleep"), "Suspender abas inativas", self.suspend)
        action.setEnabled(bool(self.candidates(False)))
        menu.addAction(icon("tune"), "Alterar limite de memória…", self.preferences)
        self.show_menu(menu, self.ui.meter)

    def duplicate_tab(self, tab):
        if not tab or tab.closed:
            return None
        idx = self._tab_index(tab)
        pos = idx + 1 if idx >= 0 else None
        if tab.url:
            return self.open_tab(tab.url, tab.expires, index=pos)
        return self.new_tab(tab.expires, index=pos)

    def suspend_tab(self, tab):
        if tab and not tab.closed and tab is not self.current and tab.can_sleep(False):
            tab.page.setLifecycleState(State.Discarded)

    def close_others(self, keep):
        if keep and not keep.closed and self._tab_index(keep) >= 0:
            for tab in [t for t in self.tabs if t is not keep and not t.pinned]:
                self.remove(tab)

    def toggle_mute(self, tab=None):
        target = self.current if tab is None else tab
        if target and not target.closed and not target.home and target.page:
            target.page.setAudioMuted(not target.page.isAudioMuted())
            self.tab_info(target)

    def open_in_tab(self, url):
        self.open_tab(url)

    def open_temporary(self, url):
        self.open_tab(url, self._temp_expiry())

    def search_text(self, text, source):
        url = search_url(text, self.options["provider"]).toString(QUrl.FullyEncoded)
        expires = (source.expires if not source.closed else self._temp_expiry()) if source and source.private else None
        self.open_tab(url, expires=expires)

    def page_menu(self, tab, point):
        if tab.closed or self.closing or not tab.view:
            return
        req = tab.view.lastContextMenuRequest()
        if not req:
            return
        menu = tab.view.createStandardContextMenu()
        page = tab.page
        for action in (page.action(Page.WebAction.OpenLinkInNewWindow),
                       page.action(Page.WebAction.ViewSource),
                       page.action(Page.WebAction.InspectElement)):
            if action:
                menu.removeAction(action)
        open_tab = page.action(Page.WebAction.OpenLinkInNewTab)
        if open_tab and "linke" in open_tab.text():
            open_tab.setText(open_tab.text().replace("linke", "link"))
        link = req.linkUrl()
        if link.scheme() in ("http", "https") and bool(link.host()) and "@" not in link.authority():
            url_str = link.toString(QUrl.FullyEncoded)
            temp = QAction(icon("hourglass", PRIVATE), "Abrir link em aba temporária", menu)
            temp.triggered.connect(lambda: self.open_temporary(url_str))
            actions = menu.actions()
            pos = actions.index(open_tab) + 1 if open_tab in actions else len(actions)
            if pos < len(actions):
                menu.insertAction(actions[pos], temp)
            else:
                menu.addAction(temp)
        selected = " ".join(req.selectedText().split())
        if selected:
            preview = (selected[:32] + ("…" if len(selected) > 32 else "")).replace("&", "&&")
            provider = self.options["provider"]
            menu.addSeparator()
            menu.addAction(icon("search"), f"Pesquisar “{preview}” no {provider}",
                           lambda: self.search_text(selected, tab))
            if self._translate_enabled():
                tgt = language_name(self.options["translate_lang"])
                raw_sel = req.selectedText()
                menu.addAction(icon("translate"), f"Traduzir “{preview}” para {tgt}",
                               lambda: self.translate_selection(raw_sel, tab))
        menu.addSeparator()
        if self._translate_enabled() and not tab.home:
            if tab.translated_to:
                menu.addAction(icon("translate"), "Mostrar texto original",
                               lambda: self.restore_current_page(tab))
            else:
                tgt = language_name(self.options["translate_lang"])
                menu.addAction(icon("translate"), f"Traduzir página para {tgt}",
                               lambda: self.translate_current_page())
        menu.addAction(icon("code"), "Inspecionar elemento", lambda: self.open_devtools(tab, inspect=True))
        self.show_menu(menu, tab.view, point)

    def print_pdf(self, tab=None):
        target = self.current if tab is None else tab
        if (self.closing or self.pdf_dialog or not target or target.closed or target.printing
                or target is not self.current or target.home or not target.page):
            return
        name = re.sub(r'[\x00-\x1f\x7f/\\:*?"<>|\u202a-\u202e\u2066-\u2069]', "", target.title)
        name = (name.strip(" .")[:80] or "pagina") + ".pdf"
        folder = (QStandardPaths.writableLocation(QStandardPaths.StandardLocation.DocumentsLocation)
                  or str(Path.home()))
        dialog = QFileDialog(self, "Salvar página como PDF")
        dialog.setAcceptMode(QFileDialog.AcceptMode.AcceptSave)
        dialog.setDefaultSuffix("pdf")
        dialog.setNameFilter("Documentos PDF (*.pdf);;Todos os arquivos (*)")
        dialog.setDirectory(folder)
        dialog.selectFile(name)
        self.pdf_dialog = (target, dialog)
        files = dialog.selectedFiles() if dialog.exec() else []
        self.pdf_dialog = None
        dialog.deleteLater()
        if not files or self.closing or target.closed or not target.page:
            return
        target.printing = True
        target.page.printToPdf(files[0])

    def pdf_done(self, tab, path, ok):
        tab.printing = False
        if tab in self.printing_tabs:
            self.printing_tabs.remove(tab)
            tab.dispose(self.profiles)
        if self.closing:
            return
        self.message(f"PDF salvo em {Path(path).name}" if ok else "Não foi possível salvar o PDF.")

    def tab_menu(self, point):
        index = self.strip.tabAt(point)
        if index < 0:
            return
        tab = self.strip.tabData(index)
        menu = QMenu(self)
        if not tab.private:
            menu.addAction(icon("pin"), "Desafixar aba" if tab.pinned else "Fixar aba",
                           lambda: self.toggle_pin(tab))
        if not tab.home and tab.url:
            menu.addAction(icon("plus"), "Duplicar aba", lambda: self.duplicate_tab(tab))
        if not tab.home and tab.page:
            muted = tab.page.isAudioMuted()
            menu.addAction(icon("sound" if muted else "muted"),
                           "Reativar som" if muted else "Silenciar aba",
                           lambda: self.toggle_mute(tab))
        if tab is not self.current and tab.can_sleep(False):
            menu.addAction(icon("sleep"), "Suspender aba", lambda: self.suspend_tab(tab))
        if menu.actions():
            menu.addSeparator()
        reopen = menu.addAction(icon("reload"), "Reabrir aba fechada", self.reopen)
        reopen.setEnabled(bool(self.closed_tabs))
        menu.addSeparator()
        menu.addAction(icon("close"), "Fechar aba", lambda: self.remove(tab))
        others = menu.addAction("Fechar outras abas", lambda: self.close_others(tab))
        others.setEnabled(any(t is not tab and not t.pinned for t in self.tabs))
        self.show_menu(menu, self.strip, point)

    def _tab_filter(self, tab=None):
        target = self.current if tab is None else tab
        profile = (
            target.profile if target and target.profile is not None
            else (None if target and target.private else self.profiles.normal)
        )
        return self.profiles.filters.get(profile)

    def _current_host(self, tab=None) -> str:
        target = self.current if tab is None else tab
        if not target or target.home or not target.url:
            return ""
        return normalize_host(QUrl(target.url).host())

    def _is_site_paused(self, tab=None) -> bool:
        target = self.current if tab is None else tab
        host = self._current_host(target)
        if not host:
            return False
        rules = self._tab_filter(target)
        if rules is not None:
            return rules.is_host_paused(host)
        return self.adblock.compiled.is_site_allowlisted(host)

    def _apply_cosmetic(self, tab):
        if self.closing or not tab or tab.closed or tab.home or not tab.page or not tab.url:
            return
        host = self._current_host(tab)
        if not host or not self.options["filter"] or self._is_site_paused(tab):
            tab.page.runJavaScript(
                remove_cosmetic_js("__brasa_cosmetic") + ";" + remove_cosmetic_js("__brasa_cosmetic_extra"),
                QWebEngineScript.ScriptWorldId.ApplicationWorld,
            )
            return
        selectors, needs_survey = self.adblock.compiled.cosmetic_selectors_for(host)
        tab.page.runJavaScript(
            cosmetic_css_js(selectors, "__brasa_cosmetic"),
            QWebEngineScript.ScriptWorldId.ApplicationWorld,
        )
        if not needs_survey:
            tab.page.runJavaScript(
                remove_cosmetic_js("__brasa_cosmetic_extra"),
                QWebEngineScript.ScriptWorldId.ApplicationWorld,
            )
            return
        url_snap = tab.url

        def on_survey(raw):
            if (self.closing or tab.closed or tab.home or not tab.page
                    or tab.url != url_snap or not self.options["filter"] or self._is_site_paused(tab)):
                return
            try:
                data = json.loads(raw) if isinstance(raw, str) and raw else {}
            except ValueError:
                return
            ids = data.get("ids") if isinstance(data, dict) else []
            classes = data.get("classes") if isinstance(data, dict) else []
            extra = self.adblock.compiled.match_surveyed_cosmetic(host, ids or [], classes or [])
            tab.page.runJavaScript(
                cosmetic_css_js(extra, "__brasa_cosmetic_extra"),
                QWebEngineScript.ScriptWorldId.ApplicationWorld,
            )

        tab.page.runJavaScript(_SURVEY_DOM_JS, QWebEngineScript.ScriptWorldId.ApplicationWorld, on_survey)

    def _on_adblock_reloaded(self):
        if self.closing:
            return
        self._sync_shield()
        for tab in self.tabs:
            if not tab.home and tab.view and tab.page and not tab.page.isLoading() and not tab.sleeping:
                self._apply_cosmetic(tab)

    def _current_blocked_logs(self):
        rules = self._tab_filter(self.current)
        return rules.recent_logs() if rules else []

    def toggle_site_adblock(self, tab=None):
        target = self.current if tab is None else tab
        host = self._current_host(target)
        if not host:
            return
        if target.private:
            rules = self._tab_filter(target)
            if rules is None:
                return
            paused = rules.toggle_session_pause(host)
            self._apply_cosmetic(target)
            self._sync_shield()
        else:
            paused = self.adblock.toggle_allowlist(host)
        self.message(
            f"Bloqueador pausado em {host} (recarregue com Ctrl+R se necessário)."
            if paused else f"Bloqueador reativado em {host}."
        )

    def blocked_count(self):
        rules = self._tab_filter(self.current)
        return rules.blocked if rules else 0

    def _sync_shield(self):
        if self.closing or not hasattr(self, "ui"):
            return
        enabled = self.options["filter"]
        host = self._current_host(self.current)
        paused = enabled and bool(host) and self._is_site_paused(self.current)
        if not enabled:
            self.ui.shield.setIcon(icon("off"))
            self.ui.shield.setToolTip("Bloqueio desativado")
        elif paused:
            self.ui.shield.setIcon(icon("shield", SOFT))
            self.ui.shield.setToolTip(f"Bloqueio pausado em {host}")
        else:
            self.ui.shield.setIcon(icon("shield", self.accent))
            self.ui.shield.setToolTip("Bloqueador de anúncios e rastreadores ativo")

    def clear_site_data(self):
        box = QMessageBox(
            QMessageBox.Icon.Question, "Limpar cookies e cache",
            "Remover todos os cookies e o cache HTTP do perfil normal?\n"
            "Você será desconectado dos sites. Os favoritos e o histórico serão mantidos.",
            parent=self,
        )
        confirm = box.addButton("Limpar dados", QMessageBox.ButtonRole.DestructiveRole)
        cancel = box.addButton("Cancelar", QMessageBox.ButtonRole.RejectRole)
        box.setDefaultButton(cancel)
        box.exec()
        accepted = box.clickedButton() is confirm
        box.deleteLater()
        if not accepted:
            return
        profile = self.profiles.get(False)
        profile.cookieStore().deleteAllCookies()
        profile.clearHttpCache()
        profile.clearAllVisitedLinks()
        self.message("Cookies e cache do perfil normal limpos.")

    def filter_menu(self):
        menu = QMenu(self)
        enabled = self.options["filter"]
        tab = self.current
        host = self._current_host(tab)
        rules = self._tab_filter(tab)
        paused = enabled and bool(host) and self._is_site_paused(tab)
        c = self.adblock.compiled
        menu.addAction(
            f"Bloqueador ({c.network_count:,} rede · {c.cosmetic_count:,} cosméticas)".replace(",", ".")
        ).setEnabled(False)
        menu.addAction(f"Bloqueados  ·  {self.blocked_count()}").setEnabled(False)
        if host and rules:
            menu.addAction(f"Bloqueados neste site  ·  {rules.blocked_for_host(host)}").setEnabled(False)
        if host and enabled:
            safe_host = host.replace("&", "&&")
            menu.addAction(
                f"Retomar bloqueio em {safe_host}" if paused else f"Pausar bloqueio em {safe_host}",
                lambda: self.toggle_site_adblock(tab),
            )
        menu.addAction("Desativar bloqueio" if enabled else "Ativar bloqueio",
                       lambda: self.save({**self.options, "filter": not enabled}))
        menu.addSeparator()
        menu.addAction(icon("shield"), "Listas e filtros (EasyList/uBlock)…",
                       lambda: self.adblock_dialog.present(0))
        menu.addAction("Ver registro de bloqueios…", lambda: self.adblock_dialog.present(3))
        menu.addSeparator()
        menu.addAction(f"DNS  ·  {self.options['dns']}").setEnabled(False)
        menu.addAction("Configurar DNS…", self.preferences)
        menu.addSeparator()
        menu.addAction("Limpar cookies e cache…", self.clear_site_data)
        self.show_menu(menu, self.ui.shield)

    def show_menu(self, menu, anchor, point=None):
        pt = QPoint(anchor.width() - menu.sizeHint().width(), anchor.height() + 6) if point is None else point
        menu.exec(anchor.mapToGlobal(pt))
        menu.deleteLater()

    def menu(self):
        menu = QMenu(self)
        for key, title, fn in [
            ("plus", "Nova aba\tCtrl+T", self.new_tab),
            ("hourglass", "Aba temporária\tCtrl+Shift+E", self.temporary),
            ("reload", "Reabrir aba fechada\tCtrl+Shift+T", self.reopen),
            (None, None, None),
            ("star", "Favoritos\tCtrl+Shift+O", lambda: self.library_dialog.present()),
            ("star", ("Ocultar barra de favoritos\tCtrl+Shift+B" if self.options["bookmarks_bar"]
                      else "Mostrar barra de favoritos\tCtrl+Shift+B"), self.toggle_bookmarks_bar),
            ("history", "Histórico\tCtrl+H", lambda: self.library_dialog.present(True)),
            ("key", "Senhas\tCtrl+Shift+P", lambda: self.password_dialog.present()),
            ("download", "Downloads\tCtrl+J", self.downloads.present),
            ("search", "Localizar na página\tCtrl+F", self.begin_find),
            ("translate", "Traduzir página\tCtrl+Shift+Y", self.toggle_translate_bar),
            ("code", "Ferramentas do desenvolvedor\tF12", self.toggle_devtools),
            ("print", "Salvar como PDF…\tCtrl+P", self.print_pdf),
            ("fullscreen", "Tela cheia\tF11", self.fullscreen),
            (None, None, None),
            ("sleep", "Suspender abas inativas", self.suspend),
            ("shield", "Bloqueador de anúncios…", lambda: self.adblock_dialog.present(0)),
            ("puzzle", "Extensões…\tCtrl+Shift+X", lambda: self.extensions_dialog.present()),
            ("film", "DRM Widevine…", lambda: self.widevine_dialog.present()),
            ("cloud", "Sincronização em nuvem…", lambda: self.sync_dialog.present()),
            ("tune", "Personalizar…\tCtrl+,", self.preferences),
            ("info", "Sobre o Brasa", self.about),
            (None, None, None),
            ("close", "Sair\tCtrl+Q", self.close),
        ]:
            if key is None:
                menu.addSeparator()
            else:
                menu.addAction(icon(key), title, lambda checked=False, call=fn: call())
        self.show_menu(menu, self.ui.more)

    def about(self):
        QMessageBox.about(self, "Sobre o Brasa", "<h2>Brasa 0.1.0</h2>"
                          "<p>Navegador experimental para Linux.</p>"
                          f"<p>Qt WebEngine · Chromium {qWebEngineChromiumVersion()}</p>"
                          "<p>Bloqueador compatível com EasyList/uBlock, extensões Chrome, "
                          "DRM Widevine sob demanda, cofre de senhas e sincronização criptografada AES-256-GCM. "
                          "As abas temporárias não tornam a navegação anônima.</p>")

    def refresh_style(self):
        self.accent = COLORS[self.options["accent"]]
        apply_style(QApplication.instance(), self.accent)
        enabled = self.options["filter"]
        self.profiles.enable_filter(enabled)
        self._sync_shield()

    def save(self, options):
        try:
            write_options(self.path, options)
        except OSError as e:
            set_dns(self.options["dns"])
            QMessageBox.warning(self, "Preferências", f"Não foi possível salvar as alterações.\n{e}")
            return
        filter_changed = options["filter"] != self.options["filter"]
        self.options = options
        self.downloads.configure(options["download_dir"], options["ask_download"])
        if not options["restore"]:
            self._save_session(force=True)
        else:
            self.schedule_session()
        if not options["passwords"]:
            self._hide_autofill()
            self._dismiss_password_bar()
        if options["translate_provider"] == "Desativado":
            for tab in self.tabs:
                self._cancel_tab_translation(tab)
            self._dismiss_translate_bar()
            self._hide_selection_card()
        self.refresh_style()
        if filter_changed:
            self._on_adblock_reloaded()
        self.sync_star()
        self.sync_key()
        self.sync_translate()
        self.sync_bookmarks_bar()
        if self.current.home:
            self.home.setup(options, self.current.private)
        self._sync_ram_timer()
        self.measure()
        self._schedule_sync()

    def preferences(self):
        dialog = Preferences(self.options, self)
        if dialog.exec():
            self.save(dialog.options)
        dialog.deleteLater()

    def fullscreen(self):
        if self.video:
            self.exit_video()
        elif self.isFullScreen():
            self.restore_window()
        else:
            self.was_maximized = self.isMaximized()
            self.showFullScreen()

    def restore_window(self):
        if self.was_maximized:
            self.showMaximized()
        else:
            self.showNormal()

    def web_fullscreen(self, tab, request):
        if request.toggleOn():
            if self.current is not tab or tab.home:
                request.reject()
                return
            request.accept()
            self.video = tab
            self.was_fullscreen = self.isFullScreen()
            if not self.was_fullscreen:
                self.was_maximized = self.isMaximized()
                self.showFullScreen()
            self.ui.hide()
            self._hide_suggestions()
            self._hide_autofill()
            self._hide_extension_popup()
            self._dismiss_password_bar()
            self._dismiss_translate_bar()
            self._hide_selection_card()
            self.hover.hide()
            self.message("Esc para sair da tela cheia   ·   " + request.origin().host())
        else:
            request.accept()
            self.leave_video()

    def leave_video(self):
        if self.video:
            self.video = None
            self.ui.show()
            self.notice.hide()
            if not self.was_fullscreen:
                self.restore_window()

    def exit_video(self):
        if self.video:
            self.video.page.triggerAction(Page.WebAction.ExitFullScreen)
            self.leave_video()

    def escape(self):
        if self.video:
            self.exit_video()
        elif self._autofill and self._autofill.isVisible():
            self._autofill.hide()
        elif self._extension_popup and self._extension_popup.isVisible():
            self._hide_extension_popup()
        elif self._selection_card and self._selection_card.isVisible():
            self._hide_selection_card()
        elif self._popup and self._popup.isVisible():
            if self._popup.currentIndex().isValid():
                self.ui.address.setText(self._typed_address)
            self._popup.hide()
        elif self.ui.translatebar.isVisible():
            self._dismiss_translate_bar(mark_dismissed=True)
        elif self.ui.passwordbar.isVisible():
            self._dismiss_password_bar()
        elif self.ui.findbar.isVisible():
            self.end_find()
        elif self.ui.address.hasFocus():
            self.sync_address(force=True)
            self.stack.currentWidget().setFocus()
        elif self.isFullScreen():
            self.restore_window()
        elif not self.current.home:
            self.current.view.stop()

    def cycle(self, delta):
        self.strip.setCurrentIndex((self.strip.currentIndex() + delta) % self.strip.count())

    def shortcuts(self):
        bindings = {
            "Ctrl+T": self.new_tab, "Ctrl+Shift+E": self.temporary,
            "Ctrl+Shift+N": self.temporary, "Ctrl+Shift+T": self.reopen,
            "Ctrl+W": self.close_current, "Ctrl+Q": self.close,
            "Ctrl+Tab": lambda: self.cycle(1), "Ctrl+Shift+Tab": lambda: self.cycle(-1),
            "Ctrl+PgDown": lambda: self.cycle(1), "Ctrl+PgUp": lambda: self.cycle(-1),
            "Alt+Left": self.back, "Alt+Right": self.forward, "Alt+Home": self.go_home,
            "Ctrl+L": self.locate, "Alt+D": self.locate, "F6": self.locate, "Ctrl+K": self.locate,
            "Ctrl+D": self.star,
            "F5": lambda: self.reload_or_stop(True), "Ctrl+R": lambda: self.reload_or_stop(True),
            "Ctrl+Shift+R": lambda: self.reload_or_stop(True, True),
            "Ctrl+F5": lambda: self.reload_or_stop(True, True),
            "Ctrl+J": self.downloads.present, "Ctrl+H": lambda: self.library_dialog.present(True),
            "Ctrl+Shift+O": lambda: self.library_dialog.present(),
            "Ctrl+Shift+P": lambda: self.password_dialog.present(),
            "Ctrl+Shift+L": self.trigger_autofill,
            "Ctrl+Shift+B": self.toggle_bookmarks_bar,
            "Ctrl+Shift+Y": self.toggle_translate_bar,
            "Ctrl+Shift+X": lambda: self.extensions_dialog.present(),
            "Ctrl+F": self.begin_find,
            "F12": self.toggle_devtools, "Ctrl+Shift+I": self.toggle_devtools,
            "F3": lambda: self.find_text() if self.ui.findbar.isVisible() else self.begin_find(),
            "Ctrl+G": lambda: self.find_text() if self.ui.findbar.isVisible() else self.begin_find(),
            "Shift+F3": lambda: self.find_text(True) if self.ui.findbar.isVisible() else self.begin_find(),
            "Ctrl+Shift+G": lambda: self.find_text(True) if self.ui.findbar.isVisible() else self.begin_find(),
            "Ctrl+P": self.print_pdf, "Ctrl+M": self.toggle_mute,
            "Ctrl++": lambda: self.zoom(.1), "Ctrl+=": lambda: self.zoom(.1),
            "Ctrl+-": lambda: self.zoom(-.1), "Ctrl+0": lambda: self.zoom(0),
            "F11": self.fullscreen, "Esc": self.escape, "Ctrl+,": self.preferences,
        }
        for n in range(1, 10):
            bindings[f"Ctrl+{n}"] = lambda i=n: self.strip.setCurrentIndex(
                self.strip.count() - 1 if i == 9 else i - 1)
        for key, callback in bindings.items():
            QShortcut(QKeySequence(key), self, activated=callback)

    def closeEvent(self, event):
        if self.closing:
            return
        if self.downloads.has_active():
            result = QMessageBox.question(self, "Downloads em andamento", "Cancelar os downloads e sair?",
                                          QMessageBox.Yes | QMessageBox.No, QMessageBox.No)
            if result != QMessageBox.Yes:
                event.ignore()
                return
            self.downloads.cancel_all()
        self.closing = True
        self._save_session(force=True)
        self._dismiss_password_bar()
        self._dismiss_translate_bar()
        self._hide_selection_card()
        self._hide_autofill()
        self._close_extension_ui()
        self._dismiss_dialogs()
        for tab in self.tabs:
            self._close_devtools(tab)
            self._cancel_tab_translation(tab)
        deadline = monotonic() + 3
        while (any(t.printing for t in self.tabs) or self.printing_tabs) and monotonic() < deadline:
            QApplication.processEvents()
        self.timer.stop()
        self.ram_timer.stop()
        self.adblock.cancel_update()
        self.sync_manager.close()
        self.downloads.close()
        if self._library_dialog is not None:
            self._library_dialog.close()
        if self._password_dialog is not None:
            self._password_dialog.close()
        if self._adblock_dialog is not None:
            self._adblock_dialog.close()
        if self._sync_dialog is not None:
            self._sync_dialog.close()
        if self._extensions_dialog is not None:
            self._extensions_dialog.close()
        if self._widevine_dialog is not None:
            self._widevine_dialog.close()
        self.extensions.detach()
        for tab in self.tabs + self.printing_tabs:
            tab.dispose(self.profiles)
        self.printing_tabs.clear()
        if self.profiles.normal:
            self.profiles.release(self.profiles.normal)
        self.passwords.close()
        self.library.close()
        super().closeEvent(event)
