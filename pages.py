"""Ownership of browser profiles and the lifetime of a web tab."""
from dataclasses import dataclass
from time import monotonic, time

from PySide6.QtCore import QUrl, Signal
from PySide6.QtWebEngineCore import QWebEnginePage, QWebEngineProfile, QWebEngineScript, QWebEngineSettings
from PySide6.QtWebEngineWidgets import QWebEngineView

from engine import RequestFilter
from passwords import password_script

State = QWebEnginePage.LifecycleState
Setting = QWebEngineSettings.WebAttribute
FREEZE_GRACE = 60
# shortcut: skips cross-origin iframes (isolated by SOP),
# upgrade to per-frame messaging if cross-origin editors need automatic-discard protection.
_TRACK_UNSAVED_JS = """(() => {
    const edited = new Map();
    window.__brasaEdited = edited;
    const rootOf = (node) => {
        let el = node && node.nodeType === 1 ? node : node && node.parentElement;
        if (!el || !el.isContentEditable) return null;
        while (el.parentElement && el.parentElement.isContentEditable) el = el.parentElement;
        return el;
    };
    const prune = () => {
        if (edited.size <= 16) return;
        for (const el of edited.keys()) if (!el.isConnected) edited.delete(el);
    };
    document.addEventListener("beforeinput", (e) => {
        if (!e.isTrusted) return;
        const root = rootOf(e.target);
        if (root && !edited.has(root)) {
            prune();
            edited.set(root, (root.textContent || "").trim());
        }
    }, true);
    document.addEventListener("input", (e) => {
        if (!e.isTrusted) return;
        const root = rootOf(e.target);
        if (root && !edited.has(root)) {
            prune();
            edited.set(root, "");
        }
    }, true);
})();"""
_UNSAVED_JS = """(() => {
    const types = new Set([
        "text", "search", "email", "url", "tel", "password",
        "number", "date", "time", "datetime-local", "month", "week", "file",
    ]);
    const scan = (doc) => {
        if (!doc) return false;
        for (const el of doc.querySelectorAll("input, textarea")) {
            if (el.disabled || el.readOnly) continue;
            if ((el.tagName === "TEXTAREA" || types.has(el.type)) && el.value !== el.defaultValue)
                return true;
        }
        const edited = doc.defaultView && doc.defaultView.__brasaEdited;
        if (edited) {
            for (const [el, orig] of edited.entries()) {
                if (!el.isConnected) edited.delete(el);
                else if ((el.textContent || "").trim() !== orig) return true;
            }
        }
        for (const frame of doc.querySelectorAll("iframe, frame")) {
            try {
                if (frame.contentDocument && scan(frame.contentDocument)) return true;
            } catch {}
        }
        return false;
    };
    return scan(document);
})()"""


def _unsaved_script():
    script = QWebEngineScript()
    script.setName("brasa-unsaved")
    script.setSourceCode(_TRACK_UNSAVED_JS)
    script.setInjectionPoint(QWebEngineScript.InjectionPoint.DocumentCreation)
    script.setWorldId(QWebEngineScript.ScriptWorldId.ApplicationWorld)
    script.setRunsOnSubFrames(True)
    return script


class Page(QWebEnginePage):
    consoleMessage = Signal(int, str, int, str)

    def __init__(self, profile, parent=None):
        super().__init__(profile, parent)
        self._capture_console = False

    def acceptNavigationRequest(self, url, kind, main_frame):
        if not main_frame:
            return super().acceptNavigationRequest(url, kind, main_frame)
        return (url.scheme() in ("http", "https") and bool(url.host()) and "@" not in url.authority()
                or url.toString() == "about:blank")

    def javaScriptConsoleMessage(self, level, message, lineNumber, sourceID):
        if self._capture_console:
            code = int(level.value) if hasattr(level, "value") else int(level)
            self.consoleMessage.emit(code, str(message), int(lineNumber), str(sourceID))


class Profiles:
    def __init__(self, parent, downloads, enabled, adblock=None, on_normal_profile=None):
        self.parent = parent
        self.downloads = downloads
        self.enabled = enabled
        self.adblock = adblock
        self.on_normal_profile = on_normal_profile
        self.normal = None
        self.filters = {}

    def get(self, private):
        if not private and self.normal is not None:
            return self.normal
        if private:
            profile = QWebEngineProfile(self.parent)
        else:
            profile = self.normal = QWebEngineProfile("principal", self.parent)
        profile.setHttpAcceptLanguage("pt-BR,pt;q=0.9,en;q=0.8")
        profile.setPersistentPermissionsPolicy(QWebEngineProfile.PersistentPermissionsPolicy.AskEveryTime)
        profile.downloadRequested.connect(self.downloads.handle)
        rules = RequestFilter(profile, self.adblock)
        rules.enabled = self.enabled
        profile.setUrlRequestInterceptor(rules)
        profile.scripts().insert(_unsaved_script())
        if not private:
            profile.scripts().insert(password_script())
        self.filters[profile] = rules
        settings = profile.settings()
        settings.setAttribute(Setting.NavigateOnDropEnabled, False)
        settings.setAttribute(Setting.PlaybackRequiresUserGesture, True)
        settings.setAttribute(Setting.WebRTCPublicInterfacesOnly, True)
        settings.setAttribute(Setting.LocalContentCanAccessFileUrls, False)
        settings.setAttribute(Setting.HyperlinkAuditingEnabled, False)
        settings.setAttribute(Setting.PdfViewerEnabled, True)
        settings.setAttribute(Setting.PluginsEnabled, True)
        settings.setAttribute(Setting.JavascriptCanOpenWindows, False)
        settings.setAttribute(Setting.FullScreenSupportEnabled, True)
        settings.setAttribute(Setting.ScrollAnimatorEnabled, True)
        settings.setAttribute(Setting.BackForwardCacheEnabled, True)
        settings.setAttribute(Setting.ScreenCaptureEnabled, True)
        settings.setUnknownUrlSchemePolicy(QWebEngineSettings.UnknownUrlSchemePolicy.DisallowUnknownUrlSchemes)
        if not private and self.on_normal_profile is not None:
            self.on_normal_profile(profile)
        return profile

    def enable_filter(self, enabled):
        self.enabled = enabled
        for rules in self.filters.values():
            rules.enabled = enabled

    def release(self, profile):
        if profile.isOffTheRecord():
            self.downloads.forget_profile(profile)
        profile.setUrlRequestInterceptor(None)
        del self.filters[profile]
        profile.deleteLater()


@dataclass(eq=False)
class Tab:
    expires: float | None = None
    view: QWebEngineView | None = None
    profile: object | None = None
    home: bool = True
    before_first: bool = False
    progress: int = 100
    closed: bool = False
    load_failed: bool = False
    printing: bool = False
    pinned: bool = False
    has_login_form: bool = False
    channel: object | None = None
    devtools: object | None = None
    page_lang: str = ""
    translated_to: str = ""
    translate_dismissed: bool = False
    translate_gen: int = 0
    translate_job: object | None = None
    frozen_at: float | None = None
    unsaved: bool | None = False
    _probe: int = 0
    pending_url: str = ""
    pending_title: str = ""

    @property
    def private(self):
        return self.expires is not None

    @property
    def url(self):
        if self.home:
            return ""
        if self.view:
            if self.view.url().scheme() in ("http", "https"):
                return self.view.url().toString(QUrl.FullyEncoded)
            return ""
        return self.pending_url

    @property
    def page(self):
        return self.view.page() if self.view else None

    @property
    def frozen(self):
        return self.page is not None and self.page.lifecycleState() == State.Frozen

    @property
    def sleeping(self):
        return (self.page is not None and self.page.lifecycleState() == State.Discarded
                or (not self.home and self.view is None and bool(self.pending_url)))

    @property
    def title(self):
        if self.home:
            return "Aba temporária" if self.private else "Nova aba"
        if self.view:
            return " ".join(self.view.title().split()) or self.view.url().host() or "Carregando…"
        return self.pending_title or QUrl(self.pending_url).host() or "Carregando…"

    @property
    def remaining(self):
        seconds = max(0, int(self.expires - time() + .999))
        return f"{seconds // 60:02}:{seconds % 60:02}"

    def clear_unsaved(self):
        self._probe += 1
        self.unsaved = False

    def probe_unsaved(self):
        p = self.page
        if (not p or self.closed or p.lifecycleState() != State.Active
                or self.view.url().scheme() not in ("http", "https")):
            return
        if p.isLoading():
            # Re-probe once loadFinished fires so edits made during a slow load are not lost.
            self._probe += 1
            self.unsaved = None
            return
        self._probe += 1
        token = self._probe
        self.unsaved = None

        def done(value):
            if not self.closed and self._probe == token:
                self.unsaved = bool(value)

        p.runJavaScript(_UNSAVED_JS, QWebEngineScript.ScriptWorldId.ApplicationWorld, done)

    def can_sleep(self, automatic=False):
        p = self.page
        if (not p or self.closed or self.printing or self.devtools is not None or self.sleeping
                or p.isVisible() or p.isLoading() or p.recentlyAudible()
                or self.view.url().scheme() not in ("http", "https")):
            return False
        if not automatic:
            return True
        if self.pinned:
            return False
        # Qt WebEngine recommends Frozen first for hidden Active tabs, then Discarded
        # after entering Frozen (while keeping Active for audible, loading, inspected,
        # or opener-related tabs). Automatic discard waits for FREEZE_GRACE and skips
        # tabs with unsaved form input, which Qt's recommendedState() does not protect.
        rec = p.recommendedState()
        if not self.frozen:
            return rec in (State.Frozen, State.Discarded)
        return (rec == State.Discarded and self.unsaved is False
                and self.frozen_at is not None and monotonic() - self.frozen_at >= FREEZE_GRACE)

    def dispose(self, profiles):
        self.closed = True
        self.clear_unsaved()
        self.frozen_at = None
        if self.translate_job is not None:
            self.translate_job.cancel()
            self.translate_job = None
        if self.devtools is not None:
            dev = self.devtools
            self.devtools = None
            if self.page:
                self.page.setDevToolsPage(None)
            dev.close()
            dev.deleteLater()
        if self.view:
            self.view.stop()
            if self.channel is not None and self.page:
                self.page.setWebChannel(None)
                self.channel = None
            profile = self.profile
            self.profile = None
            self.view.deleteLater()
            if self.private and profile is not None:
                profiles.release(profile)
