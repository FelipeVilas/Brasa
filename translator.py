"""Integrated page and selection translation with local language detection."""
from ipaddress import ip_address
import json
import re
from threading import Event, Thread

from PySide6.QtCore import QObject, QPoint, QSignalBlocker, Qt, QUrl, Signal
from PySide6.QtWidgets import (
    QApplication, QComboBox, QFrame, QHBoxLayout, QLabel, QPlainTextEdit, QPushButton, QVBoxLayout,
)
from shiboken6 import isValid

from design import button, icon

TRANSLATE_PROVIDERS = ("Google", "MyMemory", "LibreTranslate", "Desativado")
DEFAULT_LIBRETRANSLATE_URL = "http://127.0.0.1:5000"
LANGUAGES = {
    "pt": "Português",
    "en": "Inglês",
    "es": "Espanhol",
    "fr": "Francês",
    "de": "Alemão",
    "it": "Italiano",
    "ja": "Japonês",
    "ko": "Coreano",
    "zh-CN": "Chinês",
    "ru": "Russo",
    "ar": "Árabe",
    "nl": "Holandês",
    "pl": "Polonês",
    "tr": "Turco",
    "uk": "Ucraniano",
    "hi": "Hindi",
}

_MAX_RESPONSE_BYTES = 2 * 1024 * 1024
_MAX_SEGMENTS = 400
_MAX_TOTAL_CHARS = 45000
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]")
_WORD_RE = re.compile(r"[a-zA-ZÀ-ÖØ-öø-ÿĀ-ž]+")
_URL_RE = re.compile(r"https?://\S+|\S+@\S+\.\S+")

_STOPWORDS = {
    "pt": frozenset({
        "que", "não", "nao", "com", "para", "uma", "por", "mais", "como", "dos", "das",
        "seu", "sua", "seus", "suas", "são", "sao", "está", "esta", "você", "voce",
        "sobre", "pelo", "pela", "entre", "também", "tambem", "pode", "quando", "muito",
        "nos", "nas", "foi", "ser", "tem", "sem", "isso", "este", "esse", "aqui",
    }),
    "en": frozenset({
        "the", "and", "that", "with", "for", "from", "this", "have", "are", "was",
        "were", "not", "but", "you", "your", "all", "can", "will", "more", "about",
        "which", "their", "what", "when", "they", "been", "into", "has", "also",
        "there", "would", "could", "should", "our", "other", "than", "then",
    }),
    "es": frozenset({
        "los", "las", "del", "por", "con", "una", "pero", "más", "mas", "como", "este",
        "esta", "para", "sobre", "entre", "también", "tambien", "puede", "cuando",
        "muy", "sin", "sus", "son", "está", "desde", "todo", "todos", "donde", "qué",
        "nosotros", "hacia", "hasta", "porque", "tiene", "hacer", "ese", "esa",
    }),
    "fr": frozenset({
        "les", "des", "est", "une", "dans", "pour", "que", "avec", "plus", "pas",
        "sur", "sont", "mais", "nous", "vous", "par", "comme", "tout", "tous", "cette",
        "aux", "aussi", "elle", "ils", "être", "etre", "fait", "leur", "leurs", "très",
        "tres", "sans", "peut", "chez", "dont", "qui", "quoi", "donc",
    }),
    "de": frozenset({
        "der", "die", "das", "und", "ist", "nicht", "mit", "ein", "eine", "auch",
        "auf", "für", "fur", "von", "den", "dem", "des", "sich", "als", "sind",
        "werden", "wird", "bei", "nach", "oder", "aber", "über", "uber", "aus",
        "wenn", "noch", "nur", "wie", "einer", "einem", "einen", "kann", "durch",
    }),
    "it": frozenset({
        "che", "non", "per", "una", "con", "sono", "della", "degli", "delle", "più",
        "piu", "come", "anche", "questo", "questa", "dalla", "nella", "nelle", "nel",
        "nei", "sul", "sulla", "tra", "fra", "suo", "sua", "loro", "essere", "stato",
        "tutto", "tutti", "dove", "quando", "molto", "può", "puo", "ogni",
    }),
    "nl": frozenset({
        "het", "een", "van", "dat", "niet", "voor", "met", "zijn", "aan", "ook",
        "maar", "naar", "bij", "uit", "als", "door", "over", "worden", "wordt",
        "deze", "meer", "heeft", "hebben", "geen", "nog", "wel", "kunnen", "alle",
    }),
    "pl": frozenset({
        "nie", "jest", "się", "sie", "oraz", "jako", "dla", "przez", "tylko", "może",
        "moze", "które", "ktore", "który", "ktory", "być", "byc", "tego", "tym",
        "przy", "bardzo", "wszystkie", "jednak", "lub", "tak", "już", "juz", "ale",
    }),
    "tr": frozenset({
        "bir", "ve", "bu", "için", "icin", "ile", "daha", "olarak", "gibi", "olan",
        "çok", "cok", "sonra", "kadar", "ancak", "veya", "her", "ama", "hem",
        "üzerinde", "nasıl", "neden", "bunun", "diğer", "şimdi", "tarafından",
    }),
}

_CHAR_HINTS = {
    "pt": frozenset("ãõç"),
    "es": frozenset("ñ¿¡"),
    "de": frozenset("ßäöü"),
    "fr": frozenset("œçàèêëîïôûù"),
    "pl": frozenset("ąćęłńśźż"),
    "tr": frozenset("ğışçöü"),
}

_DETECT_PAGE_JS = """(() => {
    const htmlLang = (document.documentElement && document.documentElement.lang) || "";
    let metaLang = "";
    const meta = document.querySelector('meta[http-equiv="content-language" i], meta[property="og:locale" i]');
    if (meta) metaLang = meta.getAttribute("content") || "";
    const skip = new Set([
        "SCRIPT", "STYLE", "NOSCRIPT", "TEMPLATE", "CODE", "PRE", "KBD", "SAMP",
        "VAR", "TEXTAREA", "INPUT", "SELECT", "OPTION", "SVG", "MATH", "IFRAME",
    ]);
    let sample = "";
    if (document.body) {
        const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
        let node;
        while ((node = walker.nextNode()) && sample.length < 1200) {
            const val = (node.nodeValue || "").trim();
            if (val.length < 2) continue;
            let el = node.parentElement;
            let blocked = false;
            while (el && el !== document.body) {
                if (skip.has(el.tagName) || el.hidden || el.translate === false) {
                    blocked = true;
                    break;
                }
                el = el.parentElement;
            }
            if (!blocked) sample += (sample ? " " : "") + val;
        }
    }
    return JSON.stringify({
        lang: (htmlLang || metaLang).slice(0, 32),
        title: (document.title || "").slice(0, 200),
        sample: sample.slice(0, 1200),
    });
})()"""

_EXTRACT_DOM_JS = f"""(() => {{
    const MAX_SEG = {_MAX_SEGMENTS};
    const MAX_CHARS = {_MAX_TOTAL_CHARS};
    const skip = new Set([
        "SCRIPT", "STYLE", "NOSCRIPT", "TEMPLATE", "CODE", "PRE", "KBD", "SAMP",
        "VAR", "TEXTAREA", "INPUT", "SELECT", "OPTION", "SVG", "MATH", "IFRAME",
        "OBJECT", "EMBED", "AUDIO", "VIDEO",
    ]);
    const letterRe = /\\p{{L}}/u;
    const urlRe = /^(?:https?:\\/\\/\\S+|\\S+@\\S+\\.\\S+)$/i;
    let state = window.__brasaTrans;
    if (!state) {{
        state = window.__brasaTrans = {{ origTitle: document.title || "", nodes: [], map: new WeakMap() }};
    }} else {{
        state.nodes = state.nodes.filter((e) => e.node.isConnected);
    }}
    const unique = [];
    const seen = new Set();
    let totalChars = 0;
    const addSeg = (core) => {{
        if (!core || seen.has(core) || unique.length >= MAX_SEG || totalChars + core.length > MAX_CHARS) return;
        seen.add(core);
        unique.push(core);
        totalChars += core.length;
    }};
    const titleCore = state.origTitle.replace(/[\\r\\n]+/g, " ").trim();
    if (titleCore.length >= 2 && letterRe.test(titleCore) && !urlRe.test(titleCore)) {{
        addSeg(titleCore);
    }}
    if (document.body) {{
        const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
        let node;
        while ((node = walker.nextNode())) {{
            let entry = state.map.get(node);
            if (!entry) {{
                const raw = node.nodeValue || "";
                if (raw.length < 2) continue;
                let el = node.parentElement;
                let blocked = false;
                while (el && el !== document.body) {{
                    if (skip.has(el.tagName) || el.hidden || el.translate === false
                            || el.isContentEditable
                            || (el.classList && el.classList.contains("notranslate"))) {{
                        blocked = true;
                        break;
                    }}
                    el = el.parentElement;
                }}
                if (blocked) continue;
                const match = raw.match(/^(\\s*)([\\s\\S]*?)(\\s*)$/);
                const core = (match ? match[2] : raw).replace(/[\\r\\n]+/g, " ").trim();
                if (core.length < 2 || !letterRe.test(core) || urlRe.test(core)) continue;
                entry = {{ node, orig: raw, lead: match ? match[1] : "", trail: match ? match[3] : "", core }};
                state.map.set(node, entry);
                state.nodes.push(entry);
            }}
            addSeg(entry.core);
        }}
    }}
    return JSON.stringify({{ title: titleCore, segments: unique }});
}})()"""

_RESTORE_DOM_JS = """(() => {
    const state = window.__brasaTrans;
    if (!state) return false;
    if (typeof state.origTitle === "string") document.title = state.origTitle;
    for (const entry of state.nodes) {
        if (entry.node && entry.node.isConnected) entry.node.nodeValue = entry.orig;
    }
    return true;
})()"""


def apply_dom_js(mapping: dict[str, str]) -> str:
    payload = json.dumps(mapping, ensure_ascii=False)
    return (
        "(() => {"
        "const state = window.__brasaTrans; if (!state) return 0;"
        f"const map = {payload};"
        "const tCore = (state.origTitle || '').replace(/[\\r\\n]+/g, ' ').trim();"
        "if (tCore && Object.prototype.hasOwnProperty.call(map, tCore)) document.title = map[tCore];"
        "let n = 0;"
        "for (const entry of state.nodes) {"
        "  if (entry.node && entry.node.isConnected && Object.prototype.hasOwnProperty.call(map, entry.core)) {"
        "    entry.node.nodeValue = entry.lead + map[entry.core] + entry.trail;"
        "    n++;"
        "  }"
        "}"
        "return n;"
        "})()"
    )


class TranslationError(Exception):
    """Erro operacional ao traduzir via provedor configurado."""


def normalize_lang(code: str) -> str:
    raw = (code or "").strip().replace("_", "-").split(",")[0].strip().lower()
    if not raw or raw in ("auto", "und", "zxx", "mul"):
        return ""
    if raw.startswith("zh"):
        return "zh-CN"
    base = raw.split("-", 1)[0]
    if base in LANGUAGES:
        return base
    return base if re.fullmatch(r"[a-z]{2,3}", base) else ""


def same_language(a: str, b: str) -> bool:
    na, nb = normalize_lang(a), normalize_lang(b)
    return bool(na and nb and na == nb)


def language_name(code: str) -> str:
    norm = normalize_lang(code)
    if not norm:
        return "Idioma desconhecido"
    return LANGUAGES.get(norm, norm.upper())


def _is_loopback_host(host: str) -> bool:
    clean = host.strip().lower().rstrip(".").strip("[]")
    if clean == "localhost" or clean.endswith(".localhost"):
        return True
    try:
        return ip_address(clean).is_loopback
    except ValueError:
        return False


def validate_translate_url(raw: str) -> str:
    """Valida URL do servidor LibreTranslate: HTTPS remoto ou HTTP apenas loopback."""
    if not isinstance(raw, str):
        raise ValueError("Endereço do servidor de tradução inválido.")
    text = raw.strip()
    if not text:
        return ""
    if _CTRL_RE.search(text):
        raise ValueError("O endereço do servidor contém caracteres inválidos.")
    url = QUrl(text)
    if (not url.isValid() or url.scheme() not in ("http", "https")
            or not url.host() or "@" in url.authority() or url.port() == 0):
        raise ValueError("Informe um endereço HTTP(S) válido para o servidor LibreTranslate.")
    if url.scheme() == "http" and not _is_loopback_host(url.host()):
        raise ValueError("Servidores remotos de tradução devem usar HTTPS (HTTP permitido apenas em localhost).")
    return url.toString(QUrl.ComponentFormattingOption.FullyEncoded).rstrip("/")


def detect_language(text: str, html_lang: str = "") -> str:
    """Detecta o idioma localmente (sem requisições de rede) combinando <html lang> e heurística lexical."""
    declared = normalize_lang(html_lang)
    cleaned = _URL_RE.sub(" ", text or "")
    # 1. Script-based detection catches non-Latin pages even when <html lang> is missing or wrong.
    counts = {"ja": 0, "ko": 0, "zh": 0, "cyr": 0, "uk_char": 0, "ar": 0, "hi": 0, "latin": 0}
    for ch in cleaned:
        cp = ord(ch)
        if 0x3040 <= cp <= 0x30FF:
            counts["ja"] += 1
        elif 0xAC00 <= cp <= 0xD7AF or 0x1100 <= cp <= 0x11FF:
            counts["ko"] += 1
        elif 0x4E00 <= cp <= 0x9FFF:
            counts["zh"] += 1
        elif 0x0400 <= cp <= 0x04FF:
            counts["cyr"] += 1
            if ch in "іїєґІЇЄҐ":
                counts["uk_char"] += 1
        elif 0x0600 <= cp <= 0x06FF:
            counts["ar"] += 1
        elif 0x0900 <= cp <= 0x097F:
            counts["hi"] += 1
        elif ch.isalpha():
            counts["latin"] += 1
    total_letters = sum(counts[k] for k in ("ja", "ko", "zh", "cyr", "ar", "hi", "latin"))
    if total_letters >= 10:
        if counts["ja"] >= 2 and (counts["ja"] + counts["zh"]) / total_letters >= 0.2:
            return "ja"
        if counts["ko"] >= 8 and counts["ko"] / total_letters >= 0.2:
            return "ko"
        if counts["zh"] >= 10 and counts["zh"] / total_letters >= 0.25:
            return "zh-CN"
        if counts["cyr"] >= 10 and counts["cyr"] / total_letters >= 0.25:
            if declared in ("uk", "ru") and not counts["uk_char"]:
                return declared
            return "uk" if counts["uk_char"] >= 2 else "ru"
        if counts["ar"] >= 10 and counts["ar"] / total_letters >= 0.25:
            return "ar"
        if counts["hi"] >= 10 and counts["hi"] / total_letters >= 0.25:
            return "hi"

    # 2. Latin-script stopword + diacritic scoring.
    words = [w.lower() for w in _WORD_RE.findall(cleaned)]
    if len(words) >= 6 and counts["latin"] >= 35:
        lower = cleaned.lower()
        scores = {}
        for lang, stops in _STOPWORDS.items():
            score = sum(2 for w in words if w in stops)
            hints = _CHAR_HINTS.get(lang)
            if hints:
                score += min(6, sum(1 for ch in lower if ch in hints))
            if lang == "pt" and ("ção" in lower or "ções" in lower):
                score += 3
            scores[lang] = score
        ranked = sorted(scores.items(), key=lambda item: item[1], reverse=True)
        best_lang, best_score = ranked[0]
        second_score = ranked[1][1] if len(ranked) > 1 else 0
        if best_score >= 6 and best_score >= second_score * 1.5 + 2:
            return best_lang
        if not declared and best_score >= 4 and best_score > second_score:
            return best_lang
    return declared


def _http_request(url: str, data: bytes | None = None, headers: dict[str, str] | None = None,
                  timeout: float = 12.0) -> bytes:
    """Requisição HTTP isolada (sem cookies, sem Referer, com validação de redirecionamentos e limite de bytes)."""
    import ssl
    import urllib.error
    import urllib.request

    validate_translate_url(url)

    class _SafeRedirect(urllib.request.HTTPRedirectHandler):
        max_redirections = 3

        def redirect_request(self, req, fp, code, msg, hdrs, newurl):
            validate_translate_url(newurl)
            return super().redirect_request(req, fp, code, msg, hdrs, newurl)

    ctx = ssl.create_default_context()
    opener = urllib.request.build_opener(
        _SafeRedirect(),
        urllib.request.HTTPSHandler(context=ctx),
        urllib.request.HTTPHandler(),
    )
    req_headers = {"User-Agent": "Brasa/0.1", "Accept": "application/json"}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, data=data, headers=req_headers)
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read(_MAX_RESPONSE_BYTES + 1)
            if len(raw) > _MAX_RESPONSE_BYTES:
                raise TranslationError("Resposta do provedor excedeu o limite seguro.")
            return raw
    except urllib.error.HTTPError as exc:
        code = exc.code
        exc.close()
        if code == 429:
            raise TranslationError("Limite temporário do provedor atingido. Tente novamente em instantes.") from exc
        raise TranslationError(f"O provedor de tradução retornou HTTP {code}.") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise TranslationError(f"Não foi possível conectar ao provedor de tradução ({exc}).") from exc
    except ValueError as exc:
        raise TranslationError(str(exc)) from exc


def _google_request(text: str, source: str, target: str, timeout: float) -> tuple[str, str]:
    import urllib.parse

    src = normalize_lang(source) or "auto"
    tgt = normalize_lang(target) or "pt"
    qs = urllib.parse.urlencode({"client": "gtx", "sl": src, "tl": tgt, "dt": "t"})
    url = f"https://translate.googleapis.com/translate_a/single?{qs}"
    body = urllib.parse.urlencode([("q", text)]).encode("utf-8")
    raw = _http_request(url, data=body, headers={"Content-Type": "application/x-www-form-urlencoded"}, timeout=timeout)
    try:
        data = json.loads(raw.decode("utf-8"))
        chunks = data[0] if isinstance(data, list) and data else None
        if not isinstance(chunks, list):
            raise ValueError("chunks")
        translated = "".join(part[0] for part in chunks if isinstance(part, list) and part and isinstance(part[0], str))
        detected = normalize_lang(data[2]) if len(data) > 2 and isinstance(data[2], str) else ""
    except (ValueError, TypeError, UnicodeDecodeError) as exc:
        raise TranslationError("Resposta inesperada do Google Tradutor.") from exc
    return translated, detected


def _libretranslate_request(segments: list[str], source: str, target: str, base_url: str,
                            timeout: float) -> tuple[list[str], str]:
    base = validate_translate_url(base_url) or DEFAULT_LIBRETRANSLATE_URL
    src = normalize_lang(source) or "auto"
    tgt = normalize_lang(target) or "pt"
    lt_src = "zh" if src == "zh-CN" else src
    lt_tgt = "zh" if tgt == "zh-CN" else tgt
    url = f"{base}/translate"

    def post(payload_q):
        body = json.dumps({
            "q": payload_q,
            "source": lt_src,
            "target": lt_tgt,
            "format": "text",
        }).encode("utf-8")
        raw = _http_request(url, data=body, headers={"Content-Type": "application/json"}, timeout=timeout)
        try:
            data = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise TranslationError("Resposta inesperada do LibreTranslate.") from exc
        if not isinstance(data, dict) or "translatedText" not in data:
            err = data.get("error") if isinstance(data, dict) else ""
            raise TranslationError(f"Erro no LibreTranslate: {err}" if err else "Resposta inválida do LibreTranslate.")
        det_info = data.get("detectedLanguage")
        det = normalize_lang(det_info.get("language", "")) if isinstance(det_info, dict) else ""
        return data["translatedText"], det

    if len(segments) == 1:
        text, det = post(segments[0])
        if isinstance(text, list):
            text = str(text[0]) if text else ""
        return [str(text)], det

    try:
        result, det = post(segments)
        if isinstance(result, list) and len(result) == len(segments):
            return [str(item) for item in result], det
    except TranslationError as exc:
        # Older LibreTranslate instances reject array payloads with HTTP 400/422; fall back to joined text.
        if "HTTP 400" not in str(exc) and "HTTP 422" not in str(exc):
            raise
    return _translate_joined(segments, lambda joined: _lt_joined_call(post, joined))


def _lt_joined_call(post_fn, joined: str) -> tuple[str, str]:
    result, det = post_fn(joined)
    if isinstance(result, list):
        result = "\n".join(str(x) for x in result)
    return str(result), det


def _mymemory_request(text: str, source: str, target: str, timeout: float) -> tuple[str, str]:
    import urllib.parse

    tgt = normalize_lang(target) or "pt"
    src = normalize_lang(source) or detect_language(text)
    if not src or src == tgt:
        src = "en" if tgt != "en" else "pt"
    qs = urllib.parse.urlencode({"q": text, "langpair": f"{src}|{tgt}"})
    url = f"https://api.mymemory.translated.net/get?{qs}"
    raw = _http_request(url, timeout=timeout)
    try:
        data = json.loads(raw.decode("utf-8"))
        if data.get("quotaFinished"):
            raise TranslationError("Cota diária gratuita do MyMemory atingida.")
        status = int(data.get("responseStatus", 0))
        if status != 200:
            detail = str(data.get("responseDetails") or f"HTTP {status}")
            raise TranslationError(f"MyMemory: {detail}")
        translated = data["responseData"]["translatedText"]
        if not isinstance(translated, str):
            raise ValueError("translatedText")
    except TranslationError:
        raise
    except (ValueError, KeyError, TypeError, UnicodeDecodeError) as exc:
        raise TranslationError("Resposta inesperada do MyMemory.") from exc
    return translated, src


def _translate_joined(segments: list[str], fn) -> tuple[list[str], str]:
    """Traduz um lote unido por \\n e subdivide recursivamente em caso raro de desalinhamento de linhas."""
    if len(segments) == 1:
        out, det = fn(segments[0])
        return [out], det
    clean = [s.replace("\r\n", " ").replace("\n", " ").replace("\r", " ") for s in segments]
    out, det = fn("\n".join(clean))
    lines = out.split("\n")
    if len(lines) == len(clean):
        return lines, det
    mid = len(clean) // 2
    left, det_l = _translate_joined(clean[:mid], fn)
    right, det_r = _translate_joined(clean[mid:], fn)
    return left + right, det or det_l or det_r


def translate_segments(segments: list[str], target: str, provider: str = "Google",
                       source: str = "auto", custom_url: str = "", timeout: float = 12.0) -> tuple[list[str], str]:
    """Traduz uma lista de segmentos com o provedor selecionado. Retorna (traduzidos, idioma_detectado)."""
    if not segments:
        return [], normalize_lang(source)
    if provider == "Desativado":
        raise TranslationError("A tradução integrada está desativada nas preferências.")
    if provider == "Google":
        return _translate_joined(segments, lambda joined: _google_request(joined, source, target, timeout))
    if provider == "LibreTranslate":
        return _libretranslate_request(segments, source, target, custom_url, timeout)
    if provider == "MyMemory":
        return _translate_joined(segments, lambda joined: _mymemory_request(joined, source, target, timeout))
    raise TranslationError(f"Provedor de tradução desconhecido: {provider}")


def chunk_segments(segments: list[str], provider: str) -> list[list[str]]:
    if provider == "MyMemory":
        max_chars, max_items = 450, 10
    elif provider == "LibreTranslate":
        max_chars, max_items = 3500, 40
    else:
        max_chars, max_items = 2800, 35
    batches, cur, size = [], [], 0
    for seg in segments:
        if cur and (len(cur) >= max_items or size + len(seg) + 1 > max_chars):
            batches.append(cur)
            cur, size = [], 0
        cur.append(seg)
        size += len(seg) + 1
    if cur:
        batches.append(cur)
    return batches


class TranslationJob(QObject):
    """Executa tradução em lote ou seleção em thread daemon com suporte a cancelamento."""
    batchReady = Signal(int, dict, str, int, int)
    finished = Signal(int, str)
    failed = Signal(int, str)

    def __init__(self, job_id: int, segments: list[str], target: str, provider: str,
                 source: str = "auto", custom_url: str = "", single: bool = False, parent=None):
        super().__init__(parent)
        self.job_id = job_id
        self.segments = list(segments)
        self.target = target
        self.provider = provider
        self.source = source
        self.custom_url = custom_url
        self.single = single
        self._cancel = Event()

    def cancel(self):
        self._cancel.set()

    def start(self):
        Thread(target=self._run, daemon=True).start()

    def _emit(self, signal, *args):
        if not self._cancel.is_set() and isValid(self):
            try:
                signal.emit(*args)
            except RuntimeError:
                pass

    def _run(self):
        try:
            batches = [[self.segments[0]]] if (self.single and self.segments) else chunk_segments(
                self.segments, self.provider
            )
            total = len(batches)
            detected = normalize_lang(self.source)
            for idx, batch in enumerate(batches, 1):
                if self._cancel.is_set():
                    return
                translated, det = translate_segments(
                    batch, self.target, self.provider,
                    source=detected or self.source, custom_url=self.custom_url,
                )
                if self._cancel.is_set():
                    return
                if det and not detected:
                    detected = det
                mapping = dict(zip(batch, translated))
                self._emit(self.batchReady, self.job_id, mapping, detected, idx, total)
            self._emit(self.finished, self.job_id, detected)
        except Exception as exc:
            self._emit(self.failed, self.job_id, str(exc) or "Falha ao traduzir.")


class TranslateBar(QFrame):
    """Barra discreta de tradução de página integrada ao topo do navegador."""
    translateRequested = Signal(str)
    restoreRequested = Signal()
    cancelRequested = Signal()
    neverHostRequested = Signal()
    dismissed = Signal()

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("translateBar")
        self._state = "idle"
        self._target = "pt"
        layout = QHBoxLayout(self)
        layout.setContentsMargins(12, 6, 12, 6)
        layout.setSpacing(8)
        glyph = QLabel()
        glyph.setPixmap(icon("translate").pixmap(18, 18))
        layout.addWidget(glyph)
        self.status = QLabel()
        self.status.setTextFormat(Qt.TextFormat.PlainText)
        self.status.setStyleSheet("font-size:13px;")
        layout.addWidget(self.status)
        self.lang_box = QComboBox()
        for code, label in LANGUAGES.items():
            self.lang_box.addItem(label, code)
        self.lang_box.currentIndexChanged.connect(self._on_lang_changed)
        layout.addWidget(self.lang_box)
        self.action_btn = QPushButton("Traduzir")
        self.action_btn.setProperty("primary", True)
        self.action_btn.setAutoDefault(False)
        self.action_btn.clicked.connect(self._on_action)
        layout.addWidget(self.action_btn)
        self.never_btn = QPushButton("Nunca neste site")
        self.never_btn.setAutoDefault(False)
        self.never_btn.clicked.connect(self.neverHostRequested.emit)
        layout.addWidget(self.never_btn)
        layout.addStretch(1)
        self.hint = QLabel()
        self.hint.setTextFormat(Qt.TextFormat.PlainText)
        self.hint.setStyleSheet("color:#9c9cb2; font-size:12px;")
        layout.addWidget(self.hint)
        layout.addWidget(button("close", "Fechar (Esc)", self._close, 26, 14))
        self.hide()

    @property
    def target_lang(self) -> str:
        return self.lang_box.currentData() or self._target

    def set_target(self, code: str):
        norm = normalize_lang(code) or "pt"
        self._target = norm
        idx = self.lang_box.findData(norm)
        if idx >= 0:
            with QSignalBlocker(self.lang_box):
                self.lang_box.setCurrentIndex(idx)

    def present(self, *, state: str, source_lang: str, target_lang: str, provider: str,
                private: bool = False, host: str = "", never_site: bool = False,
                progress: tuple[int, int] | None = None, error: str = ""):
        self._state = state
        self.set_target(target_lang)
        src_name = language_name(source_lang) if source_lang else ""
        tgt_name = language_name(self.target_lang)
        self.never_btn.setText("Voltar a oferecer aqui" if never_site else "Nunca neste site")
        if state == "translating":
            step = f" ({progress[0]}/{progress[1]})" if progress and progress[1] > 1 else ""
            self.status.setText(f"Traduzindo para {tgt_name}…{step}")
            self.action_btn.setText("Cancelar")
            self.action_btn.setProperty("primary", False)
            self.never_btn.hide()
        elif state == "translated":
            via = f"{src_name} → {tgt_name}" if src_name else tgt_name
            self.status.setText(f"Página traduzida ({via})")
            self.action_btn.setText("Mostrar original")
            self.action_btn.setProperty("primary", False)
            self.never_btn.hide()
        elif state == "error":
            self.status.setText(error or "Não foi possível traduzir esta página.")
            self.action_btn.setText("Tentar novamente")
            self.action_btn.setProperty("primary", True)
            self.never_btn.setVisible(not private and bool(host))
        else:
            if src_name:
                self.status.setText(f"Página em {src_name} — traduzir para:")
            else:
                self.status.setText("Traduzir página para:")
            self.action_btn.setText("Traduzir")
            self.action_btn.setProperty("primary", True)
            self.never_btn.setVisible(not private and bool(host))
        self.action_btn.style().unpolish(self.action_btn)
        self.action_btn.style().polish(self.action_btn)
        self.lang_box.setEnabled(state != "translating")
        self.hint.setText(
            f"{provider} · sem cookies" if private else provider
        )
        self.show()

    def _on_action(self):
        if self._state == "translating":
            self.cancelRequested.emit()
        elif self._state == "translated":
            self.restoreRequested.emit()
        else:
            self.translateRequested.emit(self.target_lang)

    def _on_lang_changed(self):
        self._target = self.target_lang
        if self._state == "translated":
            self.translateRequested.emit(self.target_lang)

    def _close(self):
        self.hide()
        self.dismissed.emit()


class SelectionTranslateCard(QFrame):
    """Cartão flutuante interno (Wayland-nativo) para exibir tradução de texto selecionado."""
    retranslateRequested = Signal(str)
    copied = Signal()
    closed = Signal()

    def __init__(self, parent):
        super().__init__(parent)
        self.setObjectName("translateCard")
        self.setStyleSheet(
            "QFrame#translateCard { background:#202029; border:1px solid #454556;"
            "border-radius:10px; }"
        )
        self.setFixedWidth(400)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(12, 10, 12, 10)
        layout.setSpacing(8)
        top = QHBoxLayout()
        top.setSpacing(6)
        glyph = QLabel()
        glyph.setPixmap(icon("translate").pixmap(16, 16))
        top.addWidget(glyph)
        self.header = QLabel("Tradução")
        self.header.setTextFormat(Qt.TextFormat.PlainText)
        self.header.setStyleSheet("font-size:13px; font-weight:600;")
        top.addWidget(self.header, 1)
        self.lang_box = QComboBox()
        for code, label in LANGUAGES.items():
            self.lang_box.addItem(label, code)
        self.lang_box.currentIndexChanged.connect(self._on_lang)
        top.addWidget(self.lang_box)
        top.addWidget(button("close", "Fechar (Esc)", self.dismiss, 24, 13))
        layout.addLayout(top)
        self.output = QPlainTextEdit()
        self.output.setReadOnly(True)
        self.output.setMaximumHeight(160)
        self.output.setMinimumHeight(54)
        self.output.setStyleSheet("QPlainTextEdit { background:#17171f; border:1px solid #353543; border-radius:6px; padding:6px; font-size:13px; }")
        layout.addWidget(self.output)
        foot = QHBoxLayout()
        foot.setSpacing(8)
        self.meta = QLabel()
        self.meta.setTextFormat(Qt.TextFormat.PlainText)
        self.meta.setStyleSheet("color:#9c9cb2; font-size:11px;")
        foot.addWidget(self.meta, 1)
        self.copy_btn = QPushButton("Copiar")
        self.copy_btn.setAutoDefault(False)
        self.copy_btn.clicked.connect(self._copy)
        foot.addWidget(self.copy_btn)
        layout.addLayout(foot)
        self._text = ""
        self.hide()

    def _on_lang(self):
        code = self.lang_box.currentData()
        if code and self.isVisible():
            self.retranslateRequested.emit(code)

    def show_loading(self, target_lang: str, provider: str):
        idx = self.lang_box.findData(normalize_lang(target_lang) or "pt")
        if idx >= 0:
            with QSignalBlocker(self.lang_box):
                self.lang_box.setCurrentIndex(idx)
        self.header.setText("Traduzindo seleção…")
        self.output.setPlainText("")
        self.meta.setText(provider)
        self.copy_btn.setEnabled(False)
        self._text = ""
        self.show()
        self.raise_()

    def show_result(self, text: str, source_lang: str, target_lang: str, provider: str):
        self._text = text
        src = language_name(source_lang) if source_lang else "Auto"
        tgt = language_name(target_lang)
        self.header.setText(f"{src} → {tgt}")
        self.output.setPlainText(text)
        self.meta.setText(provider)
        self.copy_btn.setEnabled(bool(text))
        self.show()
        self.raise_()

    def show_error(self, message: str):
        self._text = ""
        self.header.setText("Falha na tradução")
        self.output.setPlainText(message)
        self.copy_btn.setEnabled(False)
        self.show()
        self.raise_()

    def place(self, anchor_widget, root):
        if not self.isVisible():
            return
        self.adjustSize()
        top_left = anchor_widget.mapTo(root, QPoint(0, 0))
        x = max(12, top_left.x() + anchor_widget.width() - self.width() - 16)
        y = max(12, top_left.y() + 14)
        self.move(x, y)
        self.raise_()

    def _copy(self):
        if self._text:
            QApplication.clipboard().setText(self._text)
            self.copied.emit()

    def dismiss(self):
        self.hide()
        self.closed.emit()
