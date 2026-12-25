"""Motor de bloqueio nível uBlock Origin (EasyList/EasyPrivacy, cosmético e listas)."""

from collections import deque
from dataclasses import dataclass
from datetime import datetime
from ipaddress import ip_address
import json
import os
from pathlib import Path
import re
from threading import Event, Thread
import time

from PySide6.QtCore import QIODevice, QObject, QSaveFile, Qt, QUrl, Signal
from PySide6.QtWebEngineCore import QWebEngineUrlRequestInfo
from PySide6.QtWidgets import (
    QApplication, QDialog, QHBoxLayout, QInputDialog, QLabel, QLineEdit, QListWidget,
    QListWidgetItem, QMessageBox, QPlainTextEdit, QPushButton, QTabWidget, QVBoxLayout, QWidget,
)
from shiboken6 import isValid

from design import icon

_MAX_LIST_BYTES = 15 * 1024 * 1024
_MAX_CUSTOM_BYTES = 1 * 1024 * 1024
_MAX_CUSTOM_LISTS = 16
_MAX_REGEX_LEN = 200
_MAX_SELECTOR_LEN = 512
_DIRECT_GENERIC_THRESHOLD = 1500
_MAX_GENERIC_ATTR = 2000
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]")
_TOKEN_RE = re.compile(r"[a-z0-9]{3,}")
_HOST_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$")
_HOSTS_LINE_RE = re.compile(r"^(?:0\.0\.0\.0|127\.0\.0\.1|::1?)\s+([a-z0-9.-]+)(?:\s|$)")
_SIMPLE_ID_RE = re.compile(r"^#([a-zA-Z0-9_-]+)(?:$|[\s>+~.\[:])")
_SIMPLE_CLASS_RE = re.compile(r"^\.([a-zA-Z0-9_-]+)(?:$|[\s>+~.\[:])")
_UNSAFE_CSS_RE = re.compile(
    r"[\x00-\x1f\x7f{};@\r\n]|</style|/\*|\*/|url\s*\(|expression\s*\(|javascript:",
    re.I,
)
_PROCEDURAL_CSS_RE = re.compile(
    r"(?<!\\):(?:-abp-|has-text|xpath|upward|matches-css|matches-attr|"
    r"matches-path|min-text-length|watch-attr|remove|style|others|shadow)\b|\+js\(",
    re.I,
)
_STOP_TOKENS = frozenset({
    "http", "https", "www", "com", "net", "org", "html", "htm", "php", "asp", "jsp", "cdn",
})

# Common 2-label public suffixes for accurate first-party vs third-party matching.
_TWO_LABEL_TLDS = frozenset({
    "com.br", "org.br", "net.br", "gov.br", "edu.br", "art.br", "ind.br", "inf.br",
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "ltd.uk",
    "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "co.nz", "co.kr", "com.cn", "com.mx", "com.ar", "com.tw", "com.tr", "co.in",
    "com.sg", "com.hk", "co.za", "com.co", "com.pe", "com.ve", "com.es", "com.pt",
    "com.pl", "com.ua", "com.ru", "co.id", "co.il", "com.my", "com.ph", "com.vn",
})

# Lista embutida de redes de anúncios e rastreadores (ativa offline desde o 1º uso).
BUILTIN_DOMAINS = frozenset({
    "2mdn.net", "2o7.net", "33across.com", "3lift.com", "adcolony.com",
    "adform.net", "adnxs.com", "adroll.com", "ads-twitter.com",
    "ads.linkedin.com", "ads.pinterest.com", "ads.reddit.com", "ads.tiktok.com",
    "ads.yahoo.com", "adsafeprotected.com", "adservice.google.com",
    "adsrvr.org", "adtrafficquality.google", "advertising.com", "agkn.com",
    "amazon-adsystem.com", "amplitude.com", "analytics.google.com",
    "analytics.tiktok.com", "analytics.twitter.com", "analytics.yahoo.com",
    "appnexus.com", "bam.nr-data.net", "bat.bing.com", "bidswitch.net",
    "bkrtx.com", "bluekai.com", "browser-intake-datadoghq.com",
    "browser-intake-datadoghq.eu", "casalemedia.com", "chartbeat.com",
    "chartbeat.net", "clarity.ms", "contextweb.com", "crazyegg.com",
    "criteo.com", "criteo.net", "crwdcntrl.net", "ct.pinterest.com",
    "demdex.net", "dotomi.com", "doubleclick.net", "doubleverify.com",
    "events.reddit.com", "events.redditmedia.com", "everesttech.net",
    "exelator.com", "eyeota.net", "flashtalking.com", "fullstory.com",
    "gemini.yahoo.com", "google-analytics.com", "googleadservices.com",
    "googlesyndication.com", "googletagservices.com", "gumgum.com",
    "heapanalytics.com", "hotjar.com", "hotjar.io", "id5-sync.com",
    "imrworldwide.com", "indexww.com", "js-agent.newrelic.com",
    "kissmetrics.com", "krxd.net", "liadm.com", "lijit.com", "liveintent.com",
    "lotame.com", "luckyorange.com", "luckyorange.net", "mathtag.com",
    "mc.yandex.ru", "media.net", "metrika.yandex.ru", "mgid.com",
    "mixpanel.com", "moatads.com", "mouseflow.com", "omtrdc.net", "openx.net",
    "outbrain.com", "permutive.app", "permutive.com", "pixel.facebook.com",
    "pixel.parsely.com", "pixel.wp.com", "pubmatic.com", "quantcount.com",
    "quantserve.com", "revcontent.com", "rlcdn.com", "rtbhouse.com",
    "rubiconproject.com", "scorecardresearch.com", "segment.io",
    "sharethrough.com", "simpli.fi", "smartadserver.com", "snap.licdn.com",
    "spotxchange.com", "stats.wp.com", "taboola.com", "tapad.com", "teads.tv",
    "tr.snapchat.com", "turn.com", "yieldmo.com", "zemanta.com",
})

# Filtros cosméticos seguros embutidos (ocultam contêineres conhecidos de anúncios).
BUILTIN_COSMETIC = (
    "ins.adsbygoogle",
    ".adsbygoogle",
    'div[id^="google_ads_iframe_"]',
    'iframe[id^="google_ads_iframe_"]',
    'iframe[src*="doubleclick.net"]',
    'iframe[src*="googlesyndication.com"]',
    "[data-ad-slot]",
    "[data-google-query-id]",
    ".taboola-widget",
    "#taboola-below-article-thumbnails",
    ".OUTBRAIN",
    'div[id^="div-gpt-ad"]',
)

DEFAULT_LISTS = [
    {
        "id": "easylist",
        "name": "EasyList (anúncios globais)",
        "url": "https://easylist.to/easylist/easylist.txt",
        "enabled": False,
        "builtin": True,
    },
    {
        "id": "easyprivacy",
        "name": "EasyPrivacy (rastreadores e telemetria)",
        "url": "https://easylist.to/easylist/easyprivacy.txt",
        "enabled": False,
        "builtin": True,
    },
    {
        "id": "ublock-filters",
        "name": "uBlock Filters (uBlock Origin)",
        "url": "https://ublockorigin.github.io/uAssets/filters/filters.txt",
        "enabled": False,
        "builtin": True,
    },
    {
        "id": "peter-lowe",
        "name": "Peter Lowe's Ad & Tracking List (leve)",
        "url": "https://pgl.yoyo.org/adservers/serverlist.php?hostformat=adblockplus&showintro=1&mimetype=plaintext",
        "enabled": False,
        "builtin": True,
    },
    {
        "id": "easylist-pt",
        "name": "EasyList Português (sites BR/PT)",
        "url": "https://easylist-downloads.adblockplus.org/easylistportuguese.txt",
        "enabled": False,
        "builtin": True,
    },
]

# Resource type bitmask (matches ABP/uBlock option names).
RT_SCRIPT = 1 << 0
RT_IMAGE = 1 << 1
RT_STYLESHEET = 1 << 2
RT_XHR = 1 << 3
RT_SUBDOCUMENT = 1 << 4
RT_MEDIA = 1 << 5
RT_FONT = 1 << 6
RT_WEBSOCKET = 1 << 7
RT_PING = 1 << 8
RT_OBJECT = 1 << 9
RT_OTHER = 1 << 10
RT_ALL = (1 << 11) - 1

_OPT_TYPE_MAP = {
    "script": RT_SCRIPT,
    "image": RT_IMAGE,
    "stylesheet": RT_STYLESHEET,
    "css": RT_STYLESHEET,
    "xmlhttprequest": RT_XHR,
    "xhr": RT_XHR,
    "fetch": RT_XHR,
    "subdocument": RT_SUBDOCUMENT,
    "frame": RT_SUBDOCUMENT,
    "media": RT_MEDIA,
    "font": RT_FONT,
    "websocket": RT_WEBSOCKET,
    "ping": RT_PING,
    "beacon": RT_PING,
    "object": RT_OBJECT,
    "other": RT_OTHER,
    "all": RT_ALL,
}

_QT_RT = QWebEngineUrlRequestInfo.ResourceType
QT_RESOURCE_MASK = {
    _QT_RT.ResourceTypeScript: RT_SCRIPT,
    _QT_RT.ResourceTypeImage: RT_IMAGE,
    _QT_RT.ResourceTypeFavicon: RT_IMAGE,
    _QT_RT.ResourceTypeStylesheet: RT_STYLESHEET,
    _QT_RT.ResourceTypeXhr: RT_XHR,
    _QT_RT.ResourceTypeJson: RT_XHR,
    _QT_RT.ResourceTypeSubFrame: RT_SUBDOCUMENT,
    _QT_RT.ResourceTypeNavigationPreloadSubFrame: RT_SUBDOCUMENT,
    _QT_RT.ResourceTypeMedia: RT_MEDIA,
    _QT_RT.ResourceTypeFontResource: RT_FONT,
    _QT_RT.ResourceTypeWebSocket: RT_WEBSOCKET,
    _QT_RT.ResourceTypePing: RT_PING,
    _QT_RT.ResourceTypeCspReport: RT_PING,
    _QT_RT.ResourceTypeObject: RT_OBJECT,
    _QT_RT.ResourceTypePluginResource: RT_OBJECT,
}

RESOURCE_LABELS = {
    RT_SCRIPT: "script",
    RT_IMAGE: "imagem",
    RT_STYLESHEET: "css",
    RT_XHR: "xhr",
    RT_SUBDOCUMENT: "frame",
    RT_MEDIA: "mídia",
    RT_FONT: "fonte",
    RT_WEBSOCKET: "ws",
    RT_PING: "ping",
    RT_OBJECT: "objeto",
    RT_OTHER: "outro",
}


def normalize_host(host: str) -> str:
    raw = (host or "").strip().lower().rstrip(".")
    if not raw or len(raw) > 253 or not _HOST_RE.match(raw):
        return ""
    return raw


def registrable_domain(host: str) -> str:
    """Retorna o domínio registrável aproximado (eTLD+1) para checagem 1p/3p."""
    h = (host or "").strip().lower().rstrip(".")
    if not h or "." not in h:
        return h
    try:
        ip_address(h.strip("[]"))
        return h
    except ValueError:
        pass
    parts = h.split(".")
    if len(parts) <= 2:
        return h
    tail2 = f"{parts[-2]}.{parts[-1]}"
    if tail2 in _TWO_LABEL_TLDS:
        return f"{parts[-3]}.{tail2}"
    return tail2


def is_third_party(req_host: str, first_party_host: str) -> bool:
    if not first_party_host:
        return False
    if req_host == first_party_host:
        return False
    return registrable_domain(req_host) != registrable_domain(first_party_host)


def host_matches_domain(host: str, domain: str) -> bool:
    return host == domain or host.endswith("." + domain)


def validate_list_url(text: str) -> str:
    """Aceita apenas HTTPS remoto ou HTTP estritamente em loopback."""
    raw = (text or "").strip()
    if not raw or _CTRL_RE.search(raw):
        raise ValueError("URL de lista inválida.")
    url = QUrl(raw)
    scheme = url.scheme().lower()
    if (not url.isValid() or scheme not in ("http", "https")
            or not url.host() or "@" in url.authority() or url.port() == 0):
        raise ValueError("Informe uma URL HTTP(S) válida sem usuário/senha.")
    host = url.host().lower().rstrip(".")
    if scheme == "http" and host not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError("Listas remotas exigem HTTPS (HTTP é permitido apenas em localhost).")
    return url.toString(QUrl.ComponentFormattingOption.FullyEncoded)


def is_safe_css_selector(selector: str) -> bool:
    """Garante que o seletor cosmético é CSS padrão seguro (sem quebra de bloco ou scriptlet)."""
    sel = (selector or "").strip()
    if not sel or len(sel) > _MAX_SELECTOR_LEN:
        return False
    if _UNSAFE_CSS_RE.search(sel) or _PROCEDURAL_CSS_RE.search(sel):
        return False
    # Balance brackets/parens/quotes so one malformed selector never breaks a chunk.
    depth_sq = depth_par = 0
    quote = ""
    escaped = False
    for ch in sel:
        if escaped:
            escaped = False
            continue
        if ch == "\\":
            escaped = True
            continue
        if quote:
            if ch == quote:
                quote = ""
            continue
        if ch in ("'", '"'):
            quote = ch
        elif ch == "[":
            depth_sq += 1
        elif ch == "]":
            depth_sq -= 1
            if depth_sq < 0:
                return False
        elif ch == "(":
            depth_par += 1
        elif ch == ")":
            depth_par -= 1
            if depth_par < 0:
                return False
    return not quote and depth_sq == 0 and depth_par == 0


def _compile_abp_pattern(pattern: str, match_case: bool) -> re.Pattern | None:
    """Compila um padrão ABP (*, ^, ||, |) ou /regex/ para regex Python."""
    if len(pattern) >= 2 and pattern.startswith("/") and pattern.endswith("/"):
        body = pattern[1:-1]
        if not body or len(body) > _MAX_REGEX_LEN:
            return None
        try:
            return re.compile(body, 0 if match_case else re.IGNORECASE)
        except re.error:
            return None

    pat = pattern
    anchor_domain = False
    anchor_start = False
    anchor_end = False
    if pat.startswith("||"):
        anchor_domain = True
        pat = pat[2:]
    elif pat.startswith("|"):
        anchor_start = True
        pat = pat[1:]
    if pat.endswith("|"):
        anchor_end = True
        pat = pat[:-1]

    out = []
    if anchor_domain:
        out.append(r"^https?://(?:[^/?#]+\.)?")
    elif anchor_start:
        out.append("^")

    for ch in pat:
        if ch == "*":
            out.append(".*")
        elif ch == "^":
            out.append(r"(?:[^a-zA-Z0-9_.\-%]|$)")
        else:
            out.append(re.escape(ch))

    if anchor_end:
        out.append("$")
    try:
        return re.compile("".join(out), 0 if match_case else re.IGNORECASE)
    except re.error:
        return None


def _best_token(pattern: str) -> str:
    """Escolhe o token alfanumérico mais específico para indexação rápida."""
    if pattern.startswith("/") and pattern.endswith("/") and len(pattern) > 2:
        return ""
    raw = pattern.lower().lstrip("|").rstrip("|")
    # Strip wildcard-adjacent boundary chars when splitting into tokens.
    parts = [p for p in re.split(r"[^a-z0-9]+", raw) if len(p) >= 3]
    if not parts:
        return ""
    specific = [p for p in parts if p not in _STOP_TOKENS]
    pool = specific or parts
    return max(pool, key=len)


@dataclass(slots=True, frozen=True)
class NetworkRule:
    raw: str
    pattern: str
    regex: re.Pattern | None
    literal: str
    domain_anchor: str
    exception: bool
    important: bool
    party: int  # 0=any, 1=first-party only, 2=third-party only
    types: int  # bitmask of allowed RT_*
    inc_domains: tuple[str, ...]
    exc_domains: tuple[str, ...]
    match_case: bool

    def matches(self, url_l: str, url_raw: str, req_host: str, fp_host: str,
                rt_mask: int, third_party: bool) -> bool:
        if not (self.types & rt_mask):
            return False
        if self.party == 2 and not third_party:
            return False
        if self.party == 1 and third_party:
            return False
        if self.inc_domains:
            if not fp_host or not any(host_matches_domain(fp_host, d) for d in self.inc_domains):
                return False
        if self.exc_domains and fp_host:
            if any(host_matches_domain(fp_host, d) for d in self.exc_domains):
                return False
        if self.domain_anchor and not host_matches_domain(req_host, self.domain_anchor):
            return False
        if self.literal:
            hay = url_raw if self.match_case else url_l
            return self.literal in hay
        if self.regex is not None:
            hay = url_raw if self.match_case else url_l
            return self.regex.search(hay) is not None
        return True


def _split_network_options(body: str) -> tuple[str, str]:
    """Separa padrão e opções ($...) preservando '$' dentro de regex /.../."""
    if body.startswith("/") and body.endswith("/") and len(body) > 2:
        return body, ""
    idx = body.rfind("$")
    if idx < 0:
        return body, ""
    tail = body[idx + 1:]
    if "/" in tail and "domain=" not in tail and "removeparam=" not in tail:
        return body, ""
    return body[:idx], tail


def _parse_network_rule(line: str):
    """Retorna uma estrutura intermediária de regra de rede, ou None se não suportada."""
    raw = line
    exception = line.startswith("@@")
    body = line[2:] if exception else line
    if not body:
        return None
    pattern, opt_str = _split_network_options(body)
    if not pattern:
        return None

    party = 0
    important = False
    match_case = False
    badfilter = False
    is_document = False
    is_elemhide = False
    is_generichide = False
    pos_types = 0
    neg_types = 0
    inc_domains = []
    exc_domains = []

    if opt_str:
        for opt in opt_str.split(","):
            tok = opt.strip()
            if not tok:
                continue
            low = tok.lower()
            if low in ("third-party", "3p"):
                party = 2
            elif low in ("~third-party", "first-party", "1p"):
                party = 1
            elif low == "important":
                important = True
            elif low == "match-case":
                match_case = True
            elif low == "badfilter":
                badfilter = True
            elif low == "document":
                is_document = True
            elif low in ("elemhide", "ehide"):
                is_elemhide = True
            elif low in ("generichide", "ghide"):
                is_generichide = True
            elif low.startswith("domain="):
                for dom in low[7:].split("|"):
                    dom = dom.strip().lstrip(".")
                    if not dom:
                        continue
                    if dom.startswith("~"):
                        d = normalize_host(dom[1:])
                        if d:
                            exc_domains.append(d)
                    else:
                        d = normalize_host(dom)
                        if d:
                            inc_domains.append(d)
            elif low.startswith("~"):
                mask = _OPT_TYPE_MAP.get(low[1:])
                if mask is None:
                    # Unknown negated modifier: skip conservatively if it's not a known benign hint.
                    if low[1:] not in ("document", "elemhide", "generichide", "popup"):
                        return None
                else:
                    neg_types |= mask
            else:
                mask = _OPT_TYPE_MAP.get(low)
                if mask is None:
                    # Do NOT turn rules with unsupported positive modifiers ($csp, $redirect, $popup...)
                    # into blanket blocking rules that could break websites.
                    return None
                pos_types |= mask

    # Document / elemhide / generichide exceptions (@@||example.com^$document).
    if exception and (is_document or is_elemhide or is_generichide) and not pos_types:
        if pattern.startswith("||") and "*" not in pattern:
            host = normalize_host(pattern[2:].split("/", 1)[0].rstrip("^|"))
            if host:
                kind = "doc" if is_document else ("elemhide" if is_elemhide else "generichide")
                return ("site_exc", kind, host, badfilter)
        return None
    if not exception and (is_document or is_elemhide or is_generichide) and not pos_types:
        return None

    types = (pos_types if pos_types else RT_ALL) & ~neg_types
    if not types:
        return None

    # Fast-path: pure domain rule ||host^ with no extra path/domains/match-case/important.
    if (not exception and not important and not match_case and not inc_domains and not exc_domains
            and types == RT_ALL and pattern.startswith("||") and pattern.endswith("^")
            and "/" not in pattern and "*" not in pattern and "?" not in pattern):
        host = normalize_host(pattern[2:-1])
        if host:
            return ("pure_domain", host, party, badfilter)

    domain_anchor = ""
    if pattern.startswith("||"):
        head = re.split(r"[:/^?*]", pattern[2:], maxsplit=1)[0]
        if head and "." in head:
            domain_anchor = normalize_host(head)

    # Pure domain-only rule with options (e.g. ||tracker.com^$script,third-party).
    pure_domain_opts = (
        bool(domain_anchor)
        and pattern.lower() in (f"||{domain_anchor}^", f"||{domain_anchor}")
    )
    literal = ""
    regex = None
    if not pure_domain_opts:
        if (not pattern.startswith(("|", "/")) and not pattern.endswith(("|", "/"))
                and "*" not in pattern and "^" not in pattern):
            literal = pattern if match_case else pattern.lower()
        else:
            regex = _compile_abp_pattern(pattern, match_case)
            if regex is None:
                return None

    rule = NetworkRule(
        raw=raw,
        pattern=pattern,
        regex=regex,
        literal=literal,
        domain_anchor=domain_anchor,
        exception=exception,
        important=important,
        party=party,
        types=types,
        inc_domains=tuple(inc_domains),
        exc_domains=tuple(exc_domains),
        match_case=match_case,
    )
    return ("rule", rule, badfilter)


def _rule_signature(rule: NetworkRule) -> tuple:
    return (rule.pattern.lower(), rule.exception, rule.party, rule.types,
            rule.inc_domains, rule.exc_domains, rule.match_case)


@dataclass(frozen=True)
class CompiledFilterSet:
    """Snapshot imutável de regras de rede + cosméticas para leitura lock-free no IO thread."""
    pure_block_any: frozenset[str]
    pure_block_3p: frozenset[str]
    pure_block_1p: frozenset[str]
    block_domain: dict[str, tuple[NetworkRule, ...]]
    block_token: dict[str, tuple[NetworkRule, ...]]
    block_generic: tuple[NetworkRule, ...]
    exc_domain: dict[str, tuple[NetworkRule, ...]]
    exc_token: dict[str, tuple[NetworkRule, ...]]
    exc_generic: tuple[NetworkRule, ...]
    imp_domain: dict[str, tuple[NetworkRule, ...]]
    imp_token: dict[str, tuple[NetworkRule, ...]]
    imp_generic: tuple[NetworkRule, ...]
    doc_allow: frozenset[str]
    elemhide_allow: frozenset[str]
    generichide_allow: frozenset[str]
    generic_cosmetic_direct: tuple[str, ...]
    generic_cosmetic_by_id: dict[str, tuple[str, ...]]
    generic_cosmetic_by_class: dict[str, tuple[str, ...]]
    generic_cosmetic_attr: tuple[str, ...]
    specific_cosmetic: dict[str, tuple[str, ...]]
    excluded_cosmetic: tuple[tuple[str, tuple[str, ...]], ...]
    cosmetic_exceptions_global: frozenset[str]
    cosmetic_exceptions_domain: dict[str, frozenset[str]]
    network_count: int
    cosmetic_count: int

    def is_site_allowlisted(self, fp_host: str) -> bool:
        h = fp_host
        while h:
            if h in self.doc_allow:
                return True
            dot = h.find(".")
            if dot < 0:
                break
            h = h[dot + 1:]
        return False

    def _match_bucket(self, domain_map, token_map, generic_list, url_l, url_raw,
                      req_host, fp_host, rt_mask, third_party, tokens_cache):
        # 1. Domain-anchored rules (walk request host labels).
        if domain_map:
            h = req_host
            while h:
                rules = domain_map.get(h)
                if rules:
                    for r in rules:
                        if r.matches(url_l, url_raw, req_host, fp_host, rt_mask, third_party):
                            return r.raw
                dot = h.find(".")
                if dot < 0:
                    break
                h = h[dot + 1:]
        # 2. Token-indexed rules.
        if token_map:
            if tokens_cache[0] is None:
                tokens_cache[0] = set(_TOKEN_RE.findall(url_l))
            for tok in tokens_cache[0]:
                rules = token_map.get(tok)
                if rules:
                    for r in rules:
                        if r.matches(url_l, url_raw, req_host, fp_host, rt_mask, third_party):
                            return r.raw
        # 3. Unindexed regex/short rules.
        for r in generic_list:
            if r.matches(url_l, url_raw, req_host, fp_host, rt_mask, third_party):
                return r.raw
        return ""

    def match_network(self, url_raw: str, req_host: str, fp_host: str, rt_mask: int) -> str:
        """Retorna a regra que bloqueia a requisição, ou '' se permitida."""
        if not req_host:
            return ""
        if fp_host and self.doc_allow and self.is_site_allowlisted(fp_host):
            return ""
        url_l = url_raw.lower()
        third_party = is_third_party(req_host, fp_host)
        tokens_cache = [None]

        # 1. $important block rules always win over @@ exceptions (uBlock Origin semantics).
        if self.imp_domain or self.imp_token or self.imp_generic:
            hit = self._match_bucket(
                self.imp_domain, self.imp_token, self.imp_generic,
                url_l, url_raw, req_host, fp_host, rt_mask, third_party, tokens_cache,
            )
            if hit:
                return hit

        # 2. Fast-path: pure domain sets (O(1) label walk).
        matched = ""
        h = req_host
        while h:
            if h in self.pure_block_any:
                matched = f"||{h}^"
                break
            if third_party and h in self.pure_block_3p:
                matched = f"||{h}^$3p"
                break
            if not third_party and h in self.pure_block_1p:
                matched = f"||{h}^$1p"
                break
            dot = h.find(".")
            if dot < 0:
                break
            h = h[dot + 1:]

        # 3. General network block rules (domain / token / generic).
        if not matched:
            matched = self._match_bucket(
                self.block_domain, self.block_token, self.block_generic,
                url_l, url_raw, req_host, fp_host, rt_mask, third_party, tokens_cache,
            )
        if not matched:
            return ""

        # 4. Check @@ exception rules only when a block rule matched!
        if self.exc_domain or self.exc_token or self.exc_generic:
            allowed = self._match_bucket(
                self.exc_domain, self.exc_token, self.exc_generic,
                url_l, url_raw, req_host, fp_host, rt_mask, third_party, tokens_cache,
            )
            if allowed:
                return ""
        return matched

    def _host_in_set(self, host: str, domain_set: frozenset[str]) -> bool:
        h = host
        while h:
            if h in domain_set:
                return True
            dot = h.find(".")
            if dot < 0:
                break
            h = h[dot + 1:]
        return False

    def cosmetic_selectors_for(self, host: str) -> tuple[list[str], bool]:
        """Retorna (seletores CSS imediatos, precisa_varredura_dom_generica)."""
        h = normalize_host(host)
        if not h:
            return [], False
        if self.is_site_allowlisted(h) or self._host_in_set(h, self.elemhide_allow):
            return [], False

        excluded = set(self.cosmetic_exceptions_global)
        cur = h
        while cur:
            dom_exc = self.cosmetic_exceptions_domain.get(cur)
            if dom_exc:
                excluded.update(dom_exc)
            dot = cur.find(".")
            if dot < 0:
                break
            cur = cur[dot + 1:]

        out = []
        seen = set()

        def add_all(items):
            for sel in items:
                if sel not in excluded and sel not in seen:
                    seen.add(sel)
                    out.append(sel)

        generic_allowed = not self._host_in_set(h, self.generichide_allow)
        if generic_allowed:
            add_all(self.generic_cosmetic_direct)
            add_all(self.generic_cosmetic_attr)
            for sel, neg_domains in self.excluded_cosmetic:
                if not any(host_matches_domain(h, d) for d in neg_domains):
                    if sel not in excluded and sel not in seen:
                        seen.add(sel)
                        out.append(sel)

        cur = h
        while cur:
            sels = self.specific_cosmetic.get(cur)
            if sels:
                add_all(sels)
            dot = cur.find(".")
            if dot < 0:
                break
            cur = cur[dot + 1:]

        needs_survey = bool(
            generic_allowed and (self.generic_cosmetic_by_id or self.generic_cosmetic_by_class)
        )
        return out, needs_survey

    def match_surveyed_cosmetic(self, host: str, ids: list[str], classes: list[str]) -> list[str]:
        """Retorna seletores genéricos de listas grandes cujos IDs/classes existem no DOM."""
        h = normalize_host(host)
        if not h or self.is_site_allowlisted(h) or self._host_in_set(h, self.elemhide_allow):
            return []
        if self._host_in_set(h, self.generichide_allow):
            return []
        excluded = set(self.cosmetic_exceptions_global)
        cur = h
        while cur:
            dom_exc = self.cosmetic_exceptions_domain.get(cur)
            if dom_exc:
                excluded.update(dom_exc)
            dot = cur.find(".")
            if dot < 0:
                break
            cur = cur[dot + 1:]

        out = []
        seen = set()
        for item_id in ids:
            sels = self.generic_cosmetic_by_id.get(item_id)
            if sels:
                for sel in sels:
                    if sel not in excluded and sel not in seen:
                        seen.add(sel)
                        out.append(sel)
        for cls in classes:
            sels = self.generic_cosmetic_by_class.get(cls)
            if sels:
                for sel in sels:
                    if sel not in excluded and sel not in seen:
                        seen.add(sel)
                        out.append(sel)
        return out


def compile_filters(
    sources: list[str],
    allowlist: set[str] | frozenset[str] = (),
    include_builtin: bool = True,
    custom_text: str = "",
) -> CompiledFilterSet:
    """Compila listas ABP/uBlock/Hosts + regras embutidas + filtros do usuário."""
    pure_any: set[str] = set()
    pure_3p: set[str] = set(BUILTIN_DOMAINS) if include_builtin else set()
    pure_1p: set[str] = set()
    bad_pure: set[tuple[str, int]] = set()

    raw_rules: list[NetworkRule] = []
    bad_sigs: set[tuple] = set()

    doc_allow: set[str] = {h for h in (normalize_host(x) for x in allowlist) if h}
    elemhide_allow: set[str] = set()
    generichide_allow: set[str] = set()

    direct_generic: list[str] = list(BUILTIN_COSMETIC) if include_builtin else []
    direct_seen: set[str] = set(direct_generic)
    list_generic: list[str] = []
    list_generic_seen: set[str] = set(direct_generic)
    specific_cosmetic: dict[str, list[str]] = {}
    excluded_cosmetic: list[tuple[str, tuple[str, ...]]] = []
    cos_exc_global: set[str] = set()
    cos_exc_domain: dict[str, set[str]] = {}

    def ingest_line(raw_line: str, is_custom: bool):
        line = raw_line.strip()
        if not line or line.startswith(("!", "[")):
            return
        # Hosts-file format: 0.0.0.0 tracker.example.com
        if line[0] in ("0", "1", ":") and (" " in line or "\t" in line):
            m = _HOSTS_LINE_RE.match(line.lower())
            if m:
                host = normalize_host(m.group(1))
                if host and host not in ("localhost", "localhost.localdomain", "broadcasthost"):
                    pure_any.add(host)
            return
        # Ignore standalone '#' comments that aren't cosmetic filters (##, #@#, #?#).
        if line.startswith("#") and not line.startswith(("##", "#@#")):
            return

        # Cosmetic exception: domain#@#selector or #@#selector
        if "#@#" in line:
            doms_part, sel = line.split("#@#", 1)
            sel = sel.strip()
            if not is_safe_css_selector(sel):
                return
            if not doms_part:
                cos_exc_global.add(sel)
            else:
                for d in doms_part.split(","):
                    host = normalize_host(d.lstrip("~"))
                    if host:
                        cos_exc_domain.setdefault(host, set()).add(sel)
            return

        # Cosmetic hiding: domain##selector or ##selector (skip #?# procedural, ##+js scriptlets)
        if "##" in line and "#?#" not in line:
            doms_part, sel = line.split("##", 1)
            sel = sel.strip()
            if not is_safe_css_selector(sel):
                return
            if not doms_part:
                if is_custom:
                    if sel not in direct_seen:
                        direct_seen.add(sel)
                        direct_generic.append(sel)
                elif sel not in list_generic_seen:
                    list_generic_seen.add(sel)
                    list_generic.append(sel)
                return
            pos, neg = [], []
            for d in doms_part.split(","):
                d = d.strip()
                if not d:
                    continue
                if d.startswith("~"):
                    host = normalize_host(d[1:])
                    if host:
                        neg.append(host)
                else:
                    host = normalize_host(d)
                    if host:
                        pos.append(host)
            if pos:
                for host in pos:
                    specific_cosmetic.setdefault(host, []).append(sel)
                for host in neg:
                    cos_exc_domain.setdefault(host, set()).add(sel)
            elif neg:
                excluded_cosmetic.append((sel, tuple(neg)))
            return

        # Skip procedural cosmetic rules (#?#, #$#, #@$#).
        if any(sep in line for sep in ("#?#", "#$#", "#@$#", "#@#")):
            return

        parsed = _parse_network_rule(line)
        if parsed is None:
            return
        kind = parsed[0]
        if kind == "pure_domain":
            _, host, party, badfilter = parsed
            if badfilter:
                bad_pure.add((host, party))
            elif party == 0:
                pure_any.add(host)
            elif party == 2:
                pure_3p.add(host)
            else:
                pure_1p.add(host)
        elif kind == "site_exc":
            _, ekind, host, badfilter = parsed
            if not badfilter:
                if ekind == "doc":
                    doc_allow.add(host)
                elif ekind == "elemhide":
                    elemhide_allow.add(host)
                else:
                    generichide_allow.add(host)
        elif kind == "rule":
            _, rule, badfilter = parsed
            if badfilter:
                bad_sigs.add(_rule_signature(rule))
            else:
                raw_rules.append(rule)

    for text in sources:
        if text:
            for line in text.splitlines():
                ingest_line(line, is_custom=False)
    if custom_text:
        for line in custom_text.splitlines():
            ingest_line(line, is_custom=True)

    # Apply $badfilter removals.
    for host, party in bad_pure:
        if party == 0:
            pure_any.discard(host)
            pure_3p.discard(host)
            pure_1p.discard(host)
        elif party == 2:
            pure_3p.discard(host)
        else:
            pure_1p.discard(host)

    block_dom: dict[str, list[NetworkRule]] = {}
    block_tok: dict[str, list[NetworkRule]] = {}
    block_gen: list[NetworkRule] = []
    exc_dom: dict[str, list[NetworkRule]] = {}
    exc_tok: dict[str, list[NetworkRule]] = {}
    exc_gen: list[NetworkRule] = []
    imp_dom: dict[str, list[NetworkRule]] = {}
    imp_tok: dict[str, list[NetworkRule]] = {}
    imp_gen: list[NetworkRule] = []

    net_count = len(pure_any) + len(pure_3p) + len(pure_1p)
    for rule in raw_rules:
        if bad_sigs and _rule_signature(rule) in bad_sigs:
            continue
        net_count += 1
        if rule.exception:
            d_map, t_map, g_list = exc_dom, exc_tok, exc_gen
        elif rule.important:
            d_map, t_map, g_list = imp_dom, imp_tok, imp_gen
        else:
            d_map, t_map, g_list = block_dom, block_tok, block_gen
        if rule.domain_anchor:
            d_map.setdefault(rule.domain_anchor, []).append(rule)
        else:
            tok = _best_token(rule.pattern)
            if tok:
                t_map.setdefault(tok, []).append(rule)
            else:
                g_list.append(rule)

    # Generic cosmetic indexing: small lists inject directly; large EasyList-scale lists use DOM survey.
    by_id: dict[str, list[str]] = {}
    by_class: dict[str, list[str]] = {}
    attr_generic: list[str] = []
    if len(list_generic) <= _DIRECT_GENERIC_THRESHOLD:
        direct_generic.extend(list_generic)
    else:
        for sel in list_generic:
            m_id = _SIMPLE_ID_RE.match(sel)
            if m_id:
                by_id.setdefault(m_id.group(1), []).append(sel)
                continue
            m_cls = _SIMPLE_CLASS_RE.match(sel)
            if m_cls:
                by_class.setdefault(m_cls.group(1), []).append(sel)
                continue
            if len(attr_generic) < _MAX_GENERIC_ATTR:
                attr_generic.append(sel)

    cosmetic_count = (
        len(direct_generic) + len(list_generic if len(list_generic) > _DIRECT_GENERIC_THRESHOLD else ())
        + sum(len(v) for v in specific_cosmetic.values()) + len(excluded_cosmetic)
    )
    return CompiledFilterSet(
        pure_block_any=frozenset(pure_any),
        pure_block_3p=frozenset(pure_3p),
        pure_block_1p=frozenset(pure_1p),
        block_domain={k: tuple(v) for k, v in block_dom.items()},
        block_token={k: tuple(v) for k, v in block_tok.items()},
        block_generic=tuple(block_gen),
        exc_domain={k: tuple(v) for k, v in exc_dom.items()},
        exc_token={k: tuple(v) for k, v in exc_tok.items()},
        exc_generic=tuple(exc_gen),
        imp_domain={k: tuple(v) for k, v in imp_dom.items()},
        imp_token={k: tuple(v) for k, v in imp_tok.items()},
        imp_generic=tuple(imp_gen),
        doc_allow=frozenset(doc_allow),
        elemhide_allow=frozenset(elemhide_allow),
        generichide_allow=frozenset(generichide_allow),
        generic_cosmetic_direct=tuple(direct_generic),
        generic_cosmetic_by_id={k: tuple(v) for k, v in by_id.items()},
        generic_cosmetic_by_class={k: tuple(v) for k, v in by_class.items()},
        generic_cosmetic_attr=tuple(attr_generic),
        specific_cosmetic={k: tuple(dict.fromkeys(v)) for k, v in specific_cosmetic.items()},
        excluded_cosmetic=tuple(excluded_cosmetic),
        cosmetic_exceptions_global=frozenset(cos_exc_global),
        cosmetic_exceptions_domain={k: frozenset(v) for k, v in cos_exc_domain.items()},
        network_count=net_count,
        cosmetic_count=cosmetic_count,
    )


_DEFAULT_BUILTIN_SET = None


def default_filter_set() -> CompiledFilterSet:
    global _DEFAULT_BUILTIN_SET
    if _DEFAULT_BUILTIN_SET is None:
        _DEFAULT_BUILTIN_SET = compile_filters([], include_builtin=True)
    return _DEFAULT_BUILTIN_SET


# --- Cosmetic CSS injection scripts (ApplicationWorld) ---

def cosmetic_css_js(selectors: list[str], style_id: str = "__brasa_cosmetic") -> str:
    if not selectors:
        return remove_cosmetic_js(style_id)
    chunks = [",".join(selectors[i:i + 200]) + "{display:none!important}"
              for i in range(0, len(selectors), 200)]
    css = "\n".join(chunks)
    return (
        "(() => {"
        f"const id = {json.dumps(style_id)};"
        "let s = document.getElementById(id);"
        "const root = document.head || document.documentElement;"
        "if (!root) return 0;"
        "if (!s) { s = document.createElement('style'); s.id = id; root.appendChild(s); }"
        f"s.textContent = {json.dumps(css)};"
        f"return {len(selectors)};"
        "})()"
    )


def remove_cosmetic_js(style_id: str = "__brasa_cosmetic") -> str:
    return (
        "(() => {"
        f"const s = document.getElementById({json.dumps(style_id)});"
        "if (s) s.remove();"
        "return 0;"
        "})()"
    )


_SURVEY_DOM_JS = """(() => {
    const ids = new Set();
    const classes = new Set();
    const els = document.querySelectorAll("[id], [class]");
    const limit = Math.min(els.length, 4000);
    for (let i = 0; i < limit; i++) {
        const el = els[i];
        if (el.id && ids.size < 1500) ids.add(el.id);
        const cl = el.classList;
        if (cl && cl.length && classes.size < 2500) {
            for (let j = 0; j < cl.length; j++) classes.add(cl[j]);
        }
    }
    return JSON.stringify({ids: Array.from(ids), classes: Array.from(classes)});
})()"""


# --- Network download for filter list subscriptions ---

def _fetch_filter_list(url: str, etag: str = "", timeout: float = 25.0) -> tuple[str | None, str]:
    """Baixa uma lista de filtros com validação HTTPS/redirecionamento e limite de tamanho."""
    import gzip
    import urllib.error
    import urllib.request

    safe_url = validate_list_url(url)

    class _SafeRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            validate_list_url(newurl)
            return super().redirect_request(req, fp, code, msg, headers, newurl)

    opener = urllib.request.build_opener(_SafeRedirect())
    headers = {
        "User-Agent": "Brasa/0.1 (Linux)",
        "Accept": "text/plain, */*;q=0.5",
        "Accept-Encoding": "gzip",
    }
    if etag:
        headers["If-None-Match"] = etag
    req = urllib.request.Request(safe_url, headers=headers)
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read(_MAX_LIST_BYTES + 1)
            if len(raw) > _MAX_LIST_BYTES:
                raise ValueError("Lista excede o limite de 15 MiB.")
            if (resp.headers.get("Content-Encoding") or "").lower() == "gzip":
                raw = gzip.decompress(raw)
                if len(raw) > _MAX_LIST_BYTES:
                    raise ValueError("Lista descompactada excede 15 MiB.")
            new_etag = (resp.headers.get("ETag") or "").strip()[:120]
            return raw.decode("utf-8", errors="replace"), new_etag
    except urllib.error.HTTPError as exc:
        code = exc.code
        exc.close()
        if code == 304:
            return None, etag
        raise RuntimeError(f"HTTP {code} ao baixar lista.") from None
    except urllib.error.URLError as exc:
        raise RuntimeError(f"Falha de rede: {exc.reason}") from None


class FilterUpdateJob(QObject):
    progress = Signal(str)
    finished = Signal(int, list)  # updated_count, errors

    def __init__(self, targets: list[dict], filters_dir: Path, parent=None):
        super().__init__(parent)
        self._targets = [dict(t) for t in targets]
        self._dir = filters_dir
        self._cancel = Event()
        self._results: dict[str, tuple[str, int]] = {}

    @property
    def results(self) -> dict[str, tuple[str, int]]:
        return self._results

    def cancel(self):
        self._cancel.set()

    def start(self):
        Thread(target=self._run, daemon=True).start()

    def _run(self):
        updated = 0
        errors = []
        self._dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        for item in self._targets:
            if self._cancel.is_set():
                return
            lid = item["id"]
            name = item["name"]
            if isValid(self):
                try:
                    self.progress.emit(f"Baixando {name}…")
                except RuntimeError:
                    return
            try:
                text, etag = _fetch_filter_list(item["url"], item.get("etag", ""))
                if self._cancel.is_set():
                    return
                now = int(time.time())
                if text is not None:
                    dest = self._dir / f"{lid}.txt"
                    tmp = self._dir / f".{lid}.tmp"
                    tmp.write_bytes(text.encode("utf-8"))
                    os.chmod(tmp, 0o600)
                    os.replace(tmp, dest)
                    updated += 1
                self._results[lid] = (etag, now)
            except Exception as exc:
                errors.append(f"{name}: {exc}")
        if not self._cancel.is_set() and isValid(self):
            try:
                self.finished.emit(updated, errors)
            except RuntimeError:
                pass


class AdblockManager(QObject):
    """Gerencia listas de filtros, filtros personalizados, exceções e compilação."""
    changed = Signal()
    rulesReloaded = Signal()
    _compiledReady = Signal(int, object)

    def __init__(self, directory: Path, parent=None, async_load: bool = True):
        super().__init__(parent)
        self.directory = Path(directory)
        self.config_path = self.directory / "adblock.json"
        self.filters_dir = self.directory / "filtros"
        self.lists: list[dict] = []
        self.allowlist: set[str] = set()
        self.custom_rules: str = ""
        self._gen = 0
        self._update_job: FilterUpdateJob | None = None
        self.compiled: CompiledFilterSet = default_filter_set()
        self._compiledReady.connect(self._apply_compiled)
        self._load_config()
        has_external = any(
            item["enabled"] and (self.filters_dir / f"{item['id']}.txt").is_file()
            for item in self.lists
        )
        if has_external and async_load:
            # Built-in + allowlist + custom rules active immediately (<1ms); external lists compile async.
            if self.allowlist or self.custom_rules:
                self.compiled = compile_filters([], self.allowlist, True, self.custom_rules)
            self.reload_async()
        elif has_external or self.allowlist or self.custom_rules:
            self.reload_sync()

    def _load_config(self):
        by_id = {d["id"]: dict(d, updated=0, etag="") for d in DEFAULT_LISTS}
        custom_lists = []
        try:
            data = json.loads(self.config_path.read_text(encoding="utf-8"))
        except (FileNotFoundError, ValueError, OSError):
            data = {}
        if isinstance(data, dict):
            for raw in (data.get("lists") or []):
                if not isinstance(raw, dict):
                    continue
                lid = str(raw.get("id") or "").strip()
                if not lid or not re.fullmatch(r"[a-z0-9_-]{1,40}", lid):
                    continue
                if lid in by_id:
                    by_id[lid]["enabled"] = bool(raw.get("enabled", False))
                    by_id[lid]["updated"] = int(raw.get("updated") or 0)
                    by_id[lid]["etag"] = str(raw.get("etag") or "")[:120]
                elif len(custom_lists) < _MAX_CUSTOM_LISTS:
                    try:
                        url = validate_list_url(str(raw.get("url") or ""))
                    except ValueError:
                        continue
                    name = " ".join(str(raw.get("name") or "").split())[:80] or QUrl(url).host()
                    custom_lists.append({
                        "id": lid,
                        "name": name,
                        "url": url,
                        "enabled": bool(raw.get("enabled", True)),
                        "builtin": False,
                        "updated": int(raw.get("updated") or 0),
                        "etag": str(raw.get("etag") or "")[:120],
                    })
            for raw_host in (data.get("allowlist") or []):
                if isinstance(raw_host, str):
                    h = normalize_host(raw_host)
                    if h:
                        self.allowlist.add(h)
            raw_custom = data.get("custom_rules", "")
            if isinstance(raw_custom, str):
                self.custom_rules = raw_custom[:_MAX_CUSTOM_BYTES]
        self.lists = list(by_id.values()) + custom_lists

    def _save_config(self):
        self.directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        payload = {
            "v": 1,
            "lists": self.lists,
            "allowlist": sorted(self.allowlist),
            "custom_rules": self.custom_rules,
        }
        raw = json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")
        out = QSaveFile(str(self.config_path))
        if not out.open(QIODevice.OpenModeFlag.WriteOnly) or out.write(raw) != len(raw) or not out.commit():
            raise OSError(out.errorString())
        try:
            os.chmod(self.config_path, 0o600)
        except OSError:
            pass

    def _read_enabled_sources(self) -> list[str]:
        sources = []
        for item in self.lists:
            if not item.get("enabled"):
                continue
            path = self.filters_dir / f"{item['id']}.txt"
            try:
                if path.is_file() and path.stat().st_size <= _MAX_LIST_BYTES:
                    sources.append(path.read_text(encoding="utf-8", errors="replace"))
            except OSError:
                continue
        return sources

    def reload_sync(self):
        self._gen += 1
        sources = self._read_enabled_sources()
        self.compiled = compile_filters(sources, self.allowlist, True, self.custom_rules)
        self.rulesReloaded.emit()

    def reload_async(self):
        self._gen += 1
        gen = self._gen
        allow = frozenset(self.allowlist)
        custom = self.custom_rules
        enabled_paths = [
            self.filters_dir / f"{item['id']}.txt"
            for item in self.lists if item.get("enabled")
        ]

        def worker():
            sources = []
            for p in enabled_paths:
                try:
                    if p.is_file() and p.stat().st_size <= _MAX_LIST_BYTES:
                        sources.append(p.read_text(encoding="utf-8", errors="replace"))
                except OSError:
                    continue
            compiled = compile_filters(sources, allow, True, custom)
            if isValid(self):
                try:
                    self._compiledReady.emit(gen, compiled)
                except RuntimeError:
                    pass

        Thread(target=worker, daemon=True).start()

    def _apply_compiled(self, gen: int, compiled: CompiledFilterSet):
        if gen != self._gen:
            return
        self.compiled = compiled
        self.rulesReloaded.emit()

    def is_allowlisted(self, host: str) -> bool:
        h = normalize_host(host)
        if not h:
            return False
        return any(host_matches_domain(h, d) for d in self.allowlist)

    def toggle_allowlist(self, host: str) -> bool:
        h = normalize_host(host)
        if not h:
            return False
        if h in self.allowlist:
            self.allowlist.discard(h)
            paused = False
        else:
            self.allowlist.add(h)
            paused = True
        self._save_config()
        self.reload_sync()
        self.changed.emit()
        return paused

    def set_allowlist(self, hosts: set[str] | list[str]):
        clean = {h for h in (normalize_host(x) for x in hosts) if h}
        if clean == self.allowlist:
            return
        self.allowlist = clean
        self._save_config()
        self.reload_sync()
        self.changed.emit()

    def set_custom_rules(self, text: str):
        clean = (text or "")[:_MAX_CUSTOM_BYTES]
        if clean == self.custom_rules:
            return
        self.custom_rules = clean
        self._save_config()
        self.reload_sync()
        self.changed.emit()

    def add_custom_rule(self, line: str):
        rule = line.strip()
        if not rule:
            return
        existing = self.custom_rules.splitlines()
        if rule in existing:
            return
        updated = (self.custom_rules.rstrip("\n") + "\n" if self.custom_rules.strip() else "") + rule + "\n"
        self.set_custom_rules(updated)

    def set_list_enabled(self, list_id: str, enabled: bool):
        for item in self.lists:
            if item["id"] == list_id:
                if item["enabled"] == bool(enabled):
                    return
                item["enabled"] = bool(enabled)
                self._save_config()
                if (self.filters_dir / f"{list_id}.txt").is_file():
                    self.reload_async()
                self.changed.emit()
                return

    def add_custom_list(self, name: str, url: str) -> dict:
        if sum(1 for x in self.lists if not x.get("builtin")) >= _MAX_CUSTOM_LISTS:
            raise ValueError(f"Limite de {_MAX_CUSTOM_LISTS} listas personalizadas atingido.")
        clean_url = validate_list_url(url)
        if any(x["url"] == clean_url for x in self.lists):
            raise ValueError("Esta URL de lista já está cadastrada.")
        clean_name = " ".join((name or "").split())[:80] or QUrl(clean_url).host()
        lid = f"custom-{int(time.time() * 1000) % 100000000}"
        item = {
            "id": lid,
            "name": clean_name,
            "url": clean_url,
            "enabled": True,
            "builtin": False,
            "updated": 0,
            "etag": "",
        }
        self.lists.append(item)
        self._save_config()
        self.changed.emit()
        return item

    def remove_custom_list(self, list_id: str) -> bool:
        for i, item in enumerate(self.lists):
            if item["id"] == list_id and not item.get("builtin"):
                self.lists.pop(i)
                try:
                    (self.filters_dir / f"{list_id}.txt").unlink(missing_ok=True)
                except OSError:
                    pass
                self._save_config()
                self.reload_sync()
                self.changed.emit()
                return True
        return False

    def start_update(self, on_progress=None, on_done=None, only_enabled: bool = True) -> bool:
        if self._update_job is not None:
            return False
        targets = [x for x in self.lists if (x["enabled"] if only_enabled else True)]
        if not targets:
            if on_done:
                on_done(0, ["Ative ao menos uma lista antes de atualizar."])
            return False
        job = FilterUpdateJob(targets, self.filters_dir, self)
        self._update_job = job
        if on_progress:
            job.progress.connect(on_progress)

        def finish(count, errors):
            for item in self.lists:
                res = job.results.get(item["id"])
                if res:
                    item["etag"], item["updated"] = res
            try:
                self._save_config()
            except OSError:
                pass
            if self._update_job is job:
                self._update_job = None
            job.deleteLater()
            self.reload_async()
            self.changed.emit()
            if on_done:
                on_done(count, errors)

        job.finished.connect(finish)
        job.start()
        return True

    def cancel_update(self):
        if self._update_job is not None:
            self._update_job.cancel()
            self._update_job.deleteLater()
            self._update_job = None


class AdblockDialog(QDialog):
    """Gerenciador de listas EasyList/uBlock, filtros pessoais, exceções e registro."""
    notice = Signal(str)

    def __init__(self, manager: AdblockManager, get_logs, parent=None):
        super().__init__(parent)
        self.manager = manager
        self._get_logs = get_logs
        self.setWindowTitle("Bloqueador de anúncios e rastreadores")
        self.resize(740, 540)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 18, 20, 18)
        layout.setSpacing(12)

        top = QHBoxLayout()
        title = QLabel("Bloqueador de anúncios")
        font = title.font()
        font.setPointSize(15)
        font.setBold(True)
        title.setFont(font)
        top.addWidget(title, 1)
        self.stats_label = QLabel()
        self.stats_label.setStyleSheet("color:#bcbccc; font-size:12px;")
        top.addWidget(self.stats_label)
        layout.addLayout(top)

        self.tabs = QTabWidget(self)
        layout.addWidget(self.tabs, 1)

        # --- Aba 1: Listas de filtros ---
        lists_tab = QWidget()
        ll = QVBoxLayout(lists_tab)
        ll.setContentsMargins(10, 10, 10, 10)
        ll.setSpacing(8)
        info = QLabel(
            "As regras embutidas do Brasa ficam sempre ativas offline. Marque listas "
            "EasyList / EasyPrivacy / uBlock e clique em Atualizar listas para baixar."
        )
        info.setWordWrap(True)
        info.setStyleSheet("color:#bcbccc; font-size:12px;")
        ll.addWidget(info)
        self.list_widget = QListWidget()
        self.list_widget.itemChanged.connect(self._on_list_toggled)
        ll.addWidget(self.list_widget, 1)
        self.update_status = QLabel("")
        self.update_status.setStyleSheet("color:#bcbccc; font-size:12px;")
        ll.addWidget(self.update_status)
        lrow = QHBoxLayout()
        self.update_btn = QPushButton("Atualizar listas")
        self.update_btn.setProperty("primary", True)
        self.update_btn.setAutoDefault(False)
        self.update_btn.clicked.connect(self._update_lists)
        self.add_list_btn = QPushButton("Adicionar URL…")
        self.add_list_btn.setAutoDefault(False)
        self.add_list_btn.clicked.connect(self._add_list)
        self.remove_list_btn = QPushButton("Remover lista")
        self.remove_list_btn.setAutoDefault(False)
        self.remove_list_btn.clicked.connect(self._remove_list)
        lrow.addWidget(self.update_btn)
        lrow.addWidget(self.add_list_btn)
        lrow.addWidget(self.remove_list_btn)
        lrow.addStretch()
        ll.addLayout(lrow)
        self.tabs.addTab(lists_tab, "Listas")

        # --- Aba 2: Meus filtros ---
        custom_tab = QWidget()
        cl = QVBoxLayout(custom_tab)
        cl.setContentsMargins(10, 10, 10, 10)
        cl.setSpacing(8)
        chint = QLabel(
            "Sintaxe ABP / uBlock Origin ou Hosts (uma regra por linha):\n"
            "  ||tracker.exemplo.com^$third-party   |   @@||permitido.exemplo.com^\n"
            "  site.com##.banner-anuncio            |   site.com#@#.falso-positivo"
        )
        chint.setWordWrap(True)
        chint.setStyleSheet("color:#bcbccc; font-size:12px;")
        cl.addWidget(chint)
        self.custom_edit = QPlainTextEdit()
        self.custom_edit.setPlaceholderText("! Seus filtros personalizados aqui…")
        cl.addWidget(self.custom_edit, 1)
        crow = QHBoxLayout()
        crow.addStretch()
        self.save_custom_btn = QPushButton("Aplicar filtros")
        self.save_custom_btn.setProperty("primary", True)
        self.save_custom_btn.setAutoDefault(False)
        self.save_custom_btn.clicked.connect(self._save_custom)
        crow.addWidget(self.save_custom_btn)
        cl.addLayout(crow)
        self.tabs.addTab(custom_tab, "Meus filtros")

        # --- Aba 3: Sites permitidos (allowlist) ---
        allow_tab = QWidget()
        al = QVBoxLayout(allow_tab)
        al.setContentsMargins(10, 10, 10, 10)
        al.setSpacing(8)
        ahint = QLabel("O bloqueio de rede e os filtros cosméticos ficam pausados nestes domínios:")
        ahint.setStyleSheet("color:#bcbccc; font-size:12px;")
        al.addWidget(ahint)
        add_row = QHBoxLayout()
        self.allow_input = QLineEdit()
        self.allow_input.setPlaceholderText("exemplo.com")
        self.allow_input.returnPressed.connect(self._add_allow)
        add_allow_btn = QPushButton("Adicionar")
        add_allow_btn.setAutoDefault(False)
        add_allow_btn.clicked.connect(self._add_allow)
        add_row.addWidget(self.allow_input, 1)
        add_row.addWidget(add_allow_btn)
        al.addLayout(add_row)
        self.allow_list = QListWidget()
        al.addWidget(self.allow_list, 1)
        arow = QHBoxLayout()
        arow.addStretch()
        self.remove_allow_btn = QPushButton("Remover selecionado")
        self.remove_allow_btn.setAutoDefault(False)
        self.remove_allow_btn.clicked.connect(self._remove_allow)
        arow.addWidget(self.remove_allow_btn)
        al.addLayout(arow)
        self.tabs.addTab(allow_tab, "Sites permitidos")

        # --- Aba 4: Registro de bloqueios ---
        log_tab = QWidget()
        gl = QVBoxLayout(log_tab)
        gl.setContentsMargins(10, 10, 10, 10)
        gl.setSpacing(8)
        self.log_list = QListWidget()
        gl.addWidget(self.log_list, 1)
        grow = QHBoxLayout()
        self.allow_req_btn = QPushButton("Criar exceção (@@) para domínio")
        self.allow_req_btn.setAutoDefault(False)
        self.allow_req_btn.clicked.connect(self._allow_selected_log)
        self.copy_log_btn = QPushButton("Copiar URL")
        self.copy_log_btn.setAutoDefault(False)
        self.copy_log_btn.clicked.connect(self._copy_selected_log)
        refresh_log_btn = QPushButton("Atualizar")
        refresh_log_btn.setAutoDefault(False)
        refresh_log_btn.clicked.connect(self._refresh_logs)
        grow.addWidget(self.allow_req_btn)
        grow.addWidget(self.copy_log_btn)
        grow.addStretch()
        grow.addWidget(refresh_log_btn)
        gl.addLayout(grow)
        self.tabs.addTab(log_tab, "Registro")

        bottom = QHBoxLayout()
        bottom.addStretch()
        close_btn = QPushButton("Fechar")
        close_btn.setAutoDefault(False)
        close_btn.clicked.connect(self.close)
        bottom.addWidget(close_btn)
        layout.addLayout(bottom)

        self._loading = False
        self.tabs.currentChanged.connect(lambda _: self._refresh_logs() if self.tabs.currentIndex() == 3 else None)
        manager.rulesReloaded.connect(self._refresh_stats)
        manager.changed.connect(self._refresh_if_visible)

    def present(self, tab_index: int = 0):
        self._refresh_all()
        self.tabs.setCurrentIndex(tab_index)
        self.show()
        self.raise_()
        self.activateWindow()

    def _refresh_if_visible(self):
        if self.isVisible():
            self._refresh_all()

    def _refresh_stats(self):
        c = self.manager.compiled
        self.stats_label.setText(f"{c.network_count:,} regras de rede  ·  {c.cosmetic_count:,} cosméticas".replace(",", "."))

    def _refresh_all(self):
        self._refresh_stats()
        self._loading = True
        self.list_widget.clear()
        for item in self.manager.lists:
            path = self.manager.filters_dir / f"{item['id']}.txt"
            if item.get("updated"):
                stamp = datetime.fromtimestamp(item["updated"]).strftime("%d/%m/%Y %H:%M")
                status = f"atualizada em {stamp}" if path.is_file() else "não baixada"
            else:
                status = "baixada" if path.is_file() else "não baixada"
            entry = QListWidgetItem(f"{item['name']}   ({status})")
            entry.setData(Qt.ItemDataRole.UserRole, item["id"])
            entry.setToolTip(item["url"])
            entry.setFlags(entry.flags() | Qt.ItemFlag.ItemIsUserCheckable)
            entry.setCheckState(Qt.CheckState.Checked if item["enabled"] else Qt.CheckState.Unchecked)
            self.list_widget.addItem(entry)
        self._loading = False
        if not self.custom_edit.hasFocus():
            self.custom_edit.setPlainText(self.manager.custom_rules)
        self.allow_list.clear()
        for host in sorted(self.manager.allowlist):
            self.allow_list.addItem(host)
        self._refresh_logs()

    def _refresh_logs(self):
        self.log_list.clear()
        logs = self._get_logs() if self._get_logs else []
        if not logs:
            empty = QListWidgetItem("Nenhuma requisição bloqueada nesta sessão ainda.")
            empty.setFlags(Qt.ItemFlag.NoItemFlags)
            self.log_list.addItem(empty)
            return
        for entry in reversed(logs):
            site, req_host, url, rtype, rule = entry
            line = f"[{rtype}] {req_host}  ←  {site or '—'}   ({rule})"
            item = QListWidgetItem(line)
            item.setToolTip(url)
            item.setData(Qt.ItemDataRole.UserRole, (req_host, url))
            self.log_list.addItem(item)

    def _on_list_toggled(self, item: QListWidgetItem):
        if self._loading:
            return
        lid = item.data(Qt.ItemDataRole.UserRole)
        if lid:
            self.manager.set_list_enabled(lid, item.checkState() == Qt.CheckState.Checked)

    def _update_lists(self):
        self.update_btn.setEnabled(False)
        self.update_status.setText("Iniciando atualização das listas…")

        def on_prog(msg):
            if isValid(self):
                self.update_status.setText(msg)

        def on_done(count, errors):
            if not isValid(self):
                return
            self.update_btn.setEnabled(True)
            if errors:
                self.update_status.setText(" · ".join(errors[:2]))
            elif count:
                self.update_status.setText(f"{count} lista(s) atualizada(s) com sucesso.")
                self.notice.emit(f"Listas do bloqueador atualizadas ({count}).")
            else:
                self.update_status.setText("Todas as listas ativas já estavam atualizadas.")
            self._refresh_all()

        self.manager.start_update(on_progress=on_prog, on_done=on_done)

    def _add_list(self):
        url, ok = QInputDialog.getText(
            self, "Adicionar lista de filtros",
            "Endereço HTTPS da lista (formato EasyList / uBlock / Hosts):",
        )
        if not ok or not url.strip():
            return
        try:
            item = self.manager.add_custom_list("", url.strip())
        except ValueError as exc:
            QMessageBox.warning(self, "Lista de filtros", str(exc))
            return
        self._refresh_all()
        self.update_status.setText(f"Lista {item['name']} adicionada — clique em Atualizar listas.")

    def _remove_list(self):
        item = self.list_widget.currentItem()
        if not item:
            return
        lid = item.data(Qt.ItemDataRole.UserRole)
        if not self.manager.remove_custom_list(lid):
            QMessageBox.information(
                self, "Listas de filtros",
                "Listas padrão não podem ser removidas — basta desmarcar a caixa.",
            )

    def _save_custom(self):
        self.manager.set_custom_rules(self.custom_edit.toPlainText())
        self.notice.emit("Filtros personalizados aplicados.")

    def _add_allow(self):
        host = normalize_host(self.allow_input.text())
        if not host:
            QMessageBox.warning(self, "Site permitido", "Digite um domínio válido (ex.: exemplo.com).")
            return
        if host not in self.manager.allowlist:
            self.manager.toggle_allowlist(host)
        self.allow_input.setText("")

    def _remove_allow(self):
        item = self.allow_list.currentItem()
        if item:
            self.manager.toggle_allowlist(item.text())

    def _allow_selected_log(self):
        item = self.log_list.currentItem()
        data = item.data(Qt.ItemDataRole.UserRole) if item else None
        if not data:
            return
        req_host, _ = data
        if req_host:
            self.manager.add_custom_rule(f"@@||{req_host}^")
            self.notice.emit(f"Exceção criada para {req_host}.")

    def _copy_selected_log(self):
        item = self.log_list.currentItem()
        data = item.data(Qt.ItemDataRole.UserRole) if item else None
        if data:
            QApplication.clipboard().setText(data[1])
            self.notice.emit("URL copiada.")
