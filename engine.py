"""Barra de endereço, política de rede e medição de memória do Brasa."""

import os
import re
from ipaddress import ip_address
from pathlib import Path
from urllib.parse import quote

from PySide6.QtCore import QUrl
from PySide6.QtWebEngineCore import (
    QWebEngineGlobalSettings,
    QWebEngineUrlRequestInfo,
    QWebEngineUrlRequestInterceptor,
)

SEARCH_ENGINES = {
    "DuckDuckGo": "https://duckduckgo.com/?q=",
    "Google": "https://www.google.com/search?q=",
    "Brave": "https://search.brave.com/search?q=",
    "Bing": "https://www.bing.com/search?q=",
}

DNS_CHOICES = {
    "Sistema": "",
    "Cloudflare": "https://cloudflare-dns.com/dns-query{?dns}",
    "Quad9": "https://dns.quad9.net/dns-query{?dns}",
    "Google": "https://dns.google/dns-query{?dns}",
}

# Sem "//", um nome de máquina com porta também parece um esquema para o QUrl.
_RESERVED = {
    "about", "blob", "chrome", "data", "file", "ftp", "http", "https",
    "javascript", "mailto", "qrc", "ssh", "tel", "vbscript", "view-source",
    "ws", "wss",
}


def search_url(query: str, provider: str = "DuckDuckGo") -> QUrl:
    """Monta uma URL de busca para o texto informado."""
    base = SEARCH_ENGINES.get(provider, SEARCH_ENGINES["DuckDuckGo"])
    return QUrl(base + quote(query.strip(), safe=""))


def address(text: str, provider: str = "DuckDuckGo") -> QUrl:
    """Resolve apenas HTTP(S) ou uma busca. Nunca abre arquivos locais."""
    value = text.strip()
    if not value:
        raise ValueError("Digite um endereço ou uma pesquisa.")
    if re.search(r"[\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]", value):
        raise ValueError("O endereço contém caracteres de controle.")
    explicit = re.match(r"^https?://", value, re.I)
    remainder = value[explicit.end():] if explicit else value.removeprefix("//")
    authority = re.split(r"[/#?]", remainder, maxsplit=1)[0]
    if "@" in authority and (explicit or not re.search(r"\s", authority)):
        raise ValueError("Remova o usuário e a senha do endereço.")

    if not explicit:
        if remainder.startswith(("/", "~/", "\\")):
            raise ValueError("Use um endereço da web em vez de um caminho local.")
        if authority.count(":") >= 2 and not authority.startswith("["):
            try:
                ip_address(authority)
            except ValueError:
                raise ValueError("Endereço IPv6 inválido.") from None
            remainder = f"[{authority}]" + remainder[len(authority):]
            authority = f"[{authority}]"
        port = re.fullmatch(r"[^:\s]+:[0-9]+", authority)
        scheme = re.match(r"^([a-z][a-z0-9+.-]*):", authority, re.I)
        if scheme and (not port or scheme[1].lower() in _RESERVED):
            raise ValueError("Use um endereço com http:// ou https://.")
        looks_like_host = (
            authority.lower() == "localhost" or ":" in authority
            or any(dot in authority for dot in (".", "。", "．", "｡"))
        )
        if not looks_like_host or re.search(r"\s", authority):
            return search_url(value, provider)

    url = QUrl(value if explicit else "https://" + remainder)
    if (not url.isValid() or not url.host() or "@" in url.authority()
            or url.port() == 0 or authority.endswith(":")):
        raise ValueError("Confira o endereço e o número da porta.")
    if not explicit:
        host = url.host().rstrip(".")
        try:
            local = ip_address(host).is_private
        except ValueError:
            local = "." not in host or host.endswith((".local", ".localhost"))
        if local:
            url.setScheme("http")
    return url


def set_dns(name: str) -> bool:
    """Configura o processo QtWebEngine. O retorno indica aceitação pelo Qt."""
    if name not in DNS_CHOICES:
        return False
    mode = QWebEngineGlobalSettings.DnsMode()
    modes = QWebEngineGlobalSettings.SecureDnsMode
    if name == "Sistema":
        mode.secureMode = modes.SystemOnly
    else:
        mode.secureMode = modes.SecureOnly
        mode.serverTemplates = [DNS_CHOICES[name]]
    return QWebEngineGlobalSettings.setDnsMode(mode)


from collections import deque

from adblock import (
    BUILTIN_DOMAINS as _BLOCKED,
    QT_RESOURCE_MASK,
    RESOURCE_LABELS,
    RT_OTHER,
    default_filter_set,
    host_matches_domain,
    normalize_host,
)

_MAIN_FRAME = QWebEngineUrlRequestInfo.ResourceType.ResourceTypeMainFrame


class RequestFilter(QWebEngineUrlRequestInterceptor):
    """Bloqueia anúncios/rastreadores (EasyList/uBlock) sem impedir visitas diretas."""

    def __init__(self, parent=None, manager=None):
        super().__init__(parent)
        self.enabled = True
        self.blocked = 0
        self.manager = manager
        self.paused_hosts: frozenset[str] = frozenset()
        self._site_counts: dict[str, int] = {}
        self._recent: deque[tuple[str, str, str, str, str]] = deque(maxlen=120)

    def _snapshot(self):
        return self.manager.compiled if self.manager is not None else default_filter_set()

    def is_host_paused(self, host: str) -> bool:
        h = normalize_host(host)
        if not h:
            return False
        if any(host_matches_domain(h, d) for d in self.paused_hosts):
            return True
        return self._snapshot().is_site_allowlisted(h)

    def toggle_session_pause(self, host: str) -> bool:
        """Pausa/retoma o bloqueio apenas na memória deste perfil (usado em abas temporárias)."""
        h = normalize_host(host)
        if not h:
            return False
        if h in self.paused_hosts:
            self.paused_hosts = self.paused_hosts - {h}
            return False
        self.paused_hosts = self.paused_hosts | {h}
        return True

    def blocked_for_host(self, host: str) -> int:
        h = normalize_host(host)
        return self._site_counts.get(h, 0) if h else 0

    def recent_logs(self) -> list[tuple[str, str, str, str, str]]:
        return list(self._recent)

    def interceptRequest(self, info):
        if not self.enabled:
            return
        url = info.requestUrl()
        scheme = url.scheme()
        if scheme in ("http", "https"):
            info.setHttpHeader(b"Sec-GPC", b"1")
        else:
            return
        rtype = info.resourceType()
        if rtype == _MAIN_FRAME:
            return
        req_host = url.host().lower().rstrip(".")
        if not req_host:
            return
        fp_host = (info.firstPartyUrl().host() or info.initiator().host()).lower().rstrip(".")
        if fp_host and self.paused_hosts:
            if any(host_matches_domain(fp_host, d) for d in self.paused_hosts):
                return
        rt_mask = QT_RESOURCE_MASK.get(rtype, RT_OTHER)
        rule = self._snapshot().match_network(
            url.toString(QUrl.ComponentFormattingOption.FullyEncoded),
            req_host, fp_host, rt_mask,
        )
        if rule:
            info.block(True)
            self.blocked += 1
            if fp_host:
                self._site_counts[fp_host] = self._site_counts.get(fp_host, 0) + 1
            self._recent.append((
                fp_host, req_host,
                url.toString(QUrl.ComponentFormattingOption.FullyEncoded)[:240],
                RESOURCE_LABELS.get(rt_mask, "outro"),
                rule[:120],
            ))


_PROC = Path("/proc")


def _process_kib(process: Path) -> int:
    # O sandbox pode impedir a leitura do PSS de alguns processos do Chromium.
    for filename, key in (("smaps_rollup", b"Pss:"), ("status", b"VmRSS:")):
        try:
            with (process / filename).open("rb") as stream:
                for line in stream:
                    if line.startswith(key):
                        return int(line.split()[1])
        except OSError:
            continue
    return 0


def memory_mib() -> int:
    """Estima a RAM do Brasa e de seus processos filhos usando o procfs."""
    pending = {str(os.getpid())}
    seen = set()
    total = 0
    while pending:
        pid = pending.pop()
        if pid in seen:
            continue
        seen.add(pid)
        process = _PROC / pid
        total += _process_kib(process)
        # Os renderizadores podem nascer em outra thread do processo pai.
        try:
            with os.scandir(process / "task") as tasks:
                for entry in tasks:
                    try:
                        with open(f"{entry.path}/children", encoding="ascii") as stream:
                            pending.update(stream.read().split())
                    except OSError:
                        continue  # A thread pode ter encerrado durante a medição.
        except OSError:
            continue
    return round(total / 1024)
