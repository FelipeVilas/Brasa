"""Testes locais. Execute em Brasa com python3 -m unittest discover -s tests."""

import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch
from urllib.parse import parse_qs, urlsplit

from PySide6.QtCore import QUrl
from PySide6.QtWebEngineCore import QWebEngineGlobalSettings, QWebEngineUrlRequestInfo

import engine


class AddressTests(unittest.TestCase):
    def test_web(self):
        for text, expected in {
            "  exemplo.com.br  ": "https://exemplo.com.br",
            "HTTPS://Exemplo.COM:443/a b": "https://exemplo.com:443/a%20b",
            "http://exemplo.com/@perfil": "http://exemplo.com/@perfil",
            "bücher.de/página": "https://xn--bcher-kva.de/p%C3%A1gina",
            "example.com?a=b%2Fc#x": "https://example.com?a=b%2Fc#x",
            "host:4321/a": "http://host:4321/a",
            "localhost": "http://localhost",
            "localhost:8080": "http://localhost:8080",
            "192.168.0.2:9090": "http://192.168.0.2:9090",
            "https://127.0.0.1:8000": "https://127.0.0.1:8000",
            "8.8.8.8": "https://8.8.8.8",
            "[::1]:8765": "http://[::1]:8765",
            "fe80::1": "http://[fe80::1]",
        }.items():
            with self.subTest(text=text):
                self.assertEqual(engine.address(text).toEncoded().data().decode(), expected)

    def test_search(self):
        for provider, host in {
            "DuckDuckGo": "duckduckgo.com", "Google": "www.google.com",
            "Bing": "www.bing.com", "Brave": "search.brave.com",
        }.items():
            query = "chá, café + C++ & site.com / ? #"
            url = urlsplit(engine.address(query, provider).toEncoded().data().decode())
            self.assertEqual(url.hostname, host)
            self.assertEqual(parse_qs(url.query), {"q": [query]})
            direct = urlsplit(engine.search_url("example.com", provider).toEncoded().data().decode())
            self.assertEqual(direct.hostname, host)
            self.assertEqual(parse_qs(direct.query), {"q": ["example.com"]})

    def test_invalid(self):
        for text in (
            "", "   ", "/tmp/file", "file:///tmp/file", "data:text/html,abc",
            "Javascript:alert(1)", "javascript:1", "qrc:/etc/passwd",
            "ftp://host", "mailto:me@example.com", "chrome://flags",
            "https:example.com", "http://", "https://bad host/", "http://@host",
            "https://user:password@example.com", "name@host.test", "me:pass@example.com",
            "a..test", "localhost:65536", "https://host:0", "https://site.test:",
            "http://bad\nhost", "https://host/\u202eabc", "http://[::1",
        ):
            with self.subTest(text=text), self.assertRaises(ValueError):
                engine.address(text)


class NetworkTests(unittest.TestCase):
    def test_dns(self):
        modes = QWebEngineGlobalSettings.SecureDnsMode
        with patch.object(QWebEngineGlobalSettings, "setDnsMode", return_value=True) as apply:
            for name in ("Google", "Quad9", "Cloudflare"):
                self.assertTrue(engine.set_dns(name))
                mode = apply.call_args.args[0]
                self.assertEqual(mode.secureMode, modes.SecureOnly)
                self.assertEqual(mode.serverTemplates, [engine.DNS_CHOICES[name]])
            self.assertTrue(engine.set_dns("Sistema"))
            self.assertEqual(apply.call_args.args[0].secureMode, modes.SystemOnly)
            apply.return_value = False
            self.assertFalse(engine.set_dns("Quad9"))
            apply.reset_mock()
            self.assertFalse(engine.set_dns("Desconhecido"))
            apply.assert_not_called()

    def test_requests(self):
        resource = QWebEngineUrlRequestInfo.ResourceType
        interceptor = engine.RequestFilter()
        info = Mock()
        info.resourceType.return_value = resource.ResourceTypeScript
        info.firstPartyUrl.return_value = QUrl("https://example.com/")
        blocked_hosts = (
            "doubleclick.net", "ad.doubleclick.net.", "www.google-analytics.com",
            "analytics.google.com", "fullstory.com", "pixel.facebook.com",
            "snap.licdn.com", "mc.yandex.ru", "2mdn.net",
        )
        for expected, host in enumerate(blocked_hosts, 1):
            info.requestUrl.return_value = QUrl("https://" + host + "/script.js")
            interceptor.interceptRequest(info)
            info.setHttpHeader.assert_called_with(b"Sec-GPC", b"1")
            info.block.assert_called_once_with(True)
            self.assertEqual(interceptor.blocked, expected)
            info.block.reset_mock()
            info.setHttpHeader.reset_mock()
        total = len(blocked_hosts)
        for host in ("notdoubleclick.net", "doubleclick.net.example.org", "example.com"):
            info.requestUrl.return_value = QUrl("https://" + host + "/doubleclick.net")
            interceptor.interceptRequest(info)
        info.requestUrl.return_value = QUrl("https://ads.doubleclick.net/")
        info.firstPartyUrl.return_value = QUrl("https://www.doubleclick.net/")
        interceptor.interceptRequest(info)
        info.firstPartyUrl.return_value = QUrl("https://example.com/")
        info.resourceType.return_value = resource.ResourceTypeMainFrame
        info.setHttpHeader.reset_mock()
        interceptor.interceptRequest(info)
        info.setHttpHeader.assert_called_once_with(b"Sec-GPC", b"1")
        info.resourceType.return_value = resource.ResourceTypeScript
        interceptor.enabled = False
        info.setHttpHeader.reset_mock()
        interceptor.interceptRequest(info)
        info.setHttpHeader.assert_not_called()
        info.block.assert_not_called()
        self.assertEqual(interceptor.blocked, total)


class MemoryTests(unittest.TestCase):
    def test_process_tree(self):
        with TemporaryDirectory() as directory, patch.object(engine, "_PROC", Path(directory)):
            parent = engine._PROC / str(os.getpid())
            child = engine._PROC / "12345678"
            (parent / "task/1").mkdir(parents=True)
            (parent / "task/2").mkdir()
            (parent / "task/1/children").write_text(child.name)
            (parent / "task/2/children").write_text(f"{child.name} 87654321")
            (parent / "smaps_rollup").write_text("Rss: 8192 kB\nPss: 2048 kB\n")
            (parent / "status").write_text("VmRSS: 8192 kB\n")
            child.mkdir()
            (child / "status").write_text("VmRSS: 3072 kB\n")
            self.assertEqual(engine.memory_mib(), 5)
