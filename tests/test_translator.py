"""Testes unitários do motor de tradução integrada, sem acesso externo à internet."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from threading import Thread
import unittest
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from translator import (
    TranslationError, chunk_segments, detect_language, language_name, normalize_lang,
    same_language, translate_segments, validate_translate_url,
)


class _MockTranslateServer:
    def __init__(self, handler_fn):
        self.requests = []
        server_ref = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length) if length else b""
                server_ref.requests.append({
                    "method": "POST",
                    "path": self.path,
                    "headers": {k.lower(): v for k, v in self.headers.items()},
                    "body": raw,
                })
                code, hdrs, payload = handler_fn(self.path, raw)
                self.send_response(code)
                for k, v in hdrs.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                if payload:
                    self.wfile.write(payload)

            def do_GET(self):
                server_ref.requests.append({
                    "method": "GET",
                    "path": self.path,
                    "headers": {k.lower(): v for k, v in self.headers.items()},
                    "body": b"",
                })
                code, hdrs, payload = handler_fn(self.path, b"")
                self.send_response(code)
                for k, v in hdrs.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                if payload:
                    self.wfile.write(payload)

            def log_message(self, *args):
                pass

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.base = f"http://127.0.0.1:{self.httpd.server_port}"
        Thread(target=self.httpd.serve_forever, args=(0.02,), daemon=True).start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


class TranslatorTest(unittest.TestCase):
    def test_language_normalization_and_names(self):
        self.assertEqual(normalize_lang("pt-BR"), "pt")
        self.assertEqual(normalize_lang("en_US, en;q=0.9"), "en")
        self.assertEqual(normalize_lang("zh-Hans"), "zh-CN")
        self.assertEqual(normalize_lang("auto"), "")
        self.assertEqual(normalize_lang("und"), "")
        self.assertTrue(same_language("pt-BR", "pt"))
        self.assertTrue(same_language("zh-TW", "zh-CN"))
        self.assertFalse(same_language("en", "pt"))
        self.assertEqual(language_name("pt-BR"), "Português")
        self.assertEqual(language_name("en"), "Inglês")
        self.assertEqual(language_name("sv"), "SV")

    def test_validate_translate_url_trust_boundary(self):
        self.assertEqual(validate_translate_url(""), "")
        self.assertEqual(validate_translate_url("http://127.0.0.1:5000/"), "http://127.0.0.1:5000")
        self.assertEqual(validate_translate_url("http://localhost:8080"), "http://localhost:8080")
        self.assertEqual(validate_translate_url("http://[::1]:5000"), "http://[::1]:5000")
        self.assertEqual(validate_translate_url("https://translate.example.org/"), "https://translate.example.org")
        for bad in (
            "http://translate.example.org",
            "file:///etc/passwd",
            "javascript:alert(1)",
            "https://user:pass@translate.example.org",
            "https://translate.example.org/\nfoo",
            "not a url",
            "http://192.168.1.50:5000",
        ):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                validate_translate_url(bad)

    def test_local_language_detection(self):
        samples = [
            ("This is a documentation page with more details about the browser and how you can use it.", "", "en"),
            ("Esta é uma página de documentação com mais detalhes sobre o navegador e como você pode usar.", "", "pt"),
            ("Esta es una página sobre los detalles del navegador y cómo puedes usar todas las opciones hoy.", "", "es"),
            ("Cette page présente les détails du navigateur et comment vous pouvez utiliser toutes les fonctions.", "", "fr"),
            ("Diese Seite enthält die Details über den Browser und wie Sie alle Funktionen nutzen können.", "", "de"),
            ("Questa pagina contiene i dettagli del browser e come puoi usare tutte le funzioni disponibili.", "", "it"),
            ("これはブラウザのドキュメントページです。設定を変更できます。", "", "ja"),
            ("이것은 브라우저 문서 페이지입니다. 설정을 변경할 수 있습니다.", "", "ko"),
            ("这是一个浏览器文档页面，您可以在这里查看所有功能说明。", "", "zh-CN"),
            ("Это страница документации браузера, где можно найти подробную информацию.", "", "ru"),
            ("Це сторінка документації браузера, де можна знайти детальні налаштування її функцій.", "", "uk"),
            ("هذه صفحة توثيق المتصفح حيث يمكنك قراءة التفاصيل الكاملة.", "", "ar"),
            ("यह ब्राउज़र का दस्तावेज़ पृष्ठ है जहाँ आप विवरण पढ़ सकते हैं।", "", "hi"),
        ]
        for text, html_lang, expected in samples:
            with self.subTest(expected=expected):
                self.assertEqual(detect_language(text, html_lang), expected)
        # Clear text overrides a misconfigured <html lang="en"> on a Portuguese page.
        self.assertEqual(
            detect_language("Você não precisa configurar nada para navegar com privacidade também no seu computador.", "en"),
            "pt",
        )
        # Short ambiguous text respects <html lang> when given, and returns "" when absent.
        self.assertEqual(detect_language("Startup Ready", ""), "")
        self.assertEqual(detect_language("Startup Ready", "en-US"), "en")

    def test_libretranslate_array_fallback_and_redirect_security(self):
        # 1. Native array response + privacy headers check (no Cookie/Referer).
        def ok_handler(path, raw):
            data = json.loads(raw.decode("utf-8"))
            q = data["q"]
            out = [f"[{data['target']}] {s}" for s in q] if isinstance(q, list) else f"[{data['target']}] {q}"
            body = json.dumps({
                "translatedText": out,
                "detectedLanguage": {"language": "en", "confidence": 99},
            }).encode("utf-8")
            return 200, {"Content-Type": "application/json"}, body

        srv = _MockTranslateServer(ok_handler)
        self.addCleanup(srv.close)
        res, det = translate_segments(["Hello", "World"], "pt", "LibreTranslate", custom_url=srv.base)
        self.assertEqual(res, ["[pt] Hello", "[pt] World"])
        self.assertEqual(det, "en")
        self.assertEqual(len(srv.requests), 1)
        self.assertNotIn("cookie", srv.requests[0]["headers"])
        self.assertNotIn("referer", srv.requests[0]["headers"])

        # 2. Older LibreTranslate rejecting list payload with HTTP 400 falls back to joined text.
        def legacy_handler(path, raw):
            data = json.loads(raw.decode("utf-8"))
            if isinstance(data["q"], list):
                return 400, {"Content-Type": "application/json"}, b'{"error":"q must be string"}'
            lines = [f"PT:{line}" for line in data["q"].split("\n")]
            return 200, {"Content-Type": "application/json"}, json.dumps({"translatedText": "\n".join(lines)}).encode()

        srv_old = _MockTranslateServer(legacy_handler)
        self.addCleanup(srv_old.close)
        res, _ = translate_segments(["One", "Two"], "pt", "LibreTranslate", custom_url=srv_old.base)
        self.assertEqual(res, ["PT:One", "PT:Two"])

        # 3. Redirect to remote plaintext http:// is rejected at the trust boundary.
        def redir_handler(path, raw):
            return 302, {"Location": "http://evil.example.org/steal"}, b""

        srv_redir = _MockTranslateServer(redir_handler)
        self.addCleanup(srv_redir.close)
        with self.assertRaises(TranslationError):
            translate_segments(["Secret"], "pt", "LibreTranslate", custom_url=srv_redir.base)

    def test_google_line_mismatch_split_and_mymemory(self):
        # Simulate Google collapsing two lines on a multi-line call, then succeeding on split calls.
        calls = []

        def fake_google(text, source, target, timeout):
            calls.append(text)
            if "\n" in text and text.count("\n") >= 2:
                return "merged-wrong-line-count", "en"
            return "\n".join(f"G:{line}" for line in text.split("\n")), "en"

        with patch("translator._google_request", side_effect=fake_google):
            out, det = translate_segments(["A", "B", "C", "D"], "pt", "Google")
        self.assertEqual(out, ["G:A", "G:B", "G:C", "G:D"])
        self.assertEqual(det, "en")
        self.assertGreaterEqual(len(calls), 3)

        # MyMemory parsing + quota error handling.
        ok_body = json.dumps({"responseStatus": 200, "responseData": {"translatedText": "Olá"}}).encode()
        with patch("translator._http_request", return_value=ok_body):
            out, det = translate_segments(["Hello"], "pt", "MyMemory", source="en")
        self.assertEqual(out, ["Olá"])
        self.assertEqual(det, "en")

        quota_body = json.dumps({"responseStatus": 200, "quotaFinished": True, "responseData": {"translatedText": ""}}).encode()
        with patch("translator._http_request", return_value=quota_body):
            with self.assertRaises(TranslationError):
                translate_segments(["Hello"], "pt", "MyMemory", source="en")

        with self.assertRaises(TranslationError):
            translate_segments(["Hello"], "pt", "Desativado")

        # Chunking stays within MyMemory's 450-char limit.
        batches = chunk_segments(["x" * 200 for _ in range(5)], "MyMemory")
        self.assertTrue(all(sum(len(s) + 1 for s in b) <= 450 for b in batches))
        self.assertEqual(sum(len(b) for b in batches), 5)


if __name__ == "__main__":
    unittest.main()
