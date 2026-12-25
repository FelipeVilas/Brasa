"""Testes do bloqueador nível uBlock Origin (parser ABP/uBO, cosmético, listas e diálogo)."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import stat
from tempfile import TemporaryDirectory
from threading import Thread
import unittest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication

from adblock import (
    AdblockDialog, AdblockManager, RT_IMAGE, RT_SCRIPT, RT_STYLESHEET, RT_XHR,
    compile_filters, is_safe_css_selector, is_third_party, registrable_domain,
    validate_list_url,
)


class AdblockTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self._tmp = TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = Path(self._tmp.name) / "perfil"

    def test_etld_and_third_party(self):
        self.assertEqual(registrable_domain("cdn.github.com"), "github.com")
        self.assertEqual(registrable_domain("www.uol.com.br"), "uol.com.br")
        self.assertEqual(registrable_domain("ads.bbc.co.uk"), "bbc.co.uk")
        self.assertEqual(registrable_domain("127.0.0.1"), "127.0.0.1")
        self.assertFalse(is_third_party("cdn.uol.com.br", "noticias.uol.com.br"))
        self.assertTrue(is_third_party("ads.outro.com.br", "noticias.uol.com.br"))
        self.assertFalse(is_third_party("ads.doubleclick.net", "www.doubleclick.net"))
        self.assertTrue(is_third_party("ads.doubleclick.net", "example.org"))

    def test_network_rules_abp_ublock_semantics(self):
        rules_text = """
        ! Comment line
        [Adblock Plus 2.0]
        # Hosts comment
        0.0.0.0 hostblock.example
        ||tracker.example^$third-party
        ||scripts.example/ad.js$script
        ||mixed.example/pixel.gif$image,domain=news.example|~clean.news.example
        /promo_banner_*.js$script
        @@||scripts.example/ad.js$domain=allowed.example
        ||force.example/bad.js$script,important
        @@||force.example/bad.js
        ||canceled.example^
        ||canceled.example^$badfilter
        ||csp-only.example^$csp=script-src 'none'
        @@||paused-by-list.example^$document
        """
        c = compile_filters([rules_text], include_builtin=False)

        # Hosts file entry blocks any party
        self.assertTrue(c.match_network("https://hostblock.example/a.js", "hostblock.example", "hostblock.example", RT_SCRIPT))
        self.assertTrue(c.match_network("https://sub.hostblock.example/a.js", "sub.hostblock.example", "site.org", RT_SCRIPT))

        # $third-party only blocks cross-site
        self.assertTrue(c.match_network("https://a.tracker.example/t.js", "a.tracker.example", "site.org", RT_SCRIPT))
        self.assertFalse(c.match_network("https://a.tracker.example/t.js", "a.tracker.example", "www.tracker.example", RT_SCRIPT))

        # Resource type filter ($script) + @@ exception with domain=
        self.assertTrue(c.match_network("https://scripts.example/ad.js", "scripts.example", "other.org", RT_SCRIPT))
        self.assertFalse(c.match_network("https://scripts.example/ad.js", "scripts.example", "other.org", RT_IMAGE))
        self.assertFalse(c.match_network("https://scripts.example/ad.js", "scripts.example", "allowed.example", RT_SCRIPT))

        # domain=a|~sub.a scoping
        self.assertTrue(c.match_network("https://mixed.example/pixel.gif", "mixed.example", "news.example", RT_IMAGE))
        self.assertTrue(c.match_network("https://mixed.example/pixel.gif", "mixed.example", "sub.news.example", RT_IMAGE))
        self.assertFalse(c.match_network("https://mixed.example/pixel.gif", "mixed.example", "clean.news.example", RT_IMAGE))
        self.assertFalse(c.match_network("https://mixed.example/pixel.gif", "mixed.example", "other.example", RT_IMAGE))

        # Wildcard path token rule
        self.assertTrue(c.match_network("https://cdn.site.org/promo_banner_42.js", "cdn.site.org", "site.org", RT_SCRIPT))
        self.assertFalse(c.match_network("https://cdn.site.org/promo_banner_42.css", "cdn.site.org", "site.org", RT_STYLESHEET))

        # $important overrides @@ exception
        self.assertTrue(c.match_network("https://force.example/bad.js", "force.example", "any.org", RT_SCRIPT))

        # $badfilter removes matching rule
        self.assertFalse(c.match_network("https://canceled.example/x.js", "canceled.example", "any.org", RT_XHR))

        # Unsupported positive modifier ($csp=...) is skipped safely instead of blanket-blocking!
        self.assertFalse(c.match_network("https://csp-only.example/app.js", "csp-only.example", "any.org", RT_SCRIPT))

        # @@||site^$document disables blocking on that first-party host
        self.assertFalse(c.match_network("https://hostblock.example/a.js", "hostblock.example", "paused-by-list.example", RT_SCRIPT))

    def test_cosmetic_rules_and_css_safety(self):
        # Security boundary: reject CSS breakout, data exfil, and unsupported procedural pseudos.
        for bad in (
            "",
            ".ad { background: red }",
            ".ad; @import url(https://evil.test/x.css)",
            ".ad</style><script>alert(1)</script>",
            "div:has-text(Sponsored)",
            "div:-abp-contains(Ad)",
            "example.com##+js(set, a, b)",
            ".unclosed[attr='x",
            ".ok(foo",
        ):
            with self.subTest(bad=bad):
                self.assertFalse(is_safe_css_selector(bad))

        for good in (
            ".ad-banner",
            'div[data-ad-slot="top"]',
            "article:has(> .sponsored-badge)",
            "#promo-box > iframe[src*='ads']",
        ):
            with self.subTest(good=good):
                self.assertTrue(is_safe_css_selector(good))

        rules = """
        ##.generic-ad
        ##.unsafe { color: red }
        news.example##.news-sponsor
        ~safe.example##.everywhere-except-safe
        news.example#@#.generic-ad
        @@||nohide.example^$elemhide
        @@||nogen.example^$generichide
        nogen.example##.only-specific
        """
        c = compile_filters([rules], include_builtin=False)

        sels, survey = c.cosmetic_selectors_for("blog.example")
        self.assertIn(".generic-ad", sels)
        self.assertIn(".everywhere-except-safe", sels)
        self.assertNotIn(".news-sponsor", sels)
        self.assertFalse(survey)

        # Domain exception #@#, domain-specific rule, and ~domain exclusion
        sels_news, _ = c.cosmetic_selectors_for("sub.news.example")
        self.assertNotIn(".generic-ad", sels_news)
        self.assertIn(".news-sponsor", sels_news)
        sels_safe, _ = c.cosmetic_selectors_for("safe.example")
        self.assertNotIn(".everywhere-except-safe", sels_safe)

        # $elemhide disables all cosmetic; $generichide keeps specific only
        self.assertEqual(c.cosmetic_selectors_for("nohide.example"), ([], False))
        sels_ng, _ = c.cosmetic_selectors_for("nogen.example")
        self.assertEqual(sels_ng, [".only-specific"])

        # Large generic cosmetic list switches automatically to DOM-surveyed mode
        big = "\n".join(f"###ad_id_{i}\n##.ad_cls_{i}" for i in range(900))
        c_big = compile_filters([big], include_builtin=False)
        immediate, needs_survey = c_big.cosmetic_selectors_for("site.example")
        self.assertEqual(immediate, [])
        self.assertTrue(needs_survey)
        matched = c_big.match_surveyed_cosmetic("site.example", ["ad_id_42", "unrelated"], ["ad_cls_777"])
        self.assertEqual(matched, ["#ad_id_42", ".ad_cls_777"])

    def test_url_validation_manager_update_and_dialog(self):
        self.assertEqual(validate_list_url("https://easylist.to/easylist/easylist.txt"),
                         "https://easylist.to/easylist/easylist.txt")
        self.assertEqual(validate_list_url("http://127.0.0.1:8080/list.txt"),
                         "http://127.0.0.1:8080/list.txt")
        for bad in ("http://example.com/list.txt", "file:///etc/passwd", "https://u:p@example.com/a.txt", ""):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                validate_list_url(bad)

        # Serve a local ABP filter list over HTTP loopback with ETag 304 support
        etags_seen = []

        class _ListServer(BaseHTTPRequestHandler):
            def do_GET(self):
                inm = self.headers.get("If-None-Match", "")
                etags_seen.append(inm)
                if inm == '"v1"':
                    self.send_response(304)
                    self.end_headers()
                    return
                body = b"! Local test list\n||sub-blocked.test^$third-party\nblog.test##.promo-slot\n"
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("ETag", '"v1"')
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        srv = ThreadingHTTPServer(("127.0.0.1", 0), _ListServer)
        url = f"http://127.0.0.1:{srv.server_port}/filters.txt"
        Thread(target=srv.serve_forever, args=(0.02,), daemon=True).start()
        self.addCleanup(lambda: (srv.shutdown(), srv.server_close()))

        mgr = AdblockManager(self.dir, async_load=False)
        item = mgr.add_custom_list("Lista Local", url)
        done = []
        mgr.start_update(on_done=lambda n, errs: done.append((n, errs)))
        for _ in range(150):
            self.app.processEvents()
            if done and mgr.compiled.match_network("https://sub-blocked.test/a.js", "sub-blocked.test", "site.org", RT_SCRIPT):
                break
            QTest.qWait(15)
        self.assertEqual(done, [(1, [])])
        self.assertEqual(stat.S_IMODE(mgr.config_path.stat().st_mode), 0o600)
        self.assertTrue(mgr.compiled.match_network("https://sub-blocked.test/a.js", "sub-blocked.test", "site.org", RT_SCRIPT))
        self.assertIn(".promo-slot", mgr.compiled.cosmetic_selectors_for("blog.test")[0])

        # Second update sends ETag and receives 304 (0 downloads)
        done.clear()
        mgr.start_update(on_done=lambda n, errs: done.append((n, errs)))
        for _ in range(100):
            self.app.processEvents()
            if done:
                break
            QTest.qWait(15)
        self.assertEqual(done, [(0, [])])
        self.assertEqual(etags_seen[-1], '"v1"')

        # Allowlist toggle & custom rule persistence
        self.assertTrue(mgr.toggle_allowlist("site.org"))
        self.assertFalse(mgr.compiled.match_network("https://sub-blocked.test/a.js", "sub-blocked.test", "site.org", RT_SCRIPT))
        mgr.add_custom_rule("||my-custom-ad.test^")
        mgr2 = AdblockManager(self.dir, async_load=False)
        self.assertIn("site.org", mgr2.allowlist)
        self.assertTrue(mgr2.compiled.match_network("https://my-custom-ad.test/x", "my-custom-ad.test", "other.org", RT_SCRIPT))

        # Dialog renders lists, custom rules, allowlist, and logger
        logs = [("other.org", "my-custom-ad.test", "https://my-custom-ad.test/x", "script", "||my-custom-ad.test^")]
        dlg = AdblockDialog(mgr2, lambda: logs)
        self.addCleanup(dlg.close)
        dlg.present(3)
        self.app.processEvents()
        self.assertEqual(dlg.log_list.count(), 1)
        dlg.log_list.setCurrentRow(0)
        dlg._allow_selected_log()
        self.assertIn("@@||my-custom-ad.test^", mgr2.custom_rules)
        self.assertFalse(mgr2.compiled.match_network("https://my-custom-ad.test/x", "my-custom-ad.test", "other.org", RT_SCRIPT))
        self.assertTrue(mgr2.remove_custom_list(item["id"]))


if __name__ == "__main__":
    unittest.main()
