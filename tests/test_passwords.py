"""Testes do gerenciador de senhas (criptografia AES-256-GCM, cofre, CSV e diálogo)."""

import json
import os
from pathlib import Path
import stat
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import QTimer, Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QMessageBox

from passwords import (
    PasswordDialog, PasswordStore, VaultError, aes_gcm_decrypt, aes_gcm_encrypt,
    copy_secret, credential_origin, export_passwords_csv, generate_password,
    is_secure_origin, parse_passwords_csv,
)


class FakeKeyring:
    def __init__(self, enabled=True):
        self.enabled = enabled
        self.keys = {}

    def available(self):
        return self.enabled

    def get(self, profile_id):
        return self.keys.get(profile_id) if self.enabled else None

    def set(self, profile_id, key):
        if not self.enabled or len(key) != 32:
            return False
        self.keys[profile_id] = bytes(key)
        return True

    def delete(self, profile_id):
        return self.keys.pop(profile_id, None) is not None


class PasswordsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self._tmp = TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = Path(self._tmp.name) / "perfil"

    def test_origins_and_secure_context(self):
        self.assertEqual(credential_origin("https://Example.COM:443/login?a=1"), "https://example.com")
        self.assertEqual(credential_origin("http://Example.com:80/x"), "http://example.com")
        self.assertEqual(credential_origin("http://127.0.0.1:8080/login"), "http://127.0.0.1:8080")
        self.assertEqual(credential_origin("http://[::1]:5000/"), "http://[::1]:5000")
        for bad in ("", "file:///etc/passwd", "javascript:alert(1)", "about:blank",
                    "https://user:pass@example.com/", "https://example.com:0/"):
            with self.subTest(bad=bad):
                self.assertEqual(credential_origin(bad), "")
        self.assertTrue(is_secure_origin("https://example.com"))
        self.assertTrue(is_secure_origin("http://localhost:8000"))
        self.assertTrue(is_secure_origin("http://127.0.0.1:9000"))
        self.assertTrue(is_secure_origin("http://[::1]:8080"))
        self.assertFalse(is_secure_origin("http://example.com"))
        self.assertFalse(is_secure_origin("file:///tmp"))

    def test_aes_gcm_and_generator(self):
        key = os.urandom(32)
        nonce = os.urandom(12)
        aad = b'{"kdf":"keyring","v":1}'
        ct, tag = aes_gcm_encrypt(key, nonce, b"segredo-total", aad)
        self.assertEqual(aes_gcm_decrypt(key, nonce, ct, tag, aad), b"segredo-total")
        ct0, tag0 = aes_gcm_encrypt(key, nonce, b"", aad)
        self.assertEqual(aes_gcm_decrypt(key, nonce, ct0, tag0, aad), b"")
        for args in (
            (os.urandom(32), nonce, ct, tag, aad),
            (key, nonce, bytes([ct[0] ^ 1]) + ct[1:], tag, aad),
            (key, nonce, ct, bytes([tag[0] ^ 1]) + tag[1:], aad),
            (key, nonce, ct, tag, b'{"kdf":"scrypt","v":1}'),
        ):
            with self.assertRaises(VaultError):
                aes_gcm_decrypt(*args)

        p1 = generate_password()
        p2 = generate_password(24, symbols=False)
        self.assertEqual(len(p1), 20)
        self.assertEqual(len(p2), 24)
        self.assertEqual(len(generate_password(2)), 8)
        self.assertEqual(len(generate_password(200)), 64)
        self.assertNotEqual(p1, generate_password())
        self.assertTrue(any(c.islower() for c in p1))
        self.assertTrue(any(c.isupper() for c in p1))
        self.assertTrue(any(c.isdigit() for c in p1))
        self.assertTrue(any(c in "!@#$%&*-_=+?" for c in p1))
        self.assertFalse(any(c in "!@#$%&*-_=+?" for c in p2))

    def test_keyring_vault_and_master_switch(self):
        kr = FakeKeyring(enabled=True)
        store = PasswordStore(self.dir, keyring=kr)
        self.addCleanup(store.close)
        self.assertFalse(store.exists)
        self.assertFalse(store.locked)
        self.assertTrue(store.unlock_keyring())
        self.assertTrue(store.exists)
        self.assertEqual(store.mode, "keyring")

        saved = store.save_credential("https://github.com/login", "alice", "S3nh@Forte!")
        store.add_never("https://banco.example/entrar")
        self.assertTrue(store.matches_exact("https://github.com", "alice", "S3nh@Forte!"))
        self.assertTrue(store.is_never("https://banco.example"))

        # Vault file must be 0600 and leak zero plaintext metadata or secrets on disk.
        mode = stat.S_IMODE(store.path.stat().st_mode)
        self.assertEqual(mode, 0o600)
        raw = store.path.read_text(encoding="utf-8")
        for secret in ("github.com", "alice", "S3nh@Forte!", "banco.example"):
            self.assertNotIn(secret, raw)

        # Reopen in a fresh store using the same keyring.
        store.close()
        self.assertFalse(store.unlocked)
        store2 = PasswordStore(self.dir, keyring=kr)
        self.addCleanup(store2.close)
        self.assertTrue(store2.locked)
        self.assertEqual(store2.for_origin("https://github.com"), [])
        self.assertTrue(store2.unlock_keyring())
        entries = store2.for_origin("https://github.com/settings")
        self.assertEqual(len(entries), 1)
        self.assertEqual((entries[0]["username"], entries[0]["password"]), ("alice", "S3nh@Forte!"))
        self.assertEqual(store2.never_list(), ["https://banco.example"])

        # Switch from keyring to master password removes the old keyring key.
        with self.assertRaises(VaultError):
            store2.switch_to_master("curta")
        store2.switch_to_master("minha-senha-mestra-123")
        self.assertEqual(store2.mode, "scrypt")
        self.assertEqual(kr.keys, {})

        store2.lock()
        self.assertTrue(store2.locked)
        with self.assertRaises(VaultError):
            store2.unlock_master("senha-errada-123")
        store2.unlock_master("minha-senha-mestra-123")
        self.assertEqual(len(store2.all_entries()), 1)

        # Tampered AAD header (kdf/scrypt parameter) fails authentication.
        corrupted = json.loads(store2.path.read_text(encoding="utf-8"))
        corrupted["n"] = 16384
        store2.path.write_text(json.dumps(corrupted), encoding="utf-8")
        store2.lock()
        with self.assertRaises(VaultError):
            store2.unlock_master("minha-senha-mestra-123")

        # Out-of-bounds scrypt n is rejected before calling hashlib.scrypt.
        corrupted["n"] = 1 << 25
        store2.path.write_text(json.dumps(corrupted), encoding="utf-8")
        with self.assertRaises(VaultError):
            store2.unlock_master("minha-senha-mestra-123")

        # Fresh master-only vault can switch back to keyring when keyring becomes available.
        store3 = PasswordStore(self.dir / "master_only", keyring=kr)
        self.addCleanup(store3.close)
        store3.create_master("outra-mestra-segura")
        store3.save_credential("https://a.example", "bob", "pass1")
        self.assertTrue(store3.switch_to_keyring())
        self.assertEqual(store3.mode, "keyring")
        self.assertEqual(len(kr.keys), 1)
        store3.lock()
        self.assertTrue(store3.unlock_keyring())
        self.assertEqual(store3.for_origin("https://a.example")[0]["username"], "bob")
        self.assertTrue(store3.delete_credential(store3.for_origin("https://a.example")[0]["id"]))
        self.assertEqual(store3.all_entries(), [])
        self.assertEqual(saved["origin"], "https://github.com")

    def test_csv_clipboard_and_dialog(self):
        kr = FakeKeyring(enabled=True)
        store = PasswordStore(self.dir, keyring=kr)
        self.addCleanup(store.close)
        store.unlock_keyring()

        sample = (
            "name,url,username,password\n"
            "Site A,https://a.example/login,alice,pw1\n"
            "Local,file:///etc/passwd,root,bad\n"
            "Cred,https://u:p@b.example/,bob,bad\n"
            "Empty,https://c.example/,carol,\n"
            "Site A dup,https://a.example/,alice,pw1\n"
            "Site B,https://b.example:8443/app,bob,pw2\n"
        )
        parsed = parse_passwords_csv(sample)
        self.assertEqual(parsed, [
            ("https://a.example", "alice", "pw1"),
            ("https://b.example:8443", "bob", "pw2"),
        ])
        self.assertEqual(store.import_csv(sample), 2)
        self.assertEqual(store.import_csv(sample), 0)
        exported = export_passwords_csv(store.all_entries())
        self.assertEqual(parse_passwords_csv(exported), parsed)

        # Clipboard auto-clear clears secret after TTL, but preserves newer user copy.
        copy_secret("segredo-temporario", ttl_ms=40)
        self.assertEqual(QApplication.clipboard().text(), "segredo-temporario")
        QTest.qWait(80)
        self.assertEqual(QApplication.clipboard().text(), "")
        copy_secret("segredo-1", ttl_ms=40)
        QApplication.clipboard().setText("texto-do-usuario")
        QTest.qWait(80)
        self.assertEqual(QApplication.clipboard().text(), "texto-do-usuario")

        # Dialog search, copy, never-tab removal, and CSV export/import.
        store.add_never("https://nunca.example")
        dlg = PasswordDialog(store)
        self.addCleanup(dlg.close)
        dlg.present()
        self.app.processEvents()
        self.assertEqual(dlg.items.count(), 2)
        dlg.search.setText("bob")
        self.assertEqual(dlg.items.currentItem().text(), "b.example")
        dlg.copy_user_btn.click()
        self.assertEqual(QApplication.clipboard().text(), "bob")
        dlg.search.setText("")
        csv_file = self.dir / "export.csv"

        def accept_destructive():
            box = self.app.activeModalWidget()
            for btn in box.buttons():
                if box.buttonRole(btn) == QMessageBox.ButtonRole.DestructiveRole:
                    btn.click()
                    return
            box.reject()

        QTimer.singleShot(0, accept_destructive)
        with patch("passwords.QFileDialog.getSaveFileName", return_value=(str(csv_file), "")):
            dlg._export_csv()
        self.assertTrue(csv_file.is_file())
        self.assertEqual(stat.S_IMODE(csv_file.stat().st_mode), 0o600)
        dlg.tabs.setCurrentIndex(1)
        self.assertEqual(dlg.items.count(), 1)
        dlg.remove_btn.click()
        self.assertEqual(store.never_list(), [])
        dlg.hide()
        self.assertEqual(dlg.items.count(), 0)


if __name__ == "__main__":
    unittest.main()
