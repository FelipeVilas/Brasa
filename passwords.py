"""Gerenciador de senhas criptografado (AES-256-GCM + Secret Service / senha mestra)."""

import base64
import csv
import ctypes
import ctypes.util
from datetime import datetime
import hashlib
import io
import json
import os
from pathlib import Path
import secrets
import time
import uuid

from PySide6.QtCore import (
    QFile, QIODevice, QModelIndex, QObject, QPoint, QRect, QSaveFile, QSize,
    QStandardPaths, Qt, QTimer, QUrl, Signal, Slot,
)
from PySide6.QtGui import QKeySequence, QPalette, QShortcut, QStandardItem, QStandardItemModel
from PySide6.QtWebEngineCore import QWebEngineScript
from PySide6.QtWidgets import (
    QAbstractItemView, QApplication, QDialog, QFileDialog, QFormLayout, QFrame, QHBoxLayout,
    QLabel, QLineEdit, QListView, QListWidget, QListWidgetItem, QMessageBox, QPushButton,
    QStackedWidget, QStyle, QStyledItemDelegate, QTabBar, QVBoxLayout,
)

from design import button, icon

_MAX_IMPORT_BYTES = 5 * 1024 * 1024
_MAX_ENTRIES = 5000
_SCRYPT_N = 32768
_SCRYPT_R = 8
_SCRYPT_P = 1
_SCRYPT_MAXMEM = 64 * 1024 * 1024
_CLIPBOARD_TTL_MS = 30000

_EVP_CTRL_GCM_SET_IVLEN = 0x9
_EVP_CTRL_GCM_GET_TAG = 0x10
_EVP_CTRL_GCM_SET_TAG = 0x11

_AUTOFILL_KIND = Qt.ItemDataRole.UserRole + 1
_AUTOFILL_USER = Qt.ItemDataRole.UserRole + 2
_AUTOFILL_PASS = Qt.ItemDataRole.UserRole + 3
_AUTOFILL_SUB = Qt.ItemDataRole.UserRole + 4

_CRYPTO_LIB = None
_CLIPBOARD_TIMERS = []


class VaultError(Exception):
    """Erro de criptografia, integridade ou desbloqueio do cofre de senhas."""


def credential_origin(text: str) -> str:
    """Normaliza uma URL HTTP(S) para a origem exata scheme://host[:port]."""
    raw = (text or "").strip()
    if not raw:
        return ""
    url = QUrl(raw)
    if (not url.isValid() or url.scheme().lower() not in ("http", "https")
            or not url.host() or "@" in url.authority() or url.port() == 0):
        return ""
    scheme = url.scheme().lower()
    host = url.host().lower().rstrip(".")
    if not host:
        return ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    port = url.port()
    default_port = 443 if scheme == "https" else 80
    netloc = f"{host}:{port}" if (port > 0 and port != default_port) else host
    return f"{scheme}://{netloc}"


def is_secure_origin(origin: str) -> bool:
    """Permite preenchimento automático apenas em HTTPS e endereços loopback."""
    norm = credential_origin(origin)
    if not norm:
        return False
    if norm.startswith("https://"):
        return True
    host = QUrl(norm).host().lower().rstrip(".")
    return host in ("localhost", "127.0.0.1", "::1")


def generate_password(length: int = 20, symbols: bool = True) -> str:
    """Gera uma senha aleatória forte evitando caracteres visualmente ambíguos."""
    size = max(8, min(64, int(length)))
    groups = [
        "abcdefghijkmnopqrstuvwxyz",
        "ABCDEFGHJKLMNPQRSTUVWXYZ",
        "23456789",
    ]
    if symbols:
        groups.append("!@#$%&*-_=+?")
    chars = [secrets.choice(g) for g in groups]
    alphabet = "".join(groups)
    chars.extend(secrets.choice(alphabet) for _ in range(size - len(chars)))
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def copy_secret(text: str, ttl_ms: int = _CLIPBOARD_TTL_MS):
    """Copia um segredo para a área de transferência e o limpa após ttl_ms."""
    clipboard = QApplication.clipboard()
    if not clipboard:
        return
    clipboard.setText(text)
    timer = QTimer(QApplication.instance())
    timer.setSingleShot(True)

    def clear_if_same():
        if timer in _CLIPBOARD_TIMERS:
            _CLIPBOARD_TIMERS.remove(timer)
        cb = QApplication.clipboard()
        if cb and cb.text() == text:
            cb.clear()
        timer.deleteLater()

    timer.timeout.connect(clear_if_same)
    _CLIPBOARD_TIMERS.append(timer)
    timer.start(ttl_ms)


def _crypto():
    global _CRYPTO_LIB
    if _CRYPTO_LIB is not None:
        return _CRYPTO_LIB
    lib_name = ctypes.util.find_library("crypto")
    lib = None
    for candidate in (lib_name, "libcrypto.so.3", "libcrypto.so.1.1"):
        if not candidate:
            continue
        try:
            lib = ctypes.CDLL(candidate)
            break
        except OSError:
            continue
    if lib is None or not hasattr(lib, "EVP_aes_256_gcm"):
        raise VaultError("Biblioteca OpenSSL libcrypto indisponível para criptografia AES-256-GCM.")
    c_vp, c_i, c_cp = ctypes.c_void_p, ctypes.c_int, ctypes.c_char_p
    c_ip = ctypes.POINTER(c_i)
    lib.EVP_CIPHER_CTX_new.restype = c_vp
    lib.EVP_CIPHER_CTX_free.argtypes = [c_vp]
    lib.EVP_aes_256_gcm.restype = c_vp
    lib.EVP_EncryptInit_ex.argtypes = [c_vp, c_vp, c_vp, c_cp, c_cp]
    lib.EVP_EncryptInit_ex.restype = c_i
    lib.EVP_EncryptUpdate.argtypes = [c_vp, c_cp, c_ip, c_cp, c_i]
    lib.EVP_EncryptUpdate.restype = c_i
    lib.EVP_EncryptFinal_ex.argtypes = [c_vp, c_cp, c_ip]
    lib.EVP_EncryptFinal_ex.restype = c_i
    lib.EVP_DecryptInit_ex.argtypes = [c_vp, c_vp, c_vp, c_cp, c_cp]
    lib.EVP_DecryptInit_ex.restype = c_i
    lib.EVP_DecryptUpdate.argtypes = [c_vp, c_cp, c_ip, c_cp, c_i]
    lib.EVP_DecryptUpdate.restype = c_i
    lib.EVP_DecryptFinal_ex.argtypes = [c_vp, c_cp, c_ip]
    lib.EVP_DecryptFinal_ex.restype = c_i
    lib.EVP_CIPHER_CTX_ctrl.argtypes = [c_vp, c_i, c_i, c_vp]
    lib.EVP_CIPHER_CTX_ctrl.restype = c_i
    _CRYPTO_LIB = lib
    return lib


def aes_gcm_encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes = b"") -> tuple[bytes, bytes]:
    if len(key) != 32 or len(nonce) != 12:
        raise VaultError("Parâmetros inválidos para AES-256-GCM.")
    lib = _crypto()
    ctx = lib.EVP_CIPHER_CTX_new()
    if not ctx:
        raise VaultError("Falha ao iniciar contexto AES-256-GCM.")
    try:
        if (lib.EVP_EncryptInit_ex(ctx, lib.EVP_aes_256_gcm(), None, None, None) != 1
                or lib.EVP_CIPHER_CTX_ctrl(ctx, _EVP_CTRL_GCM_SET_IVLEN, len(nonce), None) != 1
                or lib.EVP_EncryptInit_ex(ctx, None, None, key, nonce) != 1):
            raise VaultError("Falha ao inicializar criptografia AES-256-GCM.")
        outlen = ctypes.c_int(0)
        if aad and lib.EVP_EncryptUpdate(ctx, None, ctypes.byref(outlen), aad, len(aad)) != 1:
            raise VaultError("Falha ao autenticar cabeçalho do cofre.")
        out = ctypes.create_string_buffer(len(plaintext) + 16)
        total = 0
        if plaintext:
            if lib.EVP_EncryptUpdate(ctx, out, ctypes.byref(outlen), plaintext, len(plaintext)) != 1:
                raise VaultError("Falha ao criptografar cofre.")
            total = outlen.value
        fin = ctypes.create_string_buffer(16)
        if lib.EVP_EncryptFinal_ex(ctx, fin, ctypes.byref(outlen)) != 1:
            raise VaultError("Falha ao finalizar criptografia.")
        tag = ctypes.create_string_buffer(16)
        if lib.EVP_CIPHER_CTX_ctrl(ctx, _EVP_CTRL_GCM_GET_TAG, 16, tag) != 1:
            raise VaultError("Falha ao obter tag de autenticação.")
        return out.raw[:total] + fin.raw[:outlen.value], tag.raw
    finally:
        lib.EVP_CIPHER_CTX_free(ctx)


def aes_gcm_decrypt(key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes, aad: bytes = b"") -> bytes:
    if len(key) != 32 or len(nonce) != 12 or len(tag) != 16:
        raise VaultError("Cofre inválido ou corrompido.")
    lib = _crypto()
    ctx = lib.EVP_CIPHER_CTX_new()
    if not ctx:
        raise VaultError("Falha ao iniciar contexto AES-256-GCM.")
    try:
        if (lib.EVP_DecryptInit_ex(ctx, lib.EVP_aes_256_gcm(), None, None, None) != 1
                or lib.EVP_CIPHER_CTX_ctrl(ctx, _EVP_CTRL_GCM_SET_IVLEN, len(nonce), None) != 1
                or lib.EVP_DecryptInit_ex(ctx, None, None, key, nonce) != 1):
            raise VaultError("Falha ao inicializar descriptografia.")
        outlen = ctypes.c_int(0)
        if aad and lib.EVP_DecryptUpdate(ctx, None, ctypes.byref(outlen), aad, len(aad)) != 1:
            raise VaultError("Falha ao verificar cabeçalho do cofre.")
        out = ctypes.create_string_buffer(len(ciphertext) + 16)
        total = 0
        if ciphertext:
            if lib.EVP_DecryptUpdate(ctx, out, ctypes.byref(outlen), ciphertext, len(ciphertext)) != 1:
                raise VaultError("Falha ao descriptografar cofre.")
            total = outlen.value
        tag_buf = ctypes.create_string_buffer(tag, 16)
        if lib.EVP_CIPHER_CTX_ctrl(ctx, _EVP_CTRL_GCM_SET_TAG, 16, tag_buf) != 1:
            raise VaultError("Falha ao validar tag de autenticação.")
        fin = ctypes.create_string_buffer(16)
        if lib.EVP_DecryptFinal_ex(ctx, fin, ctypes.byref(outlen)) != 1:
            raise VaultError("Senha mestra incorreta ou cofre corrompido.")
        return out.raw[:total] + fin.raw[:outlen.value]
    finally:
        lib.EVP_CIPHER_CTX_free(ctx)


class SecretServiceBackend:
    """Armazena apenas a chave mestra de 256 bits do cofre no Secret Service do Linux."""

    def __init__(self):
        self._secret = None
        self._schema = None

    def _load(self):
        if not os.environ.get("DBUS_SESSION_BUS_ADDRESS"):
            return None, None
        if self._secret is not None:
            return self._secret, self._schema
        try:
            import gi
            gi.require_version("Secret", "1")
            from gi.repository import Secret
            schema = Secret.Schema.new(
                "org.brasa.Browser.VaultKey",
                Secret.SchemaFlags.NONE,
                {
                    "application": Secret.SchemaAttributeType.STRING,
                    "profile": Secret.SchemaAttributeType.STRING,
                },
            )
            self._secret, self._schema = Secret, schema
            return Secret, schema
        except Exception:
            return None, None

    def available(self) -> bool:
        secret, _ = self._load()
        if not secret:
            return False
        try:
            svc = secret.Service.get_sync(secret.ServiceFlags.NONE, None)
            return svc is not None
        except Exception:
            return False

    def get(self, profile_id: str) -> bytes | None:
        secret, schema = self._load()
        if not secret:
            return None
        try:
            raw = secret.password_lookup_sync(
                schema, {"application": "Brasa", "profile": profile_id}, None
            )
            if not raw:
                return None
            key = base64.b64decode(raw.encode("ascii"))
            return key if len(key) == 32 else None
        except Exception:
            return None

    def set(self, profile_id: str, key: bytes) -> bool:
        secret, schema = self._load()
        if not secret or len(key) != 32:
            return False
        try:
            return bool(secret.password_store_sync(
                schema,
                {"application": "Brasa", "profile": profile_id},
                secret.COLLECTION_DEFAULT,
                "Chave do cofre de senhas do Brasa",
                base64.b64encode(key).decode("ascii"),
                None,
            ))
        except Exception:
            return False

    def delete(self, profile_id: str) -> bool:
        secret, schema = self._load()
        if not secret:
            return False
        try:
            return bool(secret.password_clear_sync(
                schema, {"application": "Brasa", "profile": profile_id}, None
            ))
        except Exception:
            return False


def _header_aad(meta: dict) -> bytes:
    fields = {k: meta[k] for k in ("v", "kdf", "salt", "n", "r", "p") if k in meta}
    return json.dumps(fields, sort_keys=True, separators=(",", ":")).encode("ascii")


def parse_passwords_csv(raw: str) -> list[tuple[str, str, str]]:
    """Extrai (origin, username, password) de um CSV compatível com Chrome/Firefox."""
    reader = csv.DictReader(io.StringIO(raw.lstrip("\ufeff")))
    if not reader.fieldnames:
        return []
    cols = {name.strip().lower(): name for name in reader.fieldnames if name}
    url_col = cols.get("url") or cols.get("origin") or cols.get("site")
    user_col = cols.get("username") or cols.get("user") or cols.get("login")
    pass_col = cols.get("password") or cols.get("pass") or cols.get("senha")
    if not url_col or not pass_col:
        return []
    items = []
    seen = set()
    for row in reader:
        if len(items) >= _MAX_ENTRIES:
            break
        origin = credential_origin(row.get(url_col) or "")
        password = (row.get(pass_col) or "")[:1024]
        username = (row.get(user_col) or "").strip()[:320] if user_col else ""
        if not origin or not password:
            continue
        key = (origin, username, password)
        if key in seen:
            continue
        seen.add(key)
        items.append(key)
    return items


def export_passwords_csv(entries: list[dict]) -> str:
    """Exporta credenciais no formato CSV padrão (name,url,username,password)."""
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(["name", "url", "username", "password"])
    for item in entries:
        origin = item.get("origin", "")
        host = QUrl(origin).host() or origin
        writer.writerow([host, origin, item.get("username", ""), item.get("password", "")])
    return buf.getvalue()


class PasswordStore(QObject):
    changed = Signal()
    lockChanged = Signal()

    def __init__(self, directory: Path, parent=None, keyring=None):
        super().__init__(parent)
        self.directory = Path(directory)
        self.path = self.directory / "senhas.vault"
        self.keyring = keyring if keyring is not None else SecretServiceBackend()
        self._profile_id = hashlib.sha256(str(self.directory.resolve()).encode("utf-8")).hexdigest()[:24]
        self._key: bytearray | None = None
        self._mode = ""
        self._salt = b""
        self._entries: list[dict] = []
        self._never: set[str] = set()
        self._by_origin: dict[str, list[dict]] = {}

    @property
    def exists(self) -> bool:
        return self.path.is_file()

    @property
    def unlocked(self) -> bool:
        return self._key is not None

    @property
    def locked(self) -> bool:
        return self.exists and self._key is None

    @property
    def mode(self) -> str:
        if self._mode:
            return self._mode
        if not self.exists:
            return ""
        try:
            meta = json.loads(self.path.read_text(encoding="utf-8"))
            kdf = meta.get("kdf", "")
            return kdf if kdf in ("keyring", "scrypt") else ""
        except (OSError, ValueError):
            return ""

    def _rebuild_index(self):
        idx: dict[str, list[dict]] = {}
        for item in self._entries:
            idx.setdefault(item["origin"], []).append(item)
        for lst in idx.values():
            lst.sort(key=lambda e: e.get("updated", 0), reverse=True)
        self._by_origin = idx

    def _read_file(self) -> dict:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise VaultError(f"Não foi possível ler o cofre de senhas.\n{exc}") from exc
        if not isinstance(data, dict) or data.get("v") != 1 or data.get("kdf") not in ("keyring", "scrypt"):
            raise VaultError("Formato inválido no cofre de senhas.")
        return data

    def _load_payload(self, plaintext: bytes):
        try:
            payload = json.loads(plaintext.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise VaultError("Conteúdo corrompido no cofre de senhas.") from exc
        if not isinstance(payload, dict):
            raise VaultError("Conteúdo inválido no cofre de senhas.")
        entries = []
        for raw in (payload.get("entries") or [])[:_MAX_ENTRIES]:
            if not isinstance(raw, dict):
                continue
            origin = credential_origin(raw.get("origin", ""))
            pwd = raw.get("password", "")
            user = raw.get("username", "")
            if not origin or not isinstance(pwd, str) or not pwd or not isinstance(user, str):
                continue
            eid = str(raw.get("id") or uuid.uuid4().hex)
            entries.append({
                "id": eid,
                "origin": origin,
                "username": user[:320],
                "password": pwd[:1024],
                "created": int(raw.get("created") or 0),
                "updated": int(raw.get("updated") or 0),
            })
        never = set()
        for orig in (payload.get("never") or [])[:_MAX_ENTRIES]:
            norm = credential_origin(orig) if isinstance(orig, str) else ""
            if norm:
                never.add(norm)
        self._entries = entries
        self._never = never
        self._rebuild_index()

    def _save(self):
        if self._key is None or self._mode not in ("keyring", "scrypt"):
            raise VaultError("O cofre está bloqueado.")
        self.directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        meta: dict = {"v": 1, "kdf": self._mode}
        if self._mode == "scrypt":
            meta["salt"] = base64.b64encode(self._salt).decode("ascii")
            meta["n"] = _SCRYPT_N
            meta["r"] = _SCRYPT_R
            meta["p"] = _SCRYPT_P
        nonce = secrets.token_bytes(12)
        payload = json.dumps(
            {"entries": self._entries, "never": sorted(self._never)},
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode("utf-8")
        ct, tag = aes_gcm_encrypt(bytes(self._key), nonce, payload, _header_aad(meta))
        meta["nonce"] = base64.b64encode(nonce).decode("ascii")
        meta["tag"] = base64.b64encode(tag).decode("ascii")
        meta["ct"] = base64.b64encode(ct).decode("ascii")
        raw = json.dumps(meta, ensure_ascii=False, indent=2).encode("utf-8")
        out = QSaveFile(str(self.path))
        if not out.open(QIODevice.OpenModeFlag.WriteOnly) or out.write(raw) != len(raw) or not out.commit():
            raise OSError(out.errorString())
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass

    def unlock_keyring(self) -> bool:
        """Desbloqueia (ou cria) o cofre usando o Secret Service do Linux."""
        if self.unlocked:
            return True
        if not self.exists:
            if not self.keyring.available():
                return False
            key = secrets.token_bytes(32)
            if not self.keyring.set(self._profile_id, key):
                return False
            self._key = bytearray(key)
            self._mode = "keyring"
            self._salt = b""
            self._entries = []
            self._never = set()
            self._by_origin = {}
            self._save()
            self.lockChanged.emit()
            return True
        meta = self._read_file()
        if meta["kdf"] != "keyring":
            return False
        key = self.keyring.get(self._profile_id)
        if not key:
            raise VaultError("Chave do cofre não encontrada no chaveiro do sistema (Secret Service).")
        try:
            nonce = base64.b64decode(meta["nonce"])
            tag = base64.b64decode(meta["tag"])
            ct = base64.b64decode(meta["ct"])
        except (KeyError, ValueError) as exc:
            raise VaultError("Metadados corrompidos no cofre de senhas.") from exc
        plaintext = aes_gcm_decrypt(key, nonce, ct, tag, _header_aad(meta))
        self._load_payload(plaintext)
        self._key = bytearray(key)
        self._mode = "keyring"
        self._salt = b""
        self.lockChanged.emit()
        return True

    def create_master(self, password: str):
        """Cria um novo cofre protegido por senha mestra (scrypt + AES-256-GCM)."""
        if len(password) < 8:
            raise VaultError("A senha mestra deve ter pelo menos 8 caracteres.")
        salt = secrets.token_bytes(16)
        key = hashlib.scrypt(
            password.encode("utf-8"), salt=salt, n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P,
            maxmem=_SCRYPT_MAXMEM, dklen=32,
        )
        self._key = bytearray(key)
        self._mode = "scrypt"
        self._salt = salt
        self._entries = []
        self._never = set()
        self._by_origin = {}
        self._save()
        self.lockChanged.emit()

    def unlock_master(self, password: str):
        """Desbloqueia um cofre existente protegido por senha mestra."""
        meta = self._read_file()
        if meta["kdf"] != "scrypt":
            raise VaultError("Este cofre usa o chaveiro do sistema, não senha mestra.")
        try:
            salt = base64.b64decode(meta["salt"])
            n = int(meta["n"])
            r = int(meta["r"])
            p = int(meta["p"])
            nonce = base64.b64decode(meta["nonce"])
            tag = base64.b64decode(meta["tag"])
            ct = base64.b64decode(meta["ct"])
        except (KeyError, TypeError, ValueError) as exc:
            raise VaultError("Parâmetros inválidos no cofre de senhas.") from exc
        if (len(salt) < 8 or not (1024 <= n <= 1 << 20) or (n & (n - 1)) != 0
                or not (1 <= r <= 32) or not (1 <= p <= 8) or 128 * n * r > _SCRYPT_MAXMEM * 2):
            raise VaultError("Parâmetros de derivação inválidos no cofre.")
        key = hashlib.scrypt(
            password.encode("utf-8"), salt=salt, n=n, r=r, p=p,
            maxmem=max(_SCRYPT_MAXMEM, 128 * n * r + 1024 * 1024), dklen=32,
        )
        plaintext = aes_gcm_decrypt(key, nonce, ct, tag, _header_aad(meta))
        self._load_payload(plaintext)
        self._key = bytearray(key)
        self._mode = "scrypt"
        self._salt = salt
        self.lockChanged.emit()

    def switch_to_master(self, password: str):
        """Troca a proteção do cofre aberto para senha mestra (ou altera a senha mestra)."""
        if len(password) < 8:
            raise VaultError("A senha mestra deve ter pelo menos 8 caracteres.")
        if not self.unlocked:
            if not self.exists:
                self.create_master(password)
                return
            raise VaultError("Desbloqueie o cofre antes de alterar a proteção.")
        old_mode = self._mode
        salt = secrets.token_bytes(16)
        key = hashlib.scrypt(
            password.encode("utf-8"), salt=salt, n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P,
            maxmem=_SCRYPT_MAXMEM, dklen=32,
        )
        self._wipe_key()
        self._key = bytearray(key)
        self._mode = "scrypt"
        self._salt = salt
        self._save()
        if old_mode == "keyring":
            self.keyring.delete(self._profile_id)
        self.lockChanged.emit()

    def switch_to_keyring(self) -> bool:
        """Migra um cofre desbloqueado para o chaveiro do sistema (Secret Service)."""
        if not self.unlocked:
            return False
        if not self.keyring.available():
            return False
        key = secrets.token_bytes(32)
        if not self.keyring.set(self._profile_id, key):
            return False
        self._wipe_key()
        self._key = bytearray(key)
        self._mode = "keyring"
        self._salt = b""
        self._save()
        self.lockChanged.emit()
        return True

    def _wipe_key(self):
        if self._key is not None:
            for i in range(len(self._key)):
                self._key[i] = 0
            self._key = None

    def lock(self):
        was_open = self.unlocked
        self._wipe_key()
        self._entries.clear()
        self._never.clear()
        self._by_origin.clear()
        if was_open:
            self.lockChanged.emit()

    def close(self):
        self.lock()

    def for_origin(self, origin: str) -> list[dict]:
        if not self.unlocked:
            return []
        norm = credential_origin(origin)
        return [dict(item) for item in self._by_origin.get(norm, ())]

    def has_username(self, origin: str, username: str) -> dict | None:
        norm = credential_origin(origin)
        target = username.strip()
        for item in self._by_origin.get(norm, ()):
            if item["username"] == target:
                return dict(item)
        return None

    def matches_exact(self, origin: str, username: str, password: str) -> bool:
        existing = self.has_username(origin, username)
        return existing is not None and existing["password"] == password

    def is_never(self, origin: str) -> bool:
        return self.unlocked and credential_origin(origin) in self._never

    def add_never(self, origin: str):
        if not self.unlocked:
            return
        norm = credential_origin(origin)
        if not norm or norm in self._never:
            return
        self._never.add(norm)
        self._save()
        self.changed.emit()

    def remove_never(self, origin: str):
        if not self.unlocked:
            return
        norm = credential_origin(origin)
        if norm in self._never:
            self._never.discard(norm)
            self._save()
            self.changed.emit()

    def never_list(self) -> list[str]:
        return sorted(self._never) if self.unlocked else []

    def all_entries(self) -> list[dict]:
        if not self.unlocked:
            return []
        return [dict(item) for item in sorted(
            self._entries, key=lambda e: (e["origin"], e["username"].casefold())
        )]

    def save_credential(self, origin: str, username: str, password: str, entry_id: str = "") -> dict:
        if not self.unlocked:
            raise VaultError("O cofre está bloqueado.")
        norm = credential_origin(origin)
        if not norm:
            raise ValueError("Informe um endereço HTTP(S) válido.")
        user = (username or "").strip()[:320]
        pwd = (password or "")[:1024]
        if not pwd:
            raise ValueError("A senha não pode estar vazia.")
        now = int(time.time())
        target = None
        if entry_id:
            target = next((e for e in self._entries if e["id"] == entry_id), None)
        if target is None:
            target = next((e for e in self._entries if e["origin"] == norm and e["username"] == user), None)
        if target is not None:
            target["origin"] = norm
            target["username"] = user
            target["password"] = pwd
            target["updated"] = now
            entry = target
        else:
            if len(self._entries) >= _MAX_ENTRIES:
                raise VaultError(f"Limite de {_MAX_ENTRIES} senhas atingido.")
            entry = {
                "id": uuid.uuid4().hex,
                "origin": norm,
                "username": user,
                "password": pwd,
                "created": now,
                "updated": now,
            }
            self._entries.append(entry)
        self._never.discard(norm)
        self._rebuild_index()
        self._save()
        self.changed.emit()
        return dict(entry)

    def delete_credential(self, entry_id: str) -> bool:
        if not self.unlocked:
            return False
        before = len(self._entries)
        self._entries = [e for e in self._entries if e["id"] != entry_id]
        if len(self._entries) == before:
            return False
        self._rebuild_index()
        self._save()
        self.changed.emit()
        return True

    def import_csv(self, raw: str) -> int:
        if not self.unlocked:
            raise VaultError("O cofre está bloqueado.")
        parsed = parse_passwords_csv(raw)
        existing = {(e["origin"], e["username"], e["password"]) for e in self._entries}
        now = int(time.time())
        added = 0
        for origin, user, pwd in parsed:
            if len(self._entries) >= _MAX_ENTRIES:
                break
            if (origin, user, pwd) in existing:
                continue
            match = next((e for e in self._entries if e["origin"] == origin and e["username"] == user), None)
            if match is not None:
                match["password"] = pwd
                match["updated"] = now
            else:
                self._entries.append({
                    "id": uuid.uuid4().hex,
                    "origin": origin,
                    "username": user,
                    "password": pwd,
                    "created": now,
                    "updated": now,
                })
            existing.add((origin, user, pwd))
            added += 1
        if added:
            self._rebuild_index()
            self._save()
            self.changed.emit()
        return added

    def export_csv(self) -> str:
        if not self.unlocked:
            raise VaultError("O cofre está bloqueado.")
        return export_passwords_csv(self.all_entries())

    def export_sync_state(self) -> dict:
        if not self.unlocked:
            raise VaultError("O cofre está bloqueado.")
        return {
            "entries": [dict(e) for e in self._entries],
            "never": sorted(self._never),
        }

    def apply_sync_state(self, entries: list[dict], never: list[str]) -> bool:
        if not self.unlocked:
            raise VaultError("O cofre está bloqueado.")
        clean_entries = []
        seen_ids = set()
        for raw in (entries or [])[:_MAX_ENTRIES]:
            if not isinstance(raw, dict):
                continue
            origin = credential_origin(raw.get("origin", ""))
            pwd = raw.get("password", "")
            user = raw.get("username", "")
            if not origin or not isinstance(pwd, str) or not pwd or not isinstance(user, str):
                continue
            eid = str(raw.get("id") or uuid.uuid4().hex)
            if eid in seen_ids:
                continue
            seen_ids.add(eid)
            clean_entries.append({
                "id": eid,
                "origin": origin,
                "username": user.strip()[:320],
                "password": pwd[:1024],
                "created": int(raw.get("created") or 0),
                "updated": int(raw.get("updated") or 0),
            })
        clean_never = {
            norm for orig in (never or [])[:_MAX_ENTRIES]
            if isinstance(orig, str) and (norm := credential_origin(orig))
        }
        cur_sig = (
            sorted((e["id"], e["origin"], e["username"], e["password"], e["updated"]) for e in self._entries),
            sorted(self._never),
        )
        new_sig = (
            sorted((e["id"], e["origin"], e["username"], e["password"], e["updated"]) for e in clean_entries),
            sorted(clean_never),
        )
        if cur_sig == new_sig:
            return False
        self._entries = clean_entries
        self._never = clean_never
        self._rebuild_index()
        self._save()
        self.changed.emit()
        return True


# --- Script de captura e preenchimento isolado em ApplicationWorld ---

_PASSWORD_JS_BODY = r"""
(() => {
    if (location.protocol !== "http:" && location.protocol !== "https:") return;
    let bridge = null;
    let connecting = false;
    const queue = [];
    let lastSent = "";
    let lastSentAt = 0;

    const visible = (el) => !!(
        el && !el.disabled && !el.readOnly
        && (el.offsetParent !== null || el.getClientRects().length > 0)
    );
    const badName = /(otp|totp|2fa|token|captcha|csrf|search|pesquis|busca)/i;
    const userHint = /(user|login|email|e-mail|conta|account|ident|cpf|nick)/i;

    const isUserCandidate = (el) => {
        if (!el || el.tagName !== "INPUT" || !visible(el)) return false;
        const type = (el.type || "text").toLowerCase();
        if (!["text", "email", "tel", "username"].includes(type)) return false;
        const ac = (el.getAttribute("autocomplete") || "").toLowerCase();
        if (ac.includes("one-time-code")) return false;
        const hint = `${el.name || ""} ${el.id || ""} ${el.placeholder || ""}`;
        if (badName.test(hint) && !ac.includes("username") && type !== "email") return false;
        return true;
    };

    const findUsername = (pwd) => {
        const scope = (pwd && pwd.form) ? pwd.form : document;
        const inputs = Array.from(scope.querySelectorAll("input"));
        const limit = pwd ? inputs.indexOf(pwd) : inputs.length;
        const before = (limit >= 0 ? inputs.slice(0, limit) : inputs).filter(isUserCandidate);
        for (let i = before.length - 1; i >= 0; i--) {
            const ac = (before[i].getAttribute("autocomplete") || "").toLowerCase();
            if (ac.includes("username") || ac.includes("email") || before[i].type === "email") return before[i];
        }
        for (let i = before.length - 1; i >= 0; i--) {
            const hint = `${before[i].name || ""} ${before[i].id || ""} ${before[i].placeholder || ""}`;
            if (userHint.test(hint)) return before[i];
        }
        return before.length ? before[before.length - 1] : null;
    };

    const visiblePasswords = (root) => Array.from(
        (root || document).querySelectorAll('input[type="password"]')
    ).filter(visible);

    const ensureBridge = (fn) => {
        if (bridge) { fn(bridge); return; }
        queue.push(fn);
        if (connecting || typeof qt === "undefined" || !qt.webChannelTransport || typeof QWebChannel === "undefined") {
            return;
        }
        connecting = true;
        new QWebChannel(qt.webChannelTransport, (ch) => {
            bridge = ch.objects.brasaPasswords || null;
            connecting = false;
            const pending = queue.splice(0, queue.length);
            if (bridge) pending.forEach((cb) => cb(bridge));
        });
    };

    const reportSubmit = (root) => {
        const pwds = visiblePasswords(root);
        let pwd = null;
        for (let i = pwds.length - 1; i >= 0; i--) {
            if (pwds[i].value) { pwd = pwds[i]; break; }
        }
        if (!pwd || !pwd.value) return;
        const userEl = findUsername(pwd);
        const user = userEl ? (userEl.value || "").trim() : "";
        const pass = pwd.value;
        const key = `${location.origin}\0${user}\0${pass}`;
        const now = Date.now();
        if (key === lastSent && now - lastSentAt < 1500) return;
        lastSent = key;
        lastSentAt = now;
        ensureBridge((b) => b.credentialsSubmitted(location.origin, user, pass));
    };

    const setNative = (el, val) => {
        const proto = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value");
        if (proto && proto.set) proto.set.call(el, val);
        else el.value = val;
        el.dispatchEvent(new Event("input", { bubbles: true }));
        el.dispatchEvent(new Event("change", { bubbles: true }));
    };

    window.__brasaFill = (user, pass, generated) => {
        const active = window.__brasaActiveField && window.__brasaActiveField.isConnected
            ? window.__brasaActiveField : document.activeElement;
        const scope = (active && active.form) ? active.form : document;
        const pwds = visiblePasswords(scope);
        const activePwd = (active && active.tagName === "INPUT" && active.type === "password" && visible(active))
            ? active : (pwds[0] || visiblePasswords(document)[0] || null);
        if (generated) {
            if (!activePwd) return false;
            setNative(activePwd, pass);
            if (pwds.length === 2 && pwds.includes(activePwd)) {
                const other = pwds[0] === activePwd ? pwds[1] : pwds[0];
                if (!other.value) setNative(other, pass);
            }
            return true;
        }
        let filled = false;
        if (activePwd) {
            const userEl = (active && active !== activePwd && isUserCandidate(active))
                ? active : findUsername(activePwd);
            if (userEl && user) { setNative(userEl, user); filled = true; }
            if (pass) { setNative(activePwd, pass); filled = true; }
            return filled;
        }
        if (active && isUserCandidate(active) && user) {
            setNative(active, user);
            return true;
        }
        return false;
    };

    const notifyFocus = (el) => {
        if (!el || el.tagName !== "INPUT" || !visible(el)) return;
        const type = (el.type || "text").toLowerCase();
        if (type === "password") {
            window.__brasaActiveField = el;
            const r = el.getBoundingClientRect();
            ensureBridge((b) => b.fieldFocused(location.origin, "password", r.left, r.top, r.width, r.height));
            return;
        }
        if (!isUserCandidate(el)) return;
        const ac = (el.getAttribute("autocomplete") || "").toLowerCase();
        const hint = `${el.name || ""} ${el.id || ""} ${el.placeholder || ""}`;
        if (visiblePasswords(el.form || document).length > 0
                || type === "email" || ac.includes("username") || ac.includes("email") || userHint.test(hint)) {
            window.__brasaActiveField = el;
            const r = el.getBoundingClientRect();
            ensureBridge((b) => b.fieldFocused(location.origin, "username", r.left, r.top, r.width, r.height));
        }
    };

    if (visiblePasswords(document).length > 0) {
        ensureBridge((b) => b.formDetected(location.origin));
    }
    document.addEventListener("focusin", (e) => notifyFocus(e.target), true);
    document.addEventListener("mousedown", (e) => {
        if (bridge && e.target !== window.__brasaActiveField) bridge.dismissPopup();
    }, true);
    document.addEventListener("scroll", () => { if (bridge) bridge.dismissPopup(); }, true);
    document.addEventListener("keydown", (e) => {
        if (e.key === "Escape" && bridge) bridge.dismissPopup();
        if (e.key === "Enter" && e.target && e.target.tagName === "INPUT"
                && (e.target.type === "password" || visiblePasswords(e.target.form || document).length > 0)) {
            reportSubmit(e.target.form || document);
        }
    }, true);
    document.addEventListener("submit", (e) => reportSubmit(e.target), true);
    document.addEventListener("click", (e) => {
        if (e.target && e.target.tagName === "INPUT" && e.target === document.activeElement) {
            notifyFocus(e.target);
        }
        const btn = e.target && e.target.closest
            && e.target.closest('button, input[type="submit"], input[type="button"], [role="button"]');
        if (btn && visiblePasswords(btn.form || document).length > 0) {
            reportSubmit(btn.form || document);
        }
    }, true);
})();
"""

_QWC_SOURCE = None


def password_script() -> QWebEngineScript:
    global _QWC_SOURCE
    if _QWC_SOURCE is None:
        src = QFile(":/qtwebchannel/qwebchannel.js")
        if src.open(QIODevice.OpenModeFlag.ReadOnly):
            _QWC_SOURCE = bytes(src.readAll()).decode("utf-8")
            src.close()
        else:
            _QWC_SOURCE = ""
    script = QWebEngineScript()
    script.setName("brasa-passwords")
    script.setSourceCode(_QWC_SOURCE + "\n" + _PASSWORD_JS_BODY)
    script.setInjectionPoint(QWebEngineScript.InjectionPoint.DocumentReady)
    script.setWorldId(QWebEngineScript.ScriptWorldId.ApplicationWorld)
    script.setRunsOnSubFrames(False)
    return script


def fill_credentials_js(username: str, password: str, generated: bool = False) -> str:
    return (
        f"typeof window.__brasaFill === 'function' && "
        f"window.__brasaFill({json.dumps(username)}, {json.dumps(password)}, {json.dumps(bool(generated))})"
    )


class PasswordBridge(QObject):
    """Ponte QWebChannel restrita ao ApplicationWorld para uma aba normal."""

    formDetectedSignal = Signal(str)
    fieldFocusedSignal = Signal(str, str, float, float, float, float)
    dismissPopupSignal = Signal()
    credentialsSubmittedSignal = Signal(str, str, str)

    @Slot(str)
    def formDetected(self, origin: str):
        self.formDetectedSignal.emit(origin)

    @Slot(str, str, float, float, float, float)
    def fieldFocused(self, origin: str, kind: str, x: float, y: float, w: float, h: float):
        self.fieldFocusedSignal.emit(origin, kind, x, y, w, h)

    @Slot()
    def dismissPopup(self):
        self.dismissPopupSignal.emit()

    @Slot(str, str, str)
    def credentialsSubmitted(self, origin: str, username: str, password: str):
        self.credentialsSubmittedSignal.emit(origin, username, password)


# --- Componentes de interface (overlay Wayland-nativo, barra de salvar e gerenciador) ---

class _AutofillDelegate(QStyledItemDelegate):
    def sizeHint(self, option, index):
        return QSize(0, option.fontMetrics.height() * 2 + 14)

    def paint(self, painter, option, index):
        title = index.data() or ""
        sub = index.data(_AUTOFILL_SUB) or ""
        kind = index.data(_AUTOFILL_KIND) or ""
        painter.save()
        selected = option.state & QStyle.StateFlag.State_Selected
        hover = option.state & QStyle.StateFlag.State_MouseOver
        accent = option.palette.color(QPalette.ColorRole.Highlight)
        if selected or hover:
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(accent)
            painter.setOpacity(0.18 if selected else 0.08)
            painter.drawRoundedRect(option.rect.adjusted(4, 2, -4, -2), 6, 6)
            painter.setOpacity(1.0)
        box = option.rect.adjusted(10, 4, -10, -4)
        glyph = "key" if kind == "cred" else ("lock" if kind == "unlock" else "tune")
        icon(glyph, accent.name() if kind == "cred" else "#c9c9d5").paint(
            painter, QRect(box.left(), box.top() + (box.height() - 16) // 2, 16, 16)
        )
        text_box = box.adjusted(24, 0, 0, 0)
        half = text_box.height() // 2
        font = option.font
        font.setBold(True)
        painter.setFont(font)
        painter.setPen(accent if selected else option.palette.color(QPalette.ColorRole.Text))
        top = QRect(text_box.left(), text_box.top(), text_box.width(), half)
        painter.drawText(
            top, Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft,
            painter.fontMetrics().elidedText(title, Qt.TextElideMode.ElideRight, top.width()),
        )
        font.setBold(False)
        painter.setFont(font)
        bottom = QRect(text_box.left(), text_box.top() + half, text_box.width(), text_box.height() - half)
        painter.setPen(option.palette.color(QPalette.ColorRole.Text))
        painter.setOpacity(0.72)
        painter.drawText(
            bottom, Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft,
            painter.fontMetrics().elidedText(sub, Qt.TextElideMode.ElideRight, bottom.width()),
        )
        painter.restore()


class AutofillPopup(QListView):
    """Overlay interno Wayland-nativo para preenchimento de senhas."""

    fillRequested = Signal(str, str)
    generateRequested = Signal()
    unlockRequested = Signal()

    def __init__(self, parent):
        super().__init__(parent)
        self.setObjectName("autofillPopup")
        self.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.setUniformItemSizes(True)
        self.setMouseTracking(True)
        self.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.setItemDelegate(_AutofillDelegate(self))
        self.setStyleSheet(
            "QListView#autofillPopup { background:#202029; border:1px solid #434351;"
            "border-radius:10px; padding:4px; }"
        )
        self._model = QStandardItemModel(self)
        self.setModel(self._model)
        self.clicked.connect(self._pick)
        self.hide()

    def present(self, entries: list[dict], locked: bool, allow_generate: bool,
                anchor_widget, root, rect: tuple[float, float, float, float]):
        self._model.clear()
        if locked:
            item = QStandardItem("Desbloquear cofre de senhas…")
            item.setData("unlock", _AUTOFILL_KIND)
            item.setData("Clique para liberar preenchimento", _AUTOFILL_SUB)
            self._model.appendRow(item)
        else:
            for cred in entries[:6]:
                label = cred["username"] or "(sem usuário)"
                host = QUrl(cred["origin"]).host() or cred["origin"]
                item = QStandardItem(label)
                item.setData("cred", _AUTOFILL_KIND)
                item.setData(cred["username"], _AUTOFILL_USER)
                item.setData(cred["password"], _AUTOFILL_PASS)
                item.setData(f"••••••••  ·  {host}", _AUTOFILL_SUB)
                self._model.appendRow(item)
        if allow_generate:
            item = QStandardItem("Gerar e preencher senha forte")
            item.setData("generate", _AUTOFILL_KIND)
            item.setData("20 caracteres aleatórios seguros", _AUTOFILL_SUB)
            self._model.appendRow(item)
        count = self._model.rowCount()
        if not count:
            self.hide()
            return
        self.setCurrentIndex(QModelIndex())
        row_h = self.sizeHintForRow(0)
        if row_h <= 0:
            row_h = self.fontMetrics().height() * 2 + 14
        frame = self.frameWidth() * 2 + 8
        height = min(row_h * count + frame, max(row_h + frame, root.height() - 24))
        x, y, w, h = rect
        width = max(260, min(360, int(w) if w >= 220 else 280))
        origin_pt = anchor_widget.mapTo(root, QPoint(int(x), int(y + h + 4)))
        px = max(8, min(origin_pt.x(), root.width() - width - 8))
        py = origin_pt.y()
        if py + height > root.height() - 8:
            above = anchor_widget.mapTo(root, QPoint(int(x), int(y))).y() - height - 4
            py = max(8, above)
        self.setGeometry(px, py, width, height)
        self.show()
        self.raise_()

    def _pick(self, index):
        kind = index.data(_AUTOFILL_KIND)
        user = index.data(_AUTOFILL_USER) or ""
        pwd = index.data(_AUTOFILL_PASS) or ""
        self.hide()
        if kind == "cred":
            self.fillRequested.emit(user, pwd)
        elif kind == "generate":
            self.generateRequested.emit()
        elif kind == "unlock":
            self.unlockRequested.emit()


class PasswordBar(QFrame):
    """Barra não bloqueante para salvar ou atualizar uma senha recém-enviada."""

    saveRequested = Signal(str, str, str)
    neverRequested = Signal(str)

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setObjectName("passwordBar")
        self.origin = ""
        layout = QHBoxLayout(self)
        layout.setContentsMargins(12, 6, 12, 6)
        layout.setSpacing(8)
        glyph = QLabel()
        glyph.setPixmap(icon("key").pixmap(17, 17))
        layout.addWidget(glyph)
        self.prompt = QLabel()
        self.prompt.setTextFormat(Qt.TextFormat.PlainText)
        layout.addWidget(self.prompt)
        self.warn = QLabel("HTTP sem criptografia")
        self.warn.setStyleSheet("color:#ff9e7d; font-size:12px;")
        self.warn.hide()
        layout.addWidget(self.warn)
        self.user_edit = QLineEdit()
        self.user_edit.setPlaceholderText("Usuário")
        self.user_edit.setFixedWidth(180)
        self.pass_edit = QLineEdit()
        self.pass_edit.setPlaceholderText("Senha")
        self.pass_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.pass_edit.setFixedWidth(160)
        self.toggle_btn = QPushButton("Mostrar")
        self.toggle_btn.setAutoDefault(False)
        self.toggle_btn.clicked.connect(self._toggle_echo)
        self.save_btn = QPushButton("Salvar")
        self.save_btn.setProperty("primary", True)
        self.save_btn.setAutoDefault(False)
        self.save_btn.clicked.connect(self._save)
        self.never_btn = QPushButton("Nunca")
        self.never_btn.setAutoDefault(False)
        self.never_btn.clicked.connect(self._never)
        self.close_btn = button("close", "Agora não (Esc)", self.dismiss, 26, 15)
        layout.addWidget(self.user_edit)
        layout.addWidget(self.pass_edit)
        layout.addWidget(self.toggle_btn)
        layout.addStretch(1)
        layout.addWidget(self.save_btn)
        layout.addWidget(self.never_btn)
        layout.addWidget(self.close_btn)
        self.hide()

    def offer(self, origin: str, username: str, password: str, updating: bool = False):
        self.origin = origin
        host = QUrl(origin).host() or origin
        verb = "Atualizar" if updating else "Salvar"
        self.prompt.setText(f"{verb} senha para {host}?")
        self.save_btn.setText(verb)
        self.warn.setVisible(not is_secure_origin(origin))
        self.user_edit.setText(username)
        self.pass_edit.setText(password)
        self.pass_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.toggle_btn.setText("Mostrar")
        self.show()

    def dismiss(self):
        self.origin = ""
        # setText("") clears both Undo and Redo stacks so credentials never linger.
        self.user_edit.setText("")
        self.pass_edit.setText("")
        self.pass_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.toggle_btn.setText("Mostrar")
        self.hide()

    def _toggle_echo(self):
        showing = self.pass_edit.echoMode() == QLineEdit.EchoMode.Normal
        self.pass_edit.setEchoMode(QLineEdit.EchoMode.Password if showing else QLineEdit.EchoMode.Normal)
        self.toggle_btn.setText("Mostrar" if showing else "Ocultar")

    def _save(self):
        origin, user, pwd = self.origin, self.user_edit.text().strip(), self.pass_edit.text()
        if not origin or not pwd:
            return
        self.dismiss()
        self.saveRequested.emit(origin, user, pwd)

    def _never(self):
        origin = self.origin
        self.dismiss()
        if origin:
            self.neverRequested.emit(origin)


class MasterPasswordDialog(QDialog):
    """Diálogo para criar, desbloquear ou alterar a senha mestra do cofre."""

    def __init__(self, parent, create: bool = False, title: str = "", message: str = ""):
        super().__init__(parent)
        self.create = create
        self.password = ""
        self.setMinimumWidth(400)
        self.setWindowTitle(title or ("Definir senha mestra" if create else "Desbloquear cofre de senhas"))
        layout = QVBoxLayout(self)
        layout.setContentsMargins(22, 18, 22, 18)
        layout.setSpacing(10)
        info = QLabel(message or (
            "Defina uma senha mestra (mínimo 8 caracteres) para criptografar suas senhas com AES-256-GCM."
            if create else "Digite a senha mestra para desbloquear o cofre de senhas do Brasa."
        ))
        info.setWordWrap(True)
        info.setStyleSheet("color:#bcbccc; font-size:12px;")
        layout.addWidget(info)
        form = QFormLayout()
        self.pwd = QLineEdit()
        self.pwd.setEchoMode(QLineEdit.EchoMode.Password)
        form.addRow("Senha mestra", self.pwd)
        self.confirm = None
        if create:
            self.confirm = QLineEdit()
            self.confirm.setEchoMode(QLineEdit.EchoMode.Password)
            form.addRow("Confirmar senha", self.confirm)
        layout.addLayout(form)
        row = QHBoxLayout()
        row.addStretch()
        cancel = QPushButton("Cancelar")
        cancel.setAutoDefault(False)
        cancel.clicked.connect(self.reject)
        ok = QPushButton("Salvar" if create else "Desbloquear")
        ok.setProperty("primary", True)
        ok.setDefault(True)
        ok.clicked.connect(self.accept)
        row.addWidget(cancel)
        row.addWidget(ok)
        layout.addLayout(row)
        self.pwd.setFocus()

    def _wipe(self):
        self.pwd.setText("")
        if self.confirm is not None:
            self.confirm.setText("")

    def reject(self):
        self._wipe()
        super().reject()

    def accept(self):
        value = self.pwd.text()
        if self.create:
            if len(value) < 8:
                QMessageBox.warning(self, "Senha mestra", "Use pelo menos 8 caracteres.")
                return
            if self.confirm is not None and value != self.confirm.text():
                QMessageBox.warning(self, "Senha mestra", "As senhas informadas não coincidem.")
                return
        elif not value:
            QMessageBox.warning(self, "Senha mestra", "Digite a senha mestra.")
            return
        self.password = value
        self._wipe()
        super().accept()


def ensure_vault_unlocked(store: PasswordStore, parent, create_if_missing: bool = True) -> bool:
    """Garante que o cofre esteja desbloqueado (via Secret Service ou senha mestra)."""
    if store.unlocked:
        return True
    if not store.exists:
        if not create_if_missing:
            return False
        if store.unlock_keyring():
            return True
        dlg = MasterPasswordDialog(
            parent, create=True,
            message="Chaveiro do sistema (Secret Service) indisponível neste ambiente. "
                    "Defina uma senha mestra (mínimo 8 caracteres) para proteger o cofre com AES-256-GCM.",
        )
        ok = dlg.exec() == QDialog.DialogCode.Accepted
        pwd = dlg.password
        dlg.password = ""
        dlg.deleteLater()
        if not ok:
            return False
        try:
            store.create_master(pwd)
            return True
        except (VaultError, OSError) as exc:
            QMessageBox.warning(parent, "Cofre de senhas", str(exc))
            return False
    if store.mode == "keyring":
        try:
            return store.unlock_keyring()
        except VaultError as exc:
            QMessageBox.warning(parent, "Cofre de senhas", str(exc))
            return False
    for _ in range(3):
        dlg = MasterPasswordDialog(parent, create=False)
        ok = dlg.exec() == QDialog.DialogCode.Accepted
        pwd = dlg.password
        dlg.password = ""
        dlg.deleteLater()
        if not ok:
            return False
        try:
            store.unlock_master(pwd)
            return True
        except VaultError as exc:
            QMessageBox.warning(parent, "Cofre de senhas", str(exc))
    return False


class CredentialEditorDialog(QDialog):
    """Diálogo para adicionar ou editar uma credencial salva."""

    def __init__(self, parent, entry: dict | None = None, default_origin: str = ""):
        super().__init__(parent)
        self.entry_id = entry["id"] if entry else ""
        self.result_data: tuple[str, str, str] | None = None
        self.setMinimumWidth(420)
        self.setWindowTitle("Editar senha" if entry else "Adicionar senha")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(22, 18, 22, 18)
        layout.setSpacing(10)
        form = QFormLayout()
        self.origin_edit = QLineEdit(entry["origin"] if entry else default_origin)
        self.origin_edit.setPlaceholderText("https://exemplo.com")
        self.user_edit = QLineEdit(entry["username"] if entry else "")
        self.user_edit.setPlaceholderText("usuario@exemplo.com")
        pwd_row = QHBoxLayout()
        pwd_row.setSpacing(6)
        self.pass_edit = QLineEdit(entry["password"] if entry else "")
        self.pass_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.show_btn = QPushButton("Mostrar")
        self.show_btn.setAutoDefault(False)
        self.show_btn.clicked.connect(self._toggle_echo)
        gen_btn = QPushButton("Gerar")
        gen_btn.setAutoDefault(False)
        gen_btn.clicked.connect(self._generate)
        pwd_row.addWidget(self.pass_edit, 1)
        pwd_row.addWidget(self.show_btn)
        pwd_row.addWidget(gen_btn)
        form.addRow("Site", self.origin_edit)
        form.addRow("Usuário", self.user_edit)
        form.addRow("Senha", pwd_row)
        layout.addLayout(form)
        buttons = QHBoxLayout()
        buttons.addStretch()
        cancel = QPushButton("Cancelar")
        cancel.setAutoDefault(False)
        cancel.clicked.connect(self.reject)
        save = QPushButton("Salvar")
        save.setProperty("primary", True)
        save.setDefault(True)
        save.clicked.connect(self.accept)
        buttons.addWidget(cancel)
        buttons.addWidget(save)
        layout.addLayout(buttons)

    def _toggle_echo(self):
        showing = self.pass_edit.echoMode() == QLineEdit.EchoMode.Normal
        self.pass_edit.setEchoMode(QLineEdit.EchoMode.Password if showing else QLineEdit.EchoMode.Normal)
        self.show_btn.setText("Mostrar" if showing else "Ocultar")

    def _generate(self):
        self.pass_edit.setText(generate_password())
        self.pass_edit.setEchoMode(QLineEdit.EchoMode.Normal)
        self.show_btn.setText("Ocultar")

    def _wipe(self):
        self.origin_edit.setText("")
        self.user_edit.setText("")
        self.pass_edit.setText("")

    def reject(self):
        self._wipe()
        super().reject()

    def accept(self):
        raw = self.origin_edit.text().strip()
        if raw and "://" not in raw:
            raw = "https://" + raw
        origin = credential_origin(raw)
        if not origin:
            QMessageBox.warning(self, "Site inválido", "Informe um endereço HTTP(S) válido, ex.: https://exemplo.com")
            return
        pwd = self.pass_edit.text()
        if not pwd:
            QMessageBox.warning(self, "Senha obrigatória", "Informe uma senha.")
            return
        self.result_data = (origin, self.user_edit.text().strip(), pwd)
        self._wipe()
        super().accept()


class _PasswordDelegate(QStyledItemDelegate):
    def sizeHint(self, option, index):
        return QSize(0, option.fontMetrics.height() * 2 + 22)

    def paint(self, painter, option, index):
        title = index.data() or ""
        payload = index.data(Qt.ItemDataRole.UserRole)
        subtitle, date = (payload[1], payload[2]) if isinstance(payload, tuple) and len(payload) >= 3 else ("", "")
        painter.save()
        selected = option.state & QStyle.StateFlag.State_Selected
        hover = option.state & QStyle.StateFlag.State_MouseOver
        accent = option.palette.color(QPalette.ColorRole.Highlight)
        if selected or hover:
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(accent)
            painter.setOpacity(0.14 if selected else 0.06)
            painter.drawRoundedRect(option.rect.adjusted(4, 2, -4, -2), 6, 6)
            painter.setOpacity(1.0)
        painter.setPen(accent if selected else option.palette.color(QPalette.ColorRole.Text))
        box = option.rect.adjusted(14, 0, -14, 0)
        box.setHeight(option.rect.height() // 2)
        font = option.font
        font.setBold(True)
        painter.setFont(font)
        painter.drawText(
            box, Qt.AlignmentFlag.AlignBottom,
            painter.fontMetrics().elidedText(title, Qt.TextElideMode.ElideRight, box.width()),
        )
        font.setBold(False)
        painter.setFont(font)
        box.translate(0, box.height() + 2)
        painter.setPen(option.palette.color(QPalette.ColorRole.Text))
        painter.setOpacity(0.78)
        painter.drawText(box, Qt.AlignmentFlag.AlignTop | Qt.AlignmentFlag.AlignRight, date)
        space = box.width() - painter.fontMetrics().horizontalAdvance(date) - 12
        painter.drawText(
            box, Qt.AlignmentFlag.AlignTop | Qt.AlignmentFlag.AlignLeft,
            painter.fontMetrics().elidedText(subtitle, Qt.TextElideMode.ElideRight, max(20, space)),
        )
        painter.restore()


class PasswordDialog(QDialog):
    """Gerenciador completo de senhas, sites bloqueados, gerador e CSV."""

    notice = Signal(str)

    def __init__(self, store: PasswordStore, parent=None):
        super().__init__(parent)
        self.store = store
        self.setWindowTitle("Gerenciador de senhas")
        self.resize(740, 520)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 18, 20, 18)
        layout.setSpacing(12)
        header = QHBoxLayout()
        title = QLabel("Senhas")
        font = title.font()
        font.setPointSize(15)
        font.setBold(True)
        title.setFont(font)
        header.addWidget(title)
        self.badge = QLabel()
        self.badge.setStyleSheet("color:#bcbccc; font-size:12px; padding-left:8px;")
        header.addWidget(self.badge, 1)
        self.tabs = QTabBar()
        self.tabs.setObjectName("libraryTabs")
        self.tabs.setDrawBase(False)
        self.tabs.addTab(icon("key"), "Salvas")
        self.tabs.addTab(icon("off"), "Nunca salvar")
        self.tabs.setExpanding(False)
        header.addWidget(self.tabs)
        layout.addLayout(header)
        top_actions = QHBoxLayout()
        self.search = QLineEdit()
        self.search.setPlaceholderText("Pesquisar por site ou usuário")
        self.search.setClearButtonEnabled(True)
        self.add_btn = QPushButton("Adicionar…")
        self.add_btn.setProperty("primary", True)
        self.add_btn.setAutoDefault(False)
        self.protect_btn = QPushButton("Proteção…")
        self.protect_btn.setAutoDefault(False)
        self.lock_btn = QPushButton("Bloquear")
        self.lock_btn.setAutoDefault(False)
        top_actions.addWidget(self.search, 1)
        top_actions.addWidget(self.add_btn)
        top_actions.addWidget(self.protect_btn)
        top_actions.addWidget(self.lock_btn)
        layout.addLayout(top_actions)

        self.items = QListWidget()
        self.items.setMouseTracking(True)
        self.items.setUniformItemSizes(True)
        self.items.setItemDelegate(_PasswordDelegate(self.items))
        self.items.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.empty = QLabel()
        self.empty.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.stack = QStackedWidget()
        self.stack.addWidget(self.items)
        self.stack.addWidget(self.empty)
        layout.addWidget(self.stack, 1)

        actions = QHBoxLayout()
        self.import_btn = QPushButton("Importar CSV…")
        self.export_btn = QPushButton("Exportar CSV…")
        self.copy_user_btn = QPushButton("Copiar usuário")
        self.copy_pass_btn = QPushButton("Copiar senha")
        self.edit_btn = QPushButton("Editar…")
        self.remove_btn = QPushButton("Remover")
        for btn in (self.import_btn, self.export_btn):
            btn.setAutoDefault(False)
            actions.addWidget(btn)
        actions.addStretch(1)
        for btn in (self.copy_user_btn, self.copy_pass_btn, self.edit_btn, self.remove_btn):
            btn.setAutoDefault(False)
            actions.addWidget(btn)
        layout.addLayout(actions)

        self.tabs.currentChanged.connect(self._refresh)
        self.search.textChanged.connect(self._filter)
        self.items.itemActivated.connect(self._edit_current)
        self.add_btn.clicked.connect(self._add)
        self.protect_btn.clicked.connect(self._change_protection)
        self.lock_btn.clicked.connect(self._lock)
        self.copy_user_btn.clicked.connect(self._copy_user)
        self.copy_pass_btn.clicked.connect(self._copy_pass)
        self.edit_btn.clicked.connect(self._edit_current)
        self.remove_btn.clicked.connect(self._remove)
        self.import_btn.clicked.connect(self._import_csv)
        self.export_btn.clicked.connect(self._export_csv)
        QShortcut(QKeySequence.StandardKey.Find, self, activated=self.search.setFocus)
        delete = QShortcut(QKeySequence.StandardKey.Delete, self.items, activated=self._remove)
        delete.setContext(Qt.ShortcutContext.WidgetShortcut)
        store.changed.connect(self._on_store_changed)
        store.lockChanged.connect(self._on_store_changed)

    @property
    def showing_never(self) -> bool:
        return self.tabs.currentIndex() == 1

    def present(self):
        if not ensure_vault_unlocked(self.store, self.parentWidget(), create_if_missing=True):
            return
        self.search.setText("")
        self.tabs.setCurrentIndex(0)
        self._refresh()
        self.show()
        self.raise_()
        self.activateWindow()
        self.search.setFocus()

    def hideEvent(self, event):
        super().hideEvent(event)
        if not event.spontaneous():
            self.items.clear()
            self.search.setText("")

    def _on_store_changed(self):
        if self.isVisible():
            if not self.store.unlocked:
                self.hide()
            else:
                self._refresh()

    def _refresh(self):
        self.items.clear()
        if not self.store.unlocked:
            self.badge.setText("Bloqueado")
            self.empty.setText("Cofre bloqueado.")
            self.stack.setCurrentWidget(self.empty)
            return
        mode = self.store.mode
        self.badge.setText(
            "Chaveiro do sistema (Secret Service)" if mode == "keyring" else "Protegido por senha mestra"
        )
        self.lock_btn.setVisible(mode == "scrypt")
        never_tab = self.showing_never
        if never_tab:
            for origin in self.store.never_list():
                item = QListWidgetItem(origin)
                item.setData(Qt.ItemDataRole.UserRole, (origin, "Nunca oferecer salvar senhas", ""))
                self.items.addItem(item)
        else:
            for entry in self.store.all_entries():
                stamp = datetime.fromtimestamp(entry["updated"]).strftime("%d/%m/%Y") if entry["updated"] else ""
                title = QUrl(entry["origin"]).host() or entry["origin"]
                subtitle = f"{entry['username'] or '(sem usuário)'}  ·  {entry['origin']}"
                item = QListWidgetItem(title)
                item.setData(Qt.ItemDataRole.UserRole, (entry, subtitle, stamp))
                self.items.addItem(item)
        for btn in (self.copy_user_btn, self.copy_pass_btn, self.edit_btn, self.import_btn, self.export_btn):
            btn.setVisible(not never_tab)
        self.export_btn.setEnabled(not never_tab and bool(self.items.count()))
        self._filter()

    def _filter(self):
        query = self.search.text().strip().casefold()
        first = None
        for i in range(self.items.count()):
            item = self.items.item(i)
            payload = item.data(Qt.ItemDataRole.UserRole)
            hay = f"{item.text()} {payload[1]}".casefold()
            match = not query or query in hay
            item.setHidden(not match)
            if match and first is None:
                first = item
        if not self.items.currentItem() or self.items.currentItem().isHidden():
            self.items.setCurrentItem(first)
        self.stack.setCurrentWidget(self.items if first else self.empty)
        has_sel = first is not None
        for btn in (self.copy_user_btn, self.copy_pass_btn, self.edit_btn, self.remove_btn):
            btn.setEnabled(has_sel)
        if query:
            self.empty.setText("Nenhuma entrada encontrada.")
        elif self.showing_never:
            self.empty.setText("Nenhum site na lista de exceções.")
        else:
            self.empty.setText("Nenhuma senha salva. Faça login em um site ou clique em Adicionar…")

    def _selected_entry(self) -> dict | None:
        item = self.items.currentItem()
        if not item or item.isHidden() or self.showing_never:
            return None
        return item.data(Qt.ItemDataRole.UserRole)[0]

    def _add(self):
        dlg = CredentialEditorDialog(self)
        if dlg.exec() == QDialog.DialogCode.Accepted and dlg.result_data:
            origin, user, pwd = dlg.result_data
            try:
                self.store.save_credential(origin, user, pwd)
                self.notice.emit("Senha salva no cofre.")
            except (VaultError, ValueError, OSError) as exc:
                QMessageBox.warning(self, "Salvar senha", str(exc))
        dlg.deleteLater()

    def _edit_current(self):
        entry = self._selected_entry()
        if not entry:
            return
        dlg = CredentialEditorDialog(self, entry=entry)
        if dlg.exec() == QDialog.DialogCode.Accepted and dlg.result_data:
            origin, user, pwd = dlg.result_data
            try:
                self.store.save_credential(origin, user, pwd, entry_id=entry["id"])
                self.notice.emit("Senha atualizada.")
            except (VaultError, ValueError, OSError) as exc:
                QMessageBox.warning(self, "Editar senha", str(exc))
        dlg.deleteLater()

    def _copy_user(self):
        entry = self._selected_entry()
        if entry:
            QApplication.clipboard().setText(entry["username"])
            self.notice.emit("Usuário copiado.")

    def _copy_pass(self):
        entry = self._selected_entry()
        if entry:
            copy_secret(entry["password"])
            self.notice.emit("Senha copiada (limpa em 30 s).")

    def _remove(self):
        item = self.items.currentItem()
        if not item or item.isHidden():
            return
        if self.showing_never:
            self.store.remove_never(item.data(Qt.ItemDataRole.UserRole)[0])
            return
        entry = item.data(Qt.ItemDataRole.UserRole)[0]
        prompt = QMessageBox(
            QMessageBox.Icon.Question, "Remover senha",
            f"Remover a senha salva de {entry['username'] or '(sem usuário)'} em {entry['origin']}?",
            parent=self,
        )
        confirm = prompt.addButton("Remover", QMessageBox.ButtonRole.DestructiveRole)
        cancel = prompt.addButton("Cancelar", QMessageBox.ButtonRole.RejectRole)
        prompt.setDefaultButton(cancel)
        prompt.exec()
        if prompt.clickedButton() is confirm:
            self.store.delete_credential(entry["id"])
        prompt.deleteLater()

    def _lock(self):
        self.store.lock()
        self.hide()
        self.notice.emit("Cofre de senhas bloqueado.")

    def _change_protection(self):
        if not self.store.unlocked:
            return
        box = QMessageBox(
            QMessageBox.Icon.Question, "Proteção do cofre",
            "Escolha como a chave AES-256-GCM do cofre de senhas será protegida:",
            parent=self,
        )
        master_label = "Alterar senha mestra…" if self.store.mode == "scrypt" else "Usar senha mestra…"
        master_btn = box.addButton(master_label, QMessageBox.ButtonRole.ActionRole)
        keyring_btn = None
        if self.store.mode != "keyring" and self.store.keyring.available():
            keyring_btn = box.addButton("Usar chaveiro do sistema", QMessageBox.ButtonRole.ActionRole)
        cancel = box.addButton("Cancelar", QMessageBox.ButtonRole.RejectRole)
        box.setDefaultButton(cancel)
        box.exec()
        clicked = box.clickedButton()
        box.deleteLater()
        if clicked is master_btn:
            dlg = MasterPasswordDialog(self, create=True, title=master_label.rstrip("…"))
            ok = dlg.exec() == QDialog.DialogCode.Accepted
            pwd = dlg.password
            dlg.password = ""
            dlg.deleteLater()
            if ok:
                try:
                    self.store.switch_to_master(pwd)
                    self.notice.emit("Cofre protegido por senha mestra.")
                except (VaultError, OSError) as exc:
                    QMessageBox.warning(self, "Proteção do cofre", str(exc))
        elif keyring_btn and clicked is keyring_btn:
            try:
                if self.store.switch_to_keyring():
                    self.notice.emit("Cofre migrado para o chaveiro do sistema.")
                else:
                    QMessageBox.warning(self, "Proteção do cofre", "Chaveiro do sistema indisponível.")
            except (VaultError, OSError) as exc:
                QMessageBox.warning(self, "Proteção do cofre", str(exc))

    def _import_csv(self):
        folder = (QStandardPaths.writableLocation(QStandardPaths.StandardLocation.DocumentsLocation)
                  or str(Path.home()))
        path, _ = QFileDialog.getOpenFileName(
            self, "Importar senhas (CSV)", folder, "Arquivos CSV (*.csv);;Todos os arquivos (*)"
        )
        if not path:
            return
        try:
            src = Path(path)
            if src.stat().st_size > _MAX_IMPORT_BYTES:
                QMessageBox.warning(self, "Importar senhas", "Arquivo muito grande (limite de 5 MB).")
                return
            raw = src.read_text(encoding="utf-8", errors="replace")
            added = self.store.import_csv(raw)
        except (OSError, VaultError) as exc:
            QMessageBox.warning(self, "Importar senhas", str(exc))
            return
        QMessageBox.information(
            self, "Importar senhas",
            f"{added} senha(s) importada(s)." if added else "Nenhuma senha válida nova encontrada.",
        )

    def _export_csv(self):
        if not self.store.all_entries():
            return
        warn = QMessageBox(
            QMessageBox.Icon.Warning, "Exportar senhas em texto claro",
            "O arquivo CSV exportado conterá todas as suas senhas SEM criptografia.\n"
            "Qualquer pessoa ou programa com acesso ao arquivo poderá lê-las. Continuar?",
            parent=self,
        )
        confirm = warn.addButton("Exportar CSV", QMessageBox.ButtonRole.DestructiveRole)
        cancel = warn.addButton("Cancelar", QMessageBox.ButtonRole.RejectRole)
        warn.setDefaultButton(cancel)
        warn.exec()
        accepted = warn.clickedButton() is confirm
        warn.deleteLater()
        if not accepted:
            return
        folder = (QStandardPaths.writableLocation(QStandardPaths.StandardLocation.DocumentsLocation)
                  or str(Path.home()))
        path, _ = QFileDialog.getSaveFileName(
            self, "Exportar senhas (CSV)", str(Path(folder) / "senhas-brasa.csv"),
            "Arquivos CSV (*.csv);;Todos os arquivos (*)",
        )
        if not path:
            return
        if not path.lower().endswith(".csv"):
            path += ".csv"
        data = self.store.export_csv().encode("utf-8")
        out = QSaveFile(path)
        if not out.open(QIODevice.OpenModeFlag.WriteOnly) or out.write(data) != len(data) or not out.commit():
            QMessageBox.warning(self, "Exportar senhas", f"Não foi possível salvar.\n{out.errorString()}")
            return
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
        self.notice.emit(f"Senhas exportadas para {Path(path).name}.")
