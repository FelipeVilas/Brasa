"""Sincronização em nuvem com criptografia ponta a ponta (AES-256-GCM + Pasta/WebDAV)."""

import base64
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
from threading import Event, Thread
import time
import uuid
import zlib

from PySide6.QtCore import QIODevice, QObject, QSaveFile, Qt, QTimer, QUrl, Signal
from PySide6.QtWidgets import (
    QCheckBox, QComboBox, QDialog, QFileDialog, QFormLayout, QHBoxLayout, QInputDialog,
    QLabel, QLineEdit, QMessageBox, QPushButton, QVBoxLayout, QWidget,
)
from shiboken6 import isValid

from adblock import normalize_host
from passwords import (
    VaultError, aes_gcm_decrypt, aes_gcm_encrypt, copy_secret, credential_origin,
)
from preferences import DEFAULTS, SYNCABLE_OPTION_KEYS, validate_options_dict

SYNC_MODES = ("Desativada", "Pasta sincronizada", "WebDAV / Nextcloud")
SYNC_FILENAME = "brasa-sync.enc"

_SCRYPT_N = 32768
_SCRYPT_R = 8
_SCRYPT_P = 1
_SCRYPT_MAXMEM = 64 * 1024 * 1024
_MAX_SYNC_BYTES = 16 * 1024 * 1024
_MAX_DECOMPRESSED_BYTES = 32 * 1024 * 1024
_TOMBSTONE_TTL_MS = 90 * 86400 * 1000
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]")


class SyncError(Exception):
    """Erro operacional, de rede ou de criptografia na sincronização."""


class SyncConflictError(SyncError):
    """Arquivo remoto foi modificado por outro dispositivo durante o envio."""


def generate_passphrase() -> str:
    """Gera uma frase de recuperação forte (~100 bits) sem caracteres ambíguos."""
    alphabet = "abcdefghjkmnpqrstuvwxyz23456789"
    groups = ["".join(secrets.choice(alphabet) for _ in range(4)) for _ in range(5)]
    return "brasa-" + "-".join(groups)


def validate_webdav_url(text: str) -> str:
    """Aceita apenas HTTPS remoto ou HTTP estritamente em loopback, sem credenciais na URL."""
    raw = (text or "").strip()
    if not raw or _CTRL_RE.search(raw):
        raise ValueError("Informe um endereço WebDAV válido.")
    url = QUrl(raw)
    scheme = url.scheme().lower()
    if (not url.isValid() or scheme not in ("http", "https")
            or not url.host() or "@" in url.authority() or url.port() == 0):
        raise ValueError("Endereço WebDAV inválido (não inclua usuário/senha na URL).")
    host = url.host().lower().rstrip(".")
    if scheme == "http" and host not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError("Servidores WebDAV remotos exigem HTTPS (HTTP só é permitido em localhost).")
    return url.toString(QUrl.ComponentFormattingOption.FullyEncoded).rstrip("/")


def _webdav_file_url(base_url: str) -> str:
    clean = validate_webdav_url(base_url)
    if clean.lower().endswith(".enc"):
        return clean
    return clean + "/" + SYNC_FILENAME


def _envelope_aad(meta: dict) -> bytes:
    fields = {k: meta[k] for k in ("app", "v", "kdf", "salt", "n", "r", "p") if k in meta}
    return json.dumps(fields, sort_keys=True, separators=(",", ":")).encode("ascii")


def encrypt_envelope(payload: dict, passphrase: str, salt: bytes | None = None) -> tuple[bytes, bytes]:
    """Compacta e criptografa o snapshot de sincronização em AES-256-GCM (E2EE)."""
    if not isinstance(passphrase, str) or len(passphrase) < 10:
        raise SyncError("A frase secreta de sincronização deve ter pelo menos 10 caracteres.")
    use_salt = salt if (salt and len(salt) >= 16) else secrets.token_bytes(16)
    key = hashlib.scrypt(
        passphrase.encode("utf-8"), salt=use_salt, n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P,
        maxmem=_SCRYPT_MAXMEM, dklen=32,
    )
    meta = {
        "app": "BrasaSync",
        "v": 1,
        "kdf": "scrypt",
        "salt": base64.b64encode(use_salt).decode("ascii"),
        "n": _SCRYPT_N,
        "r": _SCRYPT_R,
        "p": _SCRYPT_P,
    }
    raw_json = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    compressed = zlib.compress(raw_json, level=6)
    nonce = secrets.token_bytes(12)
    try:
        ct, tag = aes_gcm_encrypt(key, nonce, compressed, _envelope_aad(meta))
    except VaultError as exc:
        raise SyncError(str(exc)) from exc
    meta["nonce"] = base64.b64encode(nonce).decode("ascii")
    meta["tag"] = base64.b64encode(tag).decode("ascii")
    meta["ct"] = base64.b64encode(ct).decode("ascii")
    return json.dumps(meta, ensure_ascii=False, separators=(",", ":")).encode("utf-8"), use_salt


def decrypt_envelope(raw: bytes, passphrase: str) -> tuple[dict, bytes]:
    """Descriptografa e valida um envelope E2EE do Brasa Sync."""
    if len(raw) > _MAX_SYNC_BYTES:
        raise SyncError("Arquivo de sincronização excede o limite de 16 MiB.")
    try:
        meta = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise SyncError("Arquivo de sincronização inválido ou corrompido.") from exc
    if (not isinstance(meta, dict) or meta.get("app") != "BrasaSync"
            or meta.get("v") != 1 or meta.get("kdf") != "scrypt"):
        raise SyncError("Formato incompatível no arquivo de sincronização.")
    try:
        salt = base64.b64decode(meta["salt"])
        n = int(meta["n"])
        r = int(meta["r"])
        p = int(meta["p"])
        nonce = base64.b64decode(meta["nonce"])
        tag = base64.b64decode(meta["tag"])
        ct = base64.b64decode(meta["ct"])
    except (KeyError, TypeError, ValueError) as exc:
        raise SyncError("Metadados corrompidos no arquivo de sincronização.") from exc
    if (len(salt) < 8 or not (1024 <= n <= 1 << 20) or (n & (n - 1)) != 0
            or not (1 <= r <= 32) or not (1 <= p <= 8) or 128 * n * r > _SCRYPT_MAXMEM * 2):
        raise SyncError("Parâmetros de derivação inválidos no arquivo de sincronização.")
    key = hashlib.scrypt(
        passphrase.encode("utf-8"), salt=salt, n=n, r=r, p=p,
        maxmem=max(_SCRYPT_MAXMEM, 128 * n * r + 1024 * 1024), dklen=32,
    )
    try:
        compressed = aes_gcm_decrypt(key, nonce, ct, tag, _envelope_aad(meta))
    except VaultError:
        raise SyncError("Frase secreta incorreta ou arquivo remoto corrompido.") from None
    try:
        decomp = zlib.decompressobj()
        plain = decomp.decompress(compressed, _MAX_DECOMPRESSED_BYTES + 1)
        if len(plain) > _MAX_DECOMPRESSED_BYTES or not decomp.eof:
            raise SyncError("Conteúdo de sincronização excede o limite de segurança.")
        payload = json.loads(plain.decode("utf-8"))
    except SyncError:
        raise
    except (zlib.error, UnicodeDecodeError, ValueError) as exc:
        raise SyncError("Conteúdo corrompido após descriptografia.") from exc
    if not isinstance(payload, dict):
        raise SyncError("Estrutura de dados inválida na sincronização.")
    return payload, salt


# --- 3-way merge com tombstones ---

def _merge_map(
    base: dict,
    local: dict,
    remote: dict,
    base_tomb: dict,
    remote_tomb: dict,
    now_ms: int,
    allow_delete: bool = True,
    defaults: dict | None = None,
) -> tuple[dict, dict]:
    """Mescla mapas {chave: {val, ts}} detectando adições, edições e remoções locais."""
    local_tomb = {k: int(v) for k, v in (base_tomb or {}).items() if isinstance(v, (int, float))}
    is_first_sync = not base
    norm_local = {}
    for k, item in (local or {}).items():
        if not isinstance(item, dict) or "val" not in item:
            continue
        val = item["val"]
        prev = (base or {}).get(k)
        if prev is not None and prev.get("val") == val:
            ts = int(prev.get("ts") or item.get("ts") or 0)
        elif is_first_sync and defaults is not None and k in defaults and val == defaults[k]:
            # On initial join, untouched defaults yield to customized remote values.
            ts = 0
        else:
            ts = max(int(item.get("ts") or 0), now_ms)
        norm_local[k] = {"val": val, "ts": ts}

    if allow_delete:
        for k in (base or {}):
            if k not in norm_local:
                local_tomb[k] = max(local_tomb.get(k, 0), now_ms)

    merged_tomb = dict(local_tomb)
    for k, ts in (remote_tomb or {}).items():
        if isinstance(ts, (int, float)):
            merged_tomb[k] = max(merged_tomb.get(k, 0), int(ts))

    merged = {}
    all_keys = set(norm_local) | {k for k, v in (remote or {}).items() if isinstance(v, dict) and "val" in v}
    for k in all_keys:
        loc = norm_local.get(k)
        rem = (remote or {}).get(k)
        if rem is not None and not (isinstance(rem, dict) and "val" in rem):
            rem = None
        if loc is not None and rem is not None:
            l_ts = int(loc.get("ts") or 0)
            r_ts = int(rem.get("ts") or 0)
            cand = loc if l_ts >= r_ts else {"val": rem["val"], "ts": r_ts}
        elif loc is not None:
            cand = loc
        else:
            cand = {"val": rem["val"], "ts": int(rem.get("ts") or 0)}
        tomb_ts = merged_tomb.get(k, 0)
        if allow_delete and tomb_ts > cand["ts"]:
            continue
        merged[k] = cand
        if k in merged_tomb:
            merged_tomb.pop(k, None)

    cutoff = now_ms - _TOMBSTONE_TTL_MS
    pruned_tomb = {k: ts for k, ts in merged_tomb.items() if ts >= cutoff}
    return merged, pruned_tomb


def _dedupe_passwords(entries_map: dict, tomb: dict) -> dict:
    """Remove duplicatas de (origin, username) com IDs distintos mantendo a mais recente."""
    by_pair: dict[tuple[str, str], tuple[str, dict]] = {}
    for eid, item in entries_map.items():
        val = item.get("val")
        if not isinstance(val, dict):
            continue
        pair = (val.get("origin", ""), val.get("username", ""))
        prev = by_pair.get(pair)
        if prev is None or item["ts"] > prev[1]["ts"]:
            if prev is not None:
                tomb[prev[0]] = max(tomb.get(prev[0], 0), item["ts"])
            by_pair[pair] = (eid, item)
        else:
            tomb[eid] = max(tomb.get(eid, 0), prev[1]["ts"])
    return {eid: item for eid, item in by_pair.values()}


def merge_sync_state(
    baseline: dict,
    local: dict,
    remote: dict | None,
    categories: dict[str, bool],
    now_ms: int | None = None,
) -> dict:
    """Mescla estado local e remoto (3-way) preservando categorias desativadas no remoto."""
    now = int(time.time() * 1000) if now_ms is None else int(now_ms)
    base = baseline if isinstance(baseline, dict) else {}
    rem = remote if isinstance(remote, dict) else {}
    base_tombs = base.get("tombstones") if isinstance(base.get("tombstones"), dict) else {}
    rem_tombs = rem.get("tombstones") if isinstance(rem.get("tombstones"), dict) else {}

    out = {
        "v": 1,
        "updated_ms": now,
        "tombstones": {},
    }

    # 1. Bookmarks
    if categories.get("bookmarks"):
        m, t = _merge_map(
            base.get("bookmarks", {}), local.get("bookmarks", {}), rem.get("bookmarks", {}),
            base_tombs.get("bookmarks", {}), rem_tombs.get("bookmarks", {}), now,
        )
        out["bookmarks"] = m
        out["tombstones"]["bookmarks"] = t
    elif "bookmarks" in rem:
        out["bookmarks"] = rem["bookmarks"]
        if "bookmarks" in rem_tombs:
            out["tombstones"]["bookmarks"] = rem_tombs["bookmarks"]

    # 2. Preferences & shortcuts (per-key LWW, never deleted)
    if categories.get("prefs"):
        m, _ = _merge_map(
            base.get("prefs", {}), local.get("prefs", {}), rem.get("prefs", {}),
            {}, {}, now, allow_delete=False, defaults=DEFAULTS,
        )
        out["prefs"] = m
    elif "prefs" in rem:
        out["prefs"] = rem["prefs"]

    # 3. Per-site rules (zoom, never_translate, adblock allowlist & custom filters)
    if categories.get("rules"):
        for key in ("zoom", "never_translate", "adblock_allowlist"):
            m, t = _merge_map(
                base.get(key, {}), local.get(key, {}), rem.get(key, {}),
                base_tombs.get(key, {}), rem_tombs.get(key, {}), now,
            )
            out[key] = m
            out["tombstones"][key] = t
        m_custom, _ = _merge_map(
            base.get("adblock_custom", {}), local.get("adblock_custom", {}),
            rem.get("adblock_custom", {}), {}, {}, now, allow_delete=False,
            defaults={"rules": ""},
        )
        out["adblock_custom"] = m_custom
    else:
        for key in ("zoom", "never_translate", "adblock_allowlist", "adblock_custom"):
            if key in rem:
                out[key] = rem[key]
            if key in rem_tombs:
                out["tombstones"][key] = rem_tombs[key]

    # 4. Passwords (only when opted in AND vault unlocked in local snapshot)
    if categories.get("passwords") and "passwords" in local:
        loc_pw = local["passwords"]
        base_pw = base.get("passwords") if isinstance(base.get("passwords"), dict) else {}
        rem_pw = rem.get("passwords") if isinstance(rem.get("passwords"), dict) else {}
        ent_m, ent_t = _merge_map(
            base_pw.get("entries", {}), loc_pw.get("entries", {}), rem_pw.get("entries", {}),
            base_tombs.get("pw_entries", {}), rem_tombs.get("pw_entries", {}), now,
        )
        ent_m = _dedupe_passwords(ent_m, ent_t)
        nev_m, nev_t = _merge_map(
            base_pw.get("never", {}), loc_pw.get("never", {}), rem_pw.get("never", {}),
            base_tombs.get("pw_never", {}), rem_tombs.get("pw_never", {}), now,
        )
        out["passwords"] = {"entries": ent_m, "never": nev_m}
        out["tombstones"]["pw_entries"] = ent_t
        out["tombstones"]["pw_never"] = nev_t
    elif "passwords" in rem:
        out["passwords"] = rem["passwords"]
        for tk in ("pw_entries", "pw_never"):
            if tk in rem_tombs:
                out["tombstones"][tk] = rem_tombs[tk]

    return out


# --- Storage for sync secrets (Secret Service + in-memory fallback) ---

class SyncSecretBackend:
    """Guarda frase secreta e senha WebDAV no Secret Service do Linux (ou só na RAM)."""

    def __init__(self):
        self._secret = None
        self._schema = None

    def _load(self):
        if not os.environ.get("DBUS_SESSION_BUS_ADDRESS"):
            return None, None
        if self._secret is not None:
            return self._secret, self._schema
        try:
            import warnings
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                import gi
                gi.require_version("Secret", "1")
                from gi.repository import Secret
            schema = Secret.Schema.new(
                "org.brasa.Browser.SyncSecret",
                Secret.SchemaFlags.NONE,
                {
                    "application": Secret.SchemaAttributeType.STRING,
                    "profile": Secret.SchemaAttributeType.STRING,
                    "kind": Secret.SchemaAttributeType.STRING,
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
            return secret.Service.get_sync(secret.ServiceFlags.NONE, None) is not None
        except Exception:
            return False

    def get(self, profile_id: str, kind: str) -> str | None:
        secret, schema = self._load()
        if not secret:
            return None
        try:
            return secret.password_lookup_sync(
                schema, {"application": "Brasa", "profile": profile_id, "kind": kind}, None
            ) or None
        except Exception:
            return None

    def set(self, profile_id: str, kind: str, value: str) -> bool:
        secret, schema = self._load()
        if not secret or not value:
            return False
        label = (
            "Frase de sincronização do Brasa" if kind == "passphrase"
            else "Senha WebDAV da sincronização do Brasa"
        )
        try:
            return bool(secret.password_store_sync(
                schema,
                {"application": "Brasa", "profile": profile_id, "kind": kind},
                secret.COLLECTION_DEFAULT, label, value, None,
            ))
        except Exception:
            return False

    def delete(self, profile_id: str, kind: str) -> bool:
        secret, schema = self._load()
        if not secret:
            return False
        try:
            return bool(secret.password_clear_sync(
                schema, {"application": "Brasa", "profile": profile_id, "kind": kind}, None
            ))
        except Exception:
            return False


# --- Transports: Pasta sincronizada & WebDAV / Nextcloud ---

class FolderTransport:
    def __init__(self, folder: str | Path):
        self.folder = Path(folder)
        self.file = self.folder / SYNC_FILENAME

    def _etag(self) -> str:
        try:
            st = self.file.stat()
            return f"{st.st_mtime_ns}:{st.st_size}"
        except OSError:
            return ""

    def test(self) -> str:
        if not self.folder.is_absolute():
            raise SyncError("Escolha uma pasta com caminho absoluto.")
        try:
            self.folder.mkdir(parents=True, exist_ok=True)
            probe = self.folder / f".brasa-probe-{os.getpid()}.tmp"
            probe.write_bytes(b"ok")
            probe.unlink(missing_ok=True)
        except OSError as exc:
            raise SyncError(f"Sem permissão de escrita na pasta.\n{exc}") from exc
        return "Pasta pronta para sincronização."

    def fetch(self) -> tuple[bytes | None, str]:
        if not self.file.is_file():
            return None, ""
        try:
            if self.file.stat().st_size > _MAX_SYNC_BYTES:
                raise SyncError("Arquivo de sincronização excede 16 MiB.")
            etag = self._etag()
            return self.file.read_bytes(), etag
        except OSError as exc:
            raise SyncError(f"Não foi possível ler o arquivo de sincronização.\n{exc}") from exc

    def push(self, data: bytes, expected_etag: str = "") -> str:
        if expected_etag and self._etag() != expected_etag:
            raise SyncConflictError("O arquivo da pasta mudou durante a sincronização.")
        try:
            self.folder.mkdir(parents=True, exist_ok=True)
            tmp = self.folder / f".{SYNC_FILENAME}.{os.getpid()}.{secrets.token_hex(4)}.tmp"
            tmp.write_bytes(data)
            try:
                os.chmod(tmp, 0o600)
            except OSError:
                pass
            os.replace(tmp, self.file)
            return self._etag()
        except OSError as exc:
            raise SyncError(f"Não foi possível gravar na pasta de sincronização.\n{exc}") from exc


class WebDAVTransport:
    def __init__(self, base_url: str, username: str = "", password: str = "", timeout: float = 20.0):
        self.url = _webdav_file_url(base_url)
        self.username = (username or "").strip()
        self.password = password or ""
        self.timeout = timeout

    def _opener_and_headers(self):
        import urllib.request

        origin = credential_origin(self.url)

        class _SafeWebDAVRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                validate_webdav_url(newurl)
                new_req = super().redirect_request(req, fp, code, msg, headers, newurl)
                if new_req is not None and credential_origin(newurl) != origin:
                    new_req.remove_header("Authorization")
                return new_req

        headers = {"User-Agent": "Brasa/0.1 (Linux)"}
        if self.username or self.password:
            token = base64.b64encode(f"{self.username}:{self.password}".encode("utf-8")).decode("ascii")
            headers["Authorization"] = f"Basic {token}"
        return urllib.request.build_opener(_SafeWebDAVRedirect()), headers

    def test(self) -> str:
        import urllib.error
        import urllib.request

        opener, headers = self._opener_and_headers()
        req = urllib.request.Request(self.url, headers=headers, method="HEAD")
        try:
            with opener.open(req, timeout=self.timeout) as resp:
                if 200 <= resp.status < 300:
                    return "Conexão WebDAV confirmada (arquivo remoto encontrado)."
                return f"Conexão WebDAV respondendo (HTTP {resp.status})."
        except urllib.error.HTTPError as exc:
            code = exc.code
            exc.close()
            if code == 404:
                return "Conexão WebDAV confirmada (um novo cofre será criado no 1º envio)."
            if code in (401, 403):
                raise SyncError("Autenticação WebDAV recusada (verifique usuário e senha).") from None
            if code == 405:
                return "Servidor WebDAV acessível."
            raise SyncError(f"Servidor WebDAV retornou HTTP {code}.") from None
        except urllib.error.URLError as exc:
            raise SyncError(f"Não foi possível conectar ao WebDAV: {exc.reason}") from None

    def fetch(self) -> tuple[bytes | None, str]:
        import urllib.error
        import urllib.request

        opener, headers = self._opener_and_headers()
        req = urllib.request.Request(self.url, headers=headers, method="GET")
        try:
            with opener.open(req, timeout=self.timeout) as resp:
                data = resp.read(_MAX_SYNC_BYTES + 1)
                if len(data) > _MAX_SYNC_BYTES:
                    raise SyncError("Arquivo remoto excede o limite de 16 MiB.")
                etag = (resp.headers.get("ETag") or "").strip()[:160]
                return data, etag
        except urllib.error.HTTPError as exc:
            code = exc.code
            exc.close()
            if code == 404:
                return None, ""
            if code in (401, 403):
                raise SyncError("Autenticação WebDAV recusada (verifique usuário e senha).") from None
            raise SyncError(f"Falha ao baixar sincronização (HTTP {code}).") from None
        except urllib.error.URLError as exc:
            raise SyncError(f"Falha de rede na sincronização: {exc.reason}") from None

    def push(self, data: bytes, expected_etag: str = "") -> str:
        import urllib.error
        import urllib.request

        opener, headers = self._opener_and_headers()
        headers["Content-Type"] = "application/octet-stream"
        if expected_etag:
            headers["If-Match"] = expected_etag
        req = urllib.request.Request(self.url, data=data, headers=headers, method="PUT")
        try:
            with opener.open(req, timeout=self.timeout) as resp:
                return (resp.headers.get("ETag") or "").strip()[:160]
        except urllib.error.HTTPError as exc:
            code = exc.code
            exc.close()
            if code == 412:
                raise SyncConflictError("Conflito de versão no servidor WebDAV (HTTP 412).") from None
            if code in (401, 403):
                raise SyncError("Sem permissão para gravar no servidor WebDAV.") from None
            raise SyncError(f"Falha ao enviar sincronização (HTTP {code}).") from None
        except urllib.error.URLError as exc:
            raise SyncError(f"Falha de rede ao enviar sincronização: {exc.reason}") from None


# --- Background sync worker & manager ---

class SyncJob(QObject):
    finished = Signal(dict, str, str)  # merged_state, salt_b64, summary
    failed = Signal(str)

    def __init__(self, transport, passphrase: str, salt: bytes | None,
                 baseline: dict, local: dict, categories: dict[str, bool], parent=None):
        super().__init__(parent)
        self._transport = transport
        self._passphrase = passphrase
        self._salt = salt
        self._baseline = baseline
        self._local = local
        self._categories = dict(categories)
        self._cancel = Event()

    def cancel(self):
        self._cancel.set()

    def start(self):
        Thread(target=self._run, daemon=True).start()

    def _run(self):
        try:
            for attempt in range(2):
                if self._cancel.is_set():
                    return
                remote_bytes, etag = self._transport.fetch()
                if self._cancel.is_set():
                    return
                remote_state = None
                use_salt = self._salt
                if remote_bytes:
                    remote_state, use_salt = decrypt_envelope(remote_bytes, self._passphrase)
                merged = merge_sync_state(
                    self._baseline, self._local, remote_state, self._categories,
                )
                blob, final_salt = encrypt_envelope(merged, self._passphrase, salt=use_salt)
                if self._cancel.is_set():
                    return
                try:
                    self._transport.push(blob, expected_etag=etag)
                    break
                except SyncConflictError:
                    if attempt == 1:
                        raise
                    continue
            counts = []
            if self._categories.get("bookmarks"):
                counts.append(f"{len(merged.get('bookmarks', {}))} favoritos")
            if self._categories.get("rules"):
                counts.append(f"{len(merged.get('adblock_allowlist', {}))} exceções")
            if self._categories.get("passwords") and "passwords" in self._local:
                counts.append(f"{len(merged.get('passwords', {}).get('entries', {}))} senhas")
            summary = ", ".join(counts) if counts else "preferências"
            salt_b64 = base64.b64encode(final_salt).decode("ascii")
            if not self._cancel.is_set() and isValid(self):
                try:
                    self.finished.emit(merged, salt_b64, summary)
                except RuntimeError:
                    pass
        except Exception as exc:
            if not self._cancel.is_set() and isValid(self):
                try:
                    self.failed.emit(str(exc))
                except RuntimeError:
                    pass


def _default_config() -> dict:
    return {
        "v": 1,
        "mode": "Desativada",
        "folder": "",
        "webdav_url": "",
        "webdav_user": "",
        "sync_bookmarks": True,
        "sync_prefs": True,
        "sync_rules": True,
        "sync_passwords": False,
        "auto_sync": True,
        "device_id": uuid.uuid4().hex[:16],
        "last_sync": 0,
        "last_summary": "",
        "salt": "",
    }


class SyncManager(QObject):
    """Coordena configuração, segredos, mesclagem e sincronização em segundo plano."""
    statusChanged = Signal()
    notice = Signal(str)

    def __init__(self, directory: Path, parent=None, keyring=None,
                 snapshot_fn=None, apply_fn=None):
        super().__init__(parent)
        self.directory = Path(directory)
        self.config_path = self.directory / "sync.json"
        self.state_path = self.directory / "sync_state.json"
        self.keyring = keyring if keyring is not None else SyncSecretBackend()
        self._profile_id = hashlib.sha256(str(self.directory.resolve()).encode("utf-8")).hexdigest()[:24]
        self._snapshot_fn = snapshot_fn
        self._apply_fn = apply_fn
        self.config = _default_config()
        self.baseline: dict = {}
        self._mem_pass: bytearray | None = None
        self._mem_dav: bytearray | None = None
        self._job: SyncJob | None = None
        self._dirty = False
        self._debounce = QTimer(self, singleShot=True)
        self._debounce.setInterval(15000)
        self._debounce.timeout.connect(self._auto_trigger)
        self._periodic = QTimer(self)
        self._periodic.setInterval(15 * 60 * 1000)
        self._periodic.timeout.connect(self._auto_trigger)
        self._load()

    @property
    def enabled(self) -> bool:
        return self.config.get("mode") in ("Pasta sincronizada", "WebDAV / Nextcloud")

    @property
    def syncing(self) -> bool:
        return self._job is not None

    def _load(self):
        try:
            data = json.loads(self.config_path.read_text(encoding="utf-8"))
        except (FileNotFoundError, ValueError, OSError):
            data = {}
        if isinstance(data, dict):
            cfg = _default_config()
            if data.get("mode") in SYNC_MODES:
                cfg["mode"] = data["mode"]
            if isinstance(data.get("folder"), str):
                cfg["folder"] = data["folder"]
            if isinstance(data.get("webdav_url"), str) and data["webdav_url"]:
                try:
                    cfg["webdav_url"] = validate_webdav_url(data["webdav_url"])
                except ValueError:
                    cfg["webdav_url"] = ""
            if isinstance(data.get("webdav_user"), str):
                cfg["webdav_user"] = data["webdav_user"][:200]
            for k in ("sync_bookmarks", "sync_prefs", "sync_rules", "sync_passwords", "auto_sync"):
                if isinstance(data.get(k), bool):
                    cfg[k] = data[k]
            if isinstance(data.get("device_id"), str) and data["device_id"]:
                cfg["device_id"] = data["device_id"][:32]
            cfg["last_sync"] = int(data.get("last_sync") or 0)
            cfg["last_summary"] = str(data.get("last_summary") or "")[:160]
            cfg["salt"] = str(data.get("salt") or "")[:64]
            self.config = cfg
        try:
            st = json.loads(self.state_path.read_text(encoding="utf-8"))
            if isinstance(st, dict):
                self.baseline = st
        except (FileNotFoundError, ValueError, OSError):
            self.baseline = {}
        if self.enabled and self.config.get("auto_sync"):
            self._periodic.start()

    def _write_json(self, path: Path, payload: dict):
        self.directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        raw = json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")
        out = QSaveFile(str(path))
        if not out.open(QIODevice.OpenModeFlag.WriteOnly) or out.write(raw) != len(raw) or not out.commit():
            raise OSError(out.errorString())
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass

    def _wipe(self, buf: bytearray | None):
        if buf is not None:
            for i in range(len(buf)):
                buf[i] = 0

    def get_secret(self, kind: str) -> str:
        mem = self._mem_pass if kind == "passphrase" else self._mem_dav
        if mem is not None:
            return bytes(mem).decode("utf-8", errors="ignore")
        stored = self.keyring.get(self._profile_id, kind)
        if stored:
            buf = bytearray(stored.encode("utf-8"))
            if kind == "passphrase":
                self._mem_pass = buf
            else:
                self._mem_dav = buf
            return stored
        return ""

    def set_secret(self, kind: str, value: str, persist_keyring: bool = True):
        old = self._mem_pass if kind == "passphrase" else self._mem_dav
        self._wipe(old)
        buf = bytearray(value.encode("utf-8")) if value else None
        if kind == "passphrase":
            self._mem_pass = buf
        else:
            self._mem_dav = buf
        if value and persist_keyring:
            self.keyring.set(self._profile_id, kind, value)
        elif not value:
            self.keyring.delete(self._profile_id, kind)

    def clear_secrets(self):
        self._wipe(self._mem_pass)
        self._wipe(self._mem_dav)
        self._mem_pass = None
        self._mem_dav = None

    def configure(self, new_config: dict, passphrase: str = "", webdav_password: str = "",
                  save_to_keyring: bool = True):
        mode = new_config.get("mode", "Desativada")
        if mode not in SYNC_MODES:
            raise SyncError("Modo de sincronização inválido.")
        cfg = dict(self.config)
        cfg["mode"] = mode
        if mode == "Pasta sincronizada":
            folder = str(new_config.get("folder") or "").strip()
            if not folder or not Path(folder).is_absolute():
                raise SyncError("Escolha uma pasta absoluta para sincronização.")
            cfg["folder"] = folder
        elif mode == "WebDAV / Nextcloud":
            try:
                cfg["webdav_url"] = validate_webdav_url(str(new_config.get("webdav_url") or ""))
            except ValueError as exc:
                raise SyncError(str(exc)) from exc
            cfg["webdav_user"] = str(new_config.get("webdav_user") or "").strip()[:200]
        for k in ("sync_bookmarks", "sync_prefs", "sync_rules", "sync_passwords", "auto_sync"):
            if k in new_config:
                cfg[k] = bool(new_config[k])
        if mode != "Desativada":
            prev_pass = (
                bytes(self._mem_pass).decode("utf-8", errors="ignore")
                if self._mem_pass is not None
                else (self.get_secret("passphrase") if (save_to_keyring or not passphrase) else "")
            )
            effective_pass = passphrase or prev_pass
            if len(effective_pass) < 10:
                raise SyncError("Defina uma frase secreta de sincronização com pelo menos 10 caracteres.")
            if passphrase:
                # Changing passphrase resets cached salt so new encryption generates fresh salt unless remote exists.
                if passphrase != prev_pass:
                    cfg["salt"] = ""
                self.set_secret("passphrase", passphrase, persist_keyring=save_to_keyring)
            if mode == "WebDAV / Nextcloud" and webdav_password:
                self.set_secret("webdav", webdav_password, persist_keyring=save_to_keyring)
        else:
            self._periodic.stop()
            self._debounce.stop()
            self.clear_secrets()
            self.keyring.delete(self._profile_id, "passphrase")
            self.keyring.delete(self._profile_id, "webdav")
        self.config = cfg
        self._write_json(self.config_path, self.config)
        if self.enabled and self.config.get("auto_sync"):
            self._periodic.start()
        else:
            self._periodic.stop()
        self.statusChanged.emit()

    def build_transport(self, cfg: dict | None = None, webdav_password: str | None = None):
        c = self.config if cfg is None else cfg
        mode = c.get("mode")
        if mode == "Pasta sincronizada":
            return FolderTransport(c.get("folder", ""))
        if mode == "WebDAV / Nextcloud":
            pwd = self.get_secret("webdav") if webdav_password is None else webdav_password
            return WebDAVTransport(c.get("webdav_url", ""), c.get("webdav_user", ""), pwd)
        raise SyncError("A sincronização está desativada.")

    def categories(self) -> dict[str, bool]:
        return {
            "bookmarks": bool(self.config.get("sync_bookmarks", True)),
            "prefs": bool(self.config.get("sync_prefs", True)),
            "rules": bool(self.config.get("sync_rules", True)),
            "passwords": bool(self.config.get("sync_passwords", False)),
        }

    def schedule_auto_sync(self):
        if self.enabled and self.config.get("auto_sync"):
            self._dirty = True
            self._debounce.start()

    def _auto_trigger(self):
        if not self.enabled or self.syncing:
            return
        if not self.get_secret("passphrase"):
            return
        self.sync_now(silent=True)

    def sync_now(self, silent: bool = False, on_done=None, on_error=None) -> bool:
        if not self.enabled:
            if on_error:
                on_error("Ative e configure a sincronização primeiro.")
            return False
        if self._job is not None:
            return False
        passphrase = self.get_secret("passphrase")
        if len(passphrase) < 10:
            msg = "Informe a frase secreta de sincronização para continuar."
            if on_error:
                on_error(msg)
            elif not silent:
                self.notice.emit(msg)
            return False
        if not self._snapshot_fn or not self._apply_fn:
            return False
        try:
            transport = self.build_transport()
            local_state = self._snapshot_fn()
        except Exception as exc:
            if on_error:
                on_error(str(exc))
            elif not silent:
                self.notice.emit(f"Sincronização falhou: {exc}")
            return False
        salt = None
        if self.config.get("salt"):
            try:
                salt = base64.b64decode(self.config["salt"])
            except ValueError:
                salt = None
        job = SyncJob(
            transport, passphrase, salt, self.baseline, local_state, self.categories(), self,
        )
        self._job = job
        self.statusChanged.emit()

        def done(merged, salt_b64, summary):
            if self._job is job:
                self._job = None
            job.deleteLater()
            try:
                self._apply_fn(merged)
                self.baseline = merged
                self.config["last_sync"] = int(time.time())
                self.config["last_summary"] = summary
                self.config["salt"] = salt_b64
                self._dirty = False
                self._write_json(self.state_path, self.baseline)
                self._write_json(self.config_path, self.config)
            except Exception as exc:
                self.statusChanged.emit()
                if on_error:
                    on_error(str(exc))
                elif not silent:
                    self.notice.emit(f"Erro ao aplicar sincronização: {exc}")
                return
            self.statusChanged.emit()
            if on_done:
                on_done(summary)
            if not silent:
                self.notice.emit(f"Sincronização concluída ({summary}).")

        def fail(err):
            if self._job is job:
                self._job = None
            job.deleteLater()
            self.statusChanged.emit()
            if on_error:
                on_error(err)
            elif not silent:
                self.notice.emit(f"Sincronização falhou: {err}")

        job.finished.connect(done)
        job.failed.connect(fail)
        job.start()
        return True

    def sync_blocking_folder_if_dirty(self):
        """Grava sincronização pendente ao fechar apenas no modo Pasta local (rápido, sem rede)."""
        if (not self._dirty or not self.enabled or self.syncing
                or self.config.get("mode") != "Pasta sincronizada"):
            return
        passphrase = self.get_secret("passphrase")
        if len(passphrase) < 10 or not self._snapshot_fn or not self._apply_fn:
            return
        try:
            transport = self.build_transport()
            remote_bytes, etag = transport.fetch()
            remote_state = None
            salt = base64.b64decode(self.config["salt"]) if self.config.get("salt") else None
            if remote_bytes:
                remote_state, salt = decrypt_envelope(remote_bytes, passphrase)
            local_state = self._snapshot_fn()
            merged = merge_sync_state(self.baseline, local_state, remote_state, self.categories())
            blob, final_salt = encrypt_envelope(merged, passphrase, salt=salt)
            transport.push(blob, expected_etag=etag)
            self.baseline = merged
            self.config["last_sync"] = int(time.time())
            self.config["salt"] = base64.b64encode(final_salt).decode("ascii")
            self._dirty = False
            self._write_json(self.state_path, self.baseline)
            self._write_json(self.config_path, self.config)
        except Exception:
            pass

    def close(self):
        self._debounce.stop()
        self._periodic.stop()
        if self._job is not None:
            self._job.cancel()
            self._job.deleteLater()
            self._job = None
        self.sync_blocking_folder_if_dirty()
        self.clear_secrets()


def build_local_sync_snapshot(options: dict, library, adblock, passwords,
                              include_passwords: bool) -> dict:
    """Coleta o estado local atual para a mesclagem 3-way."""
    now_ms = int(time.time() * 1000)
    bookmarks = {
        url: {"val": title, "ts": int(stamp or 0) * 1000}
        for url, title, stamp in library.bookmark_rows()
    }
    prefs = {
        k: {"val": options[k], "ts": 0}
        for k in SYNCABLE_OPTION_KEYS if k in options
    }
    zoom = {
        host: {"val": factor, "ts": 0}
        for host, factor in library.zoom_map().items()
    }
    never_tr = {
        host: {"val": True, "ts": 0}
        for host in library.never_translate_list()
    }
    allow = {
        host: {"val": True, "ts": 0}
        for host in adblock.allowlist
    }
    custom = {"rules": {"val": adblock.custom_rules, "ts": 0}}
    snap = {
        "bookmarks": bookmarks,
        "prefs": prefs,
        "zoom": zoom,
        "never_translate": never_tr,
        "adblock_allowlist": allow,
        "adblock_custom": custom,
        "ts": now_ms,
    }
    if include_passwords and passwords.unlocked:
        pw_state = passwords.export_sync_state()
        snap["passwords"] = {
            "entries": {
                e["id"]: {
                    "val": {
                        "origin": e["origin"],
                        "username": e["username"],
                        "password": e["password"],
                        "created": e["created"],
                    },
                    "ts": int(e.get("updated") or e.get("created") or 0) * 1000,
                }
                for e in pw_state["entries"]
            },
            "never": {orig: {"val": True, "ts": 0} for orig in pw_state["never"]},
        }
    return snap


def extract_synced_options(current_options: dict, merged_prefs: dict) -> dict | None:
    """Valida e devolve novas opções caso algum valor sincronizável tenha mudado."""
    if not isinstance(merged_prefs, dict):
        return None
    candidate = dict(current_options)
    changed = False
    for k in SYNCABLE_OPTION_KEYS:
        item = merged_prefs.get(k)
        if isinstance(item, dict) and "val" in item and candidate.get(k) != item["val"]:
            candidate[k] = item["val"]
            changed = True
    if not changed:
        return None
    try:
        validated = validate_options_dict(candidate, "sincronização")
    except RuntimeError:
        return None
    validated["download_dir"] = current_options["download_dir"]
    return validated


class SyncDialog(QDialog):
    """Configuração de sincronização em nuvem E2EE (Pasta ou WebDAV/Nextcloud)."""
    _testResult = Signal(str)

    def __init__(self, manager: SyncManager, parent=None):
        super().__init__(parent)
        self.manager = manager
        self._testResult.connect(self._test_done)
        self.setWindowTitle("Sincronização em nuvem (E2EE)")
        self.setMinimumWidth(520)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(22, 18, 22, 18)
        layout.setSpacing(12)

        title = QLabel("Sincronização criptografada de ponta a ponta")
        font = title.font()
        font.setPointSize(14)
        font.setBold(True)
        title.setFont(font)
        layout.addWidget(title)

        self.status_label = QLabel()
        self.status_label.setWordWrap(True)
        self.status_label.setStyleSheet("color:#bcbccc; font-size:12px;")
        layout.addWidget(self.status_label)

        form = QFormLayout()
        form.setHorizontalSpacing(18)
        form.setVerticalSpacing(10)
        form.setFieldGrowthPolicy(QFormLayout.FieldGrowthPolicy.AllNonFixedFieldsGrow)

        self.mode_box = QComboBox()
        self.mode_box.addItems(list(SYNC_MODES))
        form.addRow("Destino", self.mode_box)

        # Folder row
        self.folder_wrap = QWidget()
        fl = QHBoxLayout(self.folder_wrap)
        fl.setContentsMargins(0, 0, 0, 0)
        fl.setSpacing(6)
        self.folder_edit = QLineEdit()
        self.folder_edit.setPlaceholderText("Pasta Syncthing, Nextcloud, Google Drive ou pendrive")
        browse_btn = QPushButton("Escolher…")
        browse_btn.setAutoDefault(False)
        browse_btn.clicked.connect(self._pick_folder)
        fl.addWidget(self.folder_edit, 1)
        fl.addWidget(browse_btn)
        self.folder_label = QLabel("Pasta")
        form.addRow(self.folder_label, self.folder_wrap)

        # WebDAV rows
        self.dav_url_edit = QLineEdit()
        self.dav_url_edit.setPlaceholderText("https://nuvem.exemplo.com/remote.php/dav/files/usuario/Brasa")
        self.dav_url_label = QLabel("URL WebDAV")
        form.addRow(self.dav_url_label, self.dav_url_edit)

        self.dav_user_edit = QLineEdit()
        self.dav_user_label = QLabel("Usuário")
        form.addRow(self.dav_user_label, self.dav_user_edit)

        self.dav_pass_edit = QLineEdit()
        self.dav_pass_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.dav_pass_edit.setPlaceholderText("Deixe em branco para manter a senha salva")
        self.dav_pass_label = QLabel("Senha / Token")
        form.addRow(self.dav_pass_label, self.dav_pass_edit)

        # E2EE passphrase row
        self.pass_wrap = QWidget()
        pl = QHBoxLayout(self.pass_wrap)
        pl.setContentsMargins(0, 0, 0, 0)
        pl.setSpacing(6)
        self.pass_edit = QLineEdit()
        self.pass_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.pass_edit.setPlaceholderText("Mínimo 10 caracteres (use a mesma nos seus dispositivos)")
        self.show_pass_btn = QPushButton("Mostrar")
        self.show_pass_btn.setCheckable(True)
        self.show_pass_btn.setAutoDefault(False)
        self.show_pass_btn.toggled.connect(self._toggle_pass)
        gen_btn = QPushButton("Gerar")
        gen_btn.setAutoDefault(False)
        gen_btn.clicked.connect(self._generate_pass)
        pl.addWidget(self.pass_edit, 1)
        pl.addWidget(self.show_pass_btn)
        pl.addWidget(gen_btn)
        self.pass_label = QLabel("Frase secreta E2EE")
        form.addRow(self.pass_label, self.pass_wrap)

        layout.addLayout(form)

        note = QLabel(
            "Os dados são compactados e criptografados localmente em AES-256-GCM antes de sair "
            "deste computador. O servidor ou pasta nunca vê favoritos, preferências nem senhas."
        )
        note.setWordWrap(True)
        note.setStyleSheet("color:#bcbccc; font-size:12px;")
        layout.addWidget(note)

        self.cb_bookmarks = QCheckBox("Favoritos")
        self.cb_prefs = QCheckBox("Preferências e atalhos da página inicial")
        self.cb_rules = QCheckBox("Zoom por site, idioma de tradução e exceções/filtros do bloqueador")
        self.cb_passwords = QCheckBox("Cofre de senhas (sincroniza somente quando estiver desbloqueado)")
        self.cb_auto = QCheckBox("Sincronizar automaticamente após alterações")
        for cb in (self.cb_bookmarks, self.cb_prefs, self.cb_rules, self.cb_passwords, self.cb_auto):
            layout.addWidget(cb)

        self.feedback = QLabel("")
        self.feedback.setWordWrap(True)
        self.feedback.setStyleSheet("color:#9dd7ff; font-size:12px;")
        layout.addWidget(self.feedback)

        buttons = QHBoxLayout()
        self.test_btn = QPushButton("Testar destino")
        self.test_btn.setAutoDefault(False)
        self.test_btn.clicked.connect(self._test_connection)
        self.sync_btn = QPushButton("Sincronizar agora")
        self.sync_btn.setProperty("primary", True)
        self.sync_btn.setAutoDefault(False)
        self.sync_btn.clicked.connect(self._save_and_sync)
        self.save_btn = QPushButton("Salvar")
        self.save_btn.setAutoDefault(False)
        self.save_btn.clicked.connect(self._save_only)
        close_btn = QPushButton("Fechar")
        close_btn.setAutoDefault(False)
        close_btn.clicked.connect(self.close)
        buttons.addWidget(self.test_btn)
        buttons.addStretch()
        buttons.addWidget(self.save_btn)
        buttons.addWidget(self.sync_btn)
        buttons.addWidget(close_btn)
        layout.addLayout(buttons)

        self.mode_box.currentTextChanged.connect(self._sync_visibility)
        manager.statusChanged.connect(self._refresh_status)

    def present(self):
        cfg = self.manager.config
        self.mode_box.setCurrentText(cfg.get("mode", "Desativada"))
        self.folder_edit.setText(cfg.get("folder", ""))
        self.dav_url_edit.setText(cfg.get("webdav_url", ""))
        self.dav_user_edit.setText(cfg.get("webdav_user", ""))
        self.dav_pass_edit.setText("")
        has_pass = bool(self.manager.get_secret("passphrase"))
        self.pass_edit.setText("")
        self.pass_edit.setPlaceholderText(
            "Frase já salva (digite apenas se quiser alterar)"
            if has_pass else "Mínimo 10 caracteres (use a mesma nos seus dispositivos)"
        )
        self.show_pass_btn.setChecked(False)
        self.cb_bookmarks.setChecked(bool(cfg.get("sync_bookmarks", True)))
        self.cb_prefs.setChecked(bool(cfg.get("sync_prefs", True)))
        self.cb_rules.setChecked(bool(cfg.get("sync_rules", True)))
        self.cb_passwords.setChecked(bool(cfg.get("sync_passwords", False)))
        self.cb_auto.setChecked(bool(cfg.get("auto_sync", True)))
        self.feedback.setText("")
        self._sync_visibility(self.mode_box.currentText())
        self._refresh_status()
        self.show()
        self.raise_()
        self.activateWindow()

    def closeEvent(self, event):
        self.pass_edit.setText("")
        self.dav_pass_edit.setText("")
        super().closeEvent(event)

    def _toggle_pass(self, checked):
        self.pass_edit.setEchoMode(QLineEdit.EchoMode.Normal if checked else QLineEdit.EchoMode.Password)
        self.show_pass_btn.setText("Ocultar" if checked else "Mostrar")

    def _generate_pass(self):
        phrase = generate_passphrase()
        self.pass_edit.setText(phrase)
        self.show_pass_btn.setChecked(True)
        copy_secret(phrase)
        self.feedback.setText("Frase gerada e copiada (limpa da área de transferência em 30 s). Guarde-a com segurança.")

    def _pick_folder(self):
        start = self.folder_edit.text().strip() or str(Path.home())
        chosen = QFileDialog.getExistingDirectory(self, "Escolher pasta de sincronização", start)
        if chosen:
            self.folder_edit.setText(chosen)

    def _sync_visibility(self, mode):
        is_folder = mode == "Pasta sincronizada"
        is_dav = mode == "WebDAV / Nextcloud"
        active = is_folder or is_dav
        self.folder_label.setVisible(is_folder)
        self.folder_wrap.setVisible(is_folder)
        for w in (self.dav_url_label, self.dav_url_edit, self.dav_user_label,
                  self.dav_user_edit, self.dav_pass_label, self.dav_pass_edit):
            w.setVisible(is_dav)
        self.pass_label.setVisible(active)
        self.pass_wrap.setVisible(active)
        for cb in (self.cb_bookmarks, self.cb_prefs, self.cb_rules, self.cb_passwords, self.cb_auto):
            cb.setEnabled(active)
        self.test_btn.setEnabled(active)
        self.sync_btn.setEnabled(active and not self.manager.syncing)

    def _refresh_status(self):
        cfg = self.manager.config
        if self.manager.syncing:
            self.status_label.setText("Status: sincronizando…")
            self.sync_btn.setEnabled(False)
            return
        if not self.manager.enabled:
            self.status_label.setText("Status: desativada.")
        else:
            last = cfg.get("last_sync", 0)
            if last:
                when = datetime.fromtimestamp(last).strftime("%d/%m/%Y %H:%M")
                summary = cfg.get("last_summary", "")
                extra = f" ({summary})" if summary else ""
                self.status_label.setText(f"Status: ativa ({cfg['mode']}) · última sincronização em {when}{extra}.")
            else:
                self.status_label.setText(f"Status: ativa ({cfg['mode']}) · ainda não sincronizada.")
        self.sync_btn.setEnabled(self.mode_box.currentText() != "Desativada")

    def _collect_config(self) -> dict:
        return {
            "mode": self.mode_box.currentText(),
            "folder": self.folder_edit.text().strip(),
            "webdav_url": self.dav_url_edit.text().strip(),
            "webdav_user": self.dav_user_edit.text().strip(),
            "sync_bookmarks": self.cb_bookmarks.isChecked(),
            "sync_prefs": self.cb_prefs.isChecked(),
            "sync_rules": self.cb_rules.isChecked(),
            "sync_passwords": self.cb_passwords.isChecked(),
            "auto_sync": self.cb_auto.isChecked(),
        }

    def _apply_form(self) -> bool:
        try:
            self.manager.configure(
                self._collect_config(),
                passphrase=self.pass_edit.text(),
                webdav_password=self.dav_pass_edit.text(),
            )
            self.pass_edit.setText("")
            self.dav_pass_edit.setText("")
            return True
        except (SyncError, OSError) as exc:
            QMessageBox.warning(self, "Sincronização", str(exc))
            return False

    def _save_only(self):
        if self._apply_form():
            self.feedback.setText("Configuração salva.")
            self._refresh_status()

    def _save_and_sync(self):
        if not self._apply_form():
            return
        self.feedback.setText("Sincronizando dados criptografados…")
        self.sync_btn.setEnabled(False)

        def ok(summary):
            if isValid(self):
                self.feedback.setText(f"Sincronização concluída ({summary}).")
                self._refresh_status()

        def err(msg):
            if isValid(self):
                self.feedback.setText(f"Erro: {msg}")
                self._refresh_status()

        self.manager.sync_now(silent=False, on_done=ok, on_error=err)

    def _test_connection(self):
        cfg = self._collect_config()
        pwd = self.dav_pass_edit.text() or self.manager.get_secret("webdav")
        self.test_btn.setEnabled(False)
        self.feedback.setText("Testando destino…")

        def worker():
            try:
                tr = self.manager.build_transport(cfg, webdav_password=pwd)
                msg = tr.test()
            except Exception as exc:
                msg = f"Erro: {exc}"
            if isValid(self):
                try:
                    self._testResult.emit(msg)
                except RuntimeError:
                    pass

        Thread(target=worker, daemon=True).start()

    def _test_done(self, msg: str):
        self.test_btn.setEnabled(self.mode_box.currentText() != "Desativada")
        self.feedback.setText(msg)
