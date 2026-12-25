"""Detecção, validação, instalação e diagnóstico de DRM Widevine (Qt WebEngine).

Este módulo mantém importações Qt sob demanda para que ``app.py`` possa configurar
``--widevine-path`` antes de inicializar o PySide6 / QtWebEngine sem custo no cold start.
"""
from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
import hashlib
import hmac
import io
import json
import os
from pathlib import Path
import platform
import re
import shutil
import struct
import tempfile
from threading import Event, Thread
import urllib.error
import urllib.parse
import urllib.request
import zipfile

WIDEVINE_APP_ID = "oimompecagnajdejgnnjijobebaeigek"
WIDEVINE_UPDATE_URL = "https://update.googleapis.com/service/update2/json"
_INSTALLED_VERSION_FLOOR = "1.4.9.1088"
_XSSI_PREFIX = ")]}'"
_MAX_CDM_BYTES = 120 * 1024 * 1024
_MAX_ARCHIVE_BYTES = 64 * 1024 * 1024
_MAX_UNPACKED_BYTES = 160 * 1024 * 1024

_ARCH_INFO = {
    "x86_64": ("x64", "linux_x64", 62),
    "amd64": ("x64", "linux_x64", 62),
    "x64": ("x64", "linux_x64", 62),
    "aarch64": ("arm64", "linux_arm64", 183),
    "arm64": ("arm64", "linux_arm64", 183),
}

_USER_BROWSER_ROOTS = (
    ("Google Chrome", ".config/google-chrome/WidevineCdm"),
    ("Google Chrome Beta", ".config/google-chrome-beta/WidevineCdm"),
    ("Chromium", ".config/chromium/WidevineCdm"),
    ("Brave", ".config/BraveSoftware/Brave-Browser/WidevineCdm"),
    ("Helium", ".config/net.imput.helium/WidevineCdm"),
    ("Vivaldi", ".config/vivaldi/WidevineCdm"),
    ("Microsoft Edge", ".config/microsoft-edge/WidevineCdm"),
    ("Opera", ".config/opera/WidevineCdm"),
    ("Thorium", ".config/thorium/WidevineCdm"),
)

_SYSTEM_DIRS = (
    ("Sistema (Chrome)", "/opt/google/chrome/WidevineCdm"),
    ("Sistema (Chrome Beta)", "/opt/google/chrome-beta/WidevineCdm"),
    ("Sistema (Brave)", "/opt/brave.com/brave/WidevineCdm"),
    ("Sistema (Vivaldi)", "/opt/vivaldi/WidevineCdm"),
    ("Sistema (Chromium)", "/usr/lib64/chromium/WidevineCdm"),
    ("Sistema (Chromium)", "/usr/lib64/chromium-browser/WidevineCdm"),
    ("Sistema (Chromium)", "/usr/lib/chromium/WidevineCdm"),
    ("Sistema (Widevine)", "/opt/WidevineCdm"),
    ("Sistema (Widevine)", "/usr/lib64/widevine"),
    ("Sistema (Widevine)", "/usr/lib/widevine"),
)

_ACTIVE_WIDEVINE_PATH = ""


class WidevineError(Exception):
    """Erro operacional ao validar, instalar ou baixar o Widevine CDM."""


@dataclass(frozen=True)
class WidevineCandidate:
    path: str
    version: str
    source: str
    codecs: str = ""
    managed: bool = False


def host_arch_info() -> tuple[str, str, int] | None:
    """Retorna (omaha_arch, platform_dir, elf_machine) para a arquitetura atual."""
    return _ARCH_INFO.get(platform.machine().lower())


def validate_widevine_path_str(raw: str) -> str:
    """Valida string de caminho persistida em preferencias.json (sem injeção de flags)."""
    if not isinstance(raw, str):
        raise ValueError("Caminho do Widevine inválido.")
    value = raw.strip()
    if not value:
        return ""
    if re.search(r'[\x00-\x1f\x7f"\'`\\]', value) or not Path(value).is_absolute():
        raise ValueError("Caminho do Widevine inválido.")
    return value


def extract_crx_or_zip(
    src_path: Path,
    dest_dir: Path,
    *,
    max_archive_bytes: int = _MAX_ARCHIVE_BYTES,
    max_unpacked_bytes: int = _MAX_UNPACKED_BYTES,
    max_files: int = 5000,
    require_manifest: bool = False,
) -> Path:
    """Descompacta .crx (CRX2/CRX3) ou .zip com proteção contra zip-slip, symlinks e zip-bomb."""
    src = Path(src_path)
    if not src.is_file():
        raise ValueError("Arquivo não encontrado.")
    size = src.stat().st_size
    if size <= 0 or size > max_archive_bytes:
        raise ValueError("Tamanho do pacote inválido ou acima do limite permitido.")
    raw = src.read_bytes()
    if raw[:4] == b"Cr24":
        if len(raw) < 12:
            raise ValueError("Cabeçalho CRX truncado.")
        version, = struct.unpack_from("<I", raw, 4)
        if version == 3:
            hdr_len, = struct.unpack_from("<I", raw, 8)
            offset = 12 + hdr_len
        elif version == 2:
            if len(raw) < 16:
                raise ValueError("Cabeçalho CRX2 truncado.")
            pk_len, sig_len = struct.unpack_from("<II", raw, 8)
            offset = 16 + pk_len + sig_len
        else:
            raise ValueError(f"Versão CRX não suportada ({version}).")
        if offset >= len(raw):
            raise ValueError("Pacote CRX corrompido.")
        payload = raw[offset:]
    else:
        payload = raw

    dest = Path(dest_dir)
    dest.mkdir(parents=True, exist_ok=True)
    root = dest.resolve()

    try:
        zf = zipfile.ZipFile(io.BytesIO(payload))
    except zipfile.BadZipFile as exc:
        raise ValueError("Arquivo não é um pacote .crx ou .zip válido.") from exc

    with zf:
        infos = zf.infolist()
        if not infos or len(infos) > max_files:
            raise ValueError("Número de arquivos no pacote fora do limite permitido.")
        total_written = 0
        for info in infos:
            name = info.filename
            if not name or "\x00" in name or "\\" in name or name.startswith("/"):
                raise ValueError("Caminho inseguro encontrado dentro do pacote.")
            parts = Path(name).parts
            if any(part in ("..", "") or ":" in part for part in parts):
                raise ValueError("Caminho inseguro encontrado dentro do pacote.")
            unix_mode = (info.external_attr >> 16) & 0o170000
            if unix_mode == 0o120000:
                raise ValueError("Links simbólicos dentro do pacote não são permitidos.")
            target = (root / Path(*parts)).resolve()
            if target != root and not target.is_relative_to(root):
                raise ValueError("Tentativa de gravação fora da pasta de destino.")
            if info.is_dir() or name.endswith("/"):
                target.mkdir(parents=True, exist_ok=True)
                continue
            if info.file_size > max_unpacked_bytes:
                raise ValueError("Conteúdo descompactado excede o limite de segurança.")
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info, "r") as reader, target.open("wb") as writer:
                while chunk := reader.read(65536):
                    total_written += len(chunk)
                    if total_written > max_unpacked_bytes:
                        raise ValueError("Conteúdo descompactado excede o limite de segurança.")
                    writer.write(chunk)

    if require_manifest and not (root / "manifest.json").is_file():
        subs = [p for p in root.iterdir() if p.is_dir() and not p.name.startswith(".")]
        if len(subs) == 1 and (subs[0] / "manifest.json").is_file():
            return subs[0]
    return root


def _version_tuple(version: str) -> tuple[int, ...]:
    nums = re.findall(r"\d+", version or "")
    return tuple(int(n) for n in nums[:6]) if nums else (0,)


def _read_cdm_manifest(binary_path: Path) -> dict:
    for candidate in (
        binary_path.parent / "manifest.json",
        binary_path.parent.parent / "manifest.json",
        binary_path.parent.parent.parent / "manifest.json",
    ):
        if candidate.is_file() and candidate.stat().st_size <= 262144:
            try:
                data = json.loads(candidate.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    return data
            except (OSError, ValueError):
                continue
    return {}


def validate_widevine_binary(path: Path | str) -> tuple[bool, str, dict]:
    """Valida que o arquivo é um binário ELF 64-bit compatível com esta arquitetura."""
    arch = host_arch_info()
    if arch is None:
        return False, f"Arquitetura {platform.machine()} não suportada pelo Widevine.", {}
    _, _, expected_machine = arch
    raw_str = str(path)
    try:
        clean = validate_widevine_path_str(raw_str)
    except ValueError as exc:
        return False, str(exc), {}
    if not clean:
        return False, "Caminho vazio.", {}
    p = Path(clean)
    try:
        resolved = p.resolve(strict=True)
    except OSError:
        return False, "Arquivo libwidevinecdm.so não encontrado.", {}
    if not resolved.is_file():
        return False, "O caminho selecionado não é um arquivo regular.", {}
    if not os.access(resolved, os.R_OK):
        return False, "Sem permissão de leitura no arquivo.", {}
    try:
        size = resolved.stat().st_size
    except OSError as exc:
        return False, str(exc), {}
    if size < 64 or size > _MAX_CDM_BYTES:
        return False, "Tamanho de binário inválido para libwidevinecdm.so.", {}
    try:
        with resolved.open("rb") as fh:
            hdr = fh.read(20)
    except OSError as exc:
        return False, str(exc), {}
    if len(hdr) < 20 or hdr[:4] != b"\x7fELF":
        return False, "Arquivo não é um binário ELF válido.", {}
    ei_class, ei_data = hdr[4], hdr[5]
    if ei_class != 2 or ei_data != 1:
        return False, "Binário ELF incompatível (esperado 64-bit little-endian).", {}
    e_type, e_machine = struct.unpack_from("<HH", hdr, 16)
    if e_type != 3:
        return False, "Arquivo ELF não é uma biblioteca compartilhada (.so).", {}
    if e_machine != expected_machine:
        return False, "Binário compilado para outra arquitetura de CPU.", {}
    manifest = _read_cdm_manifest(resolved)
    ver = str(manifest.get("version") or "").strip()
    if not ver:
        for part in reversed(resolved.parts):
            if re.fullmatch(r"\d+\.\d+\.\d+(?:\.\d+)?", part):
                ver = part
                break
    info = {
        "path": str(resolved),
        "version": ver or "desconhecida",
        "codecs": str(manifest.get("x-cdm-codecs") or "").strip(),
    }
    return True, "", info


def _find_binaries_under(root: Path, plat_dir: str) -> list[Path]:
    found: list[Path] = []
    if not root.exists():
        return found
    direct = root / "libwidevinecdm.so"
    if direct.is_file():
        found.append(direct)
    plat_direct = root / "_platform_specific" / plat_dir / "libwidevinecdm.so"
    if plat_direct.is_file():
        found.append(plat_direct)
    hint = root / "latest-component-updated-widevine-cdm"
    if hint.is_file() and hint.stat().st_size <= 4096:
        try:
            hint_data = json.loads(hint.read_text(encoding="utf-8"))
            hint_path = Path(str(hint_data.get("Path") or ""))
            if hint_path.is_absolute():
                for sub in (
                    hint_path / "_platform_specific" / plat_dir / "libwidevinecdm.so",
                    hint_path / "libwidevinecdm.so",
                ):
                    if sub.is_file():
                        found.append(sub)
        except (OSError, ValueError):
            pass
    try:
        entries = list(root.iterdir())
    except OSError:
        return found
    for child in entries[:24]:
        if not child.is_dir():
            continue
        for sub in (
            child / "_platform_specific" / plat_dir / "libwidevinecdm.so",
            child / "libwidevinecdm.so",
        ):
            if sub.is_file():
                found.append(sub)
    return found


def detect_widevine_candidates(
    data_dir: Path | None = None,
    home: Path | None = None,
    include_system: bool = True,
) -> list[WidevineCandidate]:
    """Detecta binários libwidevinecdm.so válidos já instalados no sistema ou no Brasa."""
    arch = host_arch_info()
    if arch is None:
        return []
    _, plat_dir, _ = arch
    user_home = Path(home) if home is not None else Path.home()
    roots: list[tuple[str, Path, bool]] = []
    if data_dir is not None:
        roots.append(("Brasa (local)", Path(data_dir) / "widevine", True))
    for label, rel in _USER_BROWSER_ROOTS:
        roots.append((label, user_home / rel, False))
    ff_root = user_home / ".mozilla" / "firefox"
    if ff_root.is_dir():
        try:
            for prof in list(ff_root.iterdir())[:12]:
                gmp = prof / "gmp-widevinecdm"
                if gmp.is_dir():
                    roots.append(("Firefox", gmp, False))
        except OSError:
            pass
    flatpak_root = user_home / ".var" / "app"
    if flatpak_root.is_dir():
        try:
            for app_dir in list(flatpak_root.iterdir())[:32]:
                if not app_dir.is_dir():
                    continue
                for sub in ("cache", "config"):
                    base = app_dir / sub
                    if not base.is_dir():
                        continue
                    try:
                        for inner in list(base.iterdir())[:12]:
                            wv = inner / "WidevineCdm"
                            if wv.is_dir():
                                roots.append((f"Flatpak ({app_dir.name})", wv, False))
                    except OSError:
                        continue
        except OSError:
            pass
    if include_system:
        for label, sys_dir in _SYSTEM_DIRS:
            roots.append((label, Path(sys_dir), False))

    seen: set[str] = set()
    candidates: list[WidevineCandidate] = []
    for source, root, managed in roots:
        for binary in _find_binaries_under(root, plat_dir):
            ok, _, info = validate_widevine_binary(binary)
            if not ok:
                continue
            real = info["path"]
            if real in seen:
                continue
            seen.add(real)
            candidates.append(WidevineCandidate(
                path=real,
                version=info["version"],
                source=source,
                codecs=info["codecs"],
                managed=managed,
            ))

    candidates.sort(key=lambda c: (c.managed, _version_tuple(c.version)), reverse=True)
    return candidates


def resolve_widevine_path(
    data_dir: Path | None = None,
    configured_path: str = "",
    home: Path | None = None,
    include_system: bool = True,
) -> WidevineCandidate | None:
    """Resolve o binário Widevine efetivo (manual ou detecção automática)."""
    if configured_path:
        ok, _, info = validate_widevine_binary(configured_path)
        if not ok:
            return None
        managed = bool(data_dir and Path(info["path"]).is_relative_to((Path(data_dir) / "widevine").resolve()))
        return WidevineCandidate(
            path=info["path"],
            version=info["version"],
            source="Brasa (local)" if managed else "Personalizado",
            codecs=info["codecs"],
            managed=managed,
        )
    found = detect_widevine_candidates(data_dir=data_dir, home=home, include_system=include_system)
    return found[0] if found else None


def configure_startup_widevine(
    data_dir: Path,
    home: Path | None = None,
    include_system: bool = True,
) -> str:
    """Lê preferencias.json (stdlib puro) e configura --widevine-path antes do QtWebEngine."""
    global _ACTIVE_WIDEVINE_PATH
    _ACTIVE_WIDEVINE_PATH = ""
    prefs_path = Path(data_dir) / "preferencias.json"
    try:
        data = json.loads(prefs_path.read_text(encoding="utf-8"))
    except (FileNotFoundError, OSError, ValueError):
        return ""
    if not isinstance(data, dict) or data.get("widevine") is not True:
        return ""
    raw_path = data.get("widevine_path", "")
    try:
        clean = validate_widevine_path_str(raw_path)
    except ValueError:
        return ""
    cand = resolve_widevine_path(data_dir, clean, home=home, include_system=include_system)
    if cand is None:
        return ""
    try:
        safe = validate_widevine_path_str(cand.path)
    except ValueError:
        return ""
    if not safe:
        return ""
    existing = os.environ.get("QTWEBENGINE_CHROMIUM_FLAGS", "").strip()
    flag = f'--widevine-path="{safe}"'
    os.environ["QTWEBENGINE_CHROMIUM_FLAGS"] = f"{existing} {flag}".strip() if existing else flag
    _ACTIVE_WIDEVINE_PATH = safe
    return safe


def active_widevine_path() -> str:
    """Retorna o caminho Widevine carregado nesta sessão do processo, se houver."""
    if _ACTIVE_WIDEVINE_PATH:
        return _ACTIVE_WIDEVINE_PATH
    flags = os.environ.get("QTWEBENGINE_CHROMIUM_FLAGS", "")
    match = re.search(r'--widevine-path=(?:"([^"]+)"|(\S+))', flags)
    return (match.group(1) or match.group(2)) if match else ""


def install_widevine_from_path(src_path: Path | str, data_dir: Path) -> WidevineCandidate:
    """Valida e instala/seleciona Widevine a partir de .so, pasta, .crx ou .zip."""
    arch = host_arch_info()
    if arch is None:
        raise WidevineError(f"Arquitetura {platform.machine()} não suportada pelo Widevine.")
    _, plat_dir, _ = arch
    src = Path(src_path)
    if not src.exists():
        raise WidevineError("Arquivo ou pasta não encontrado.")

    if src.is_dir():
        bins = _find_binaries_under(src, plat_dir)
        for cand in bins:
            ok, _, info = validate_widevine_binary(cand)
            if ok:
                return WidevineCandidate(
                    path=info["path"], version=info["version"],
                    source="Personalizado", codecs=info["codecs"], managed=False,
                )
        raise WidevineError("Nenhum binário libwidevinecdm.so compatível encontrado na pasta.")

    if src.suffix.lower() in (".crx", ".zip"):
        with tempfile.TemporaryDirectory(prefix="brasa-wv-") as tmp:
            unpacked = extract_crx_or_zip(src, Path(tmp))
            bins = _find_binaries_under(unpacked, plat_dir)
            if not bins:
                for p in unpacked.rglob("libwidevinecdm.so"):
                    if p.is_file():
                        bins.append(p)
            valid = None
            for b in bins:
                ok, _, info = validate_widevine_binary(b)
                if ok:
                    valid = (b, info)
                    break
            if valid is None:
                raise WidevineError("O pacote não contém um libwidevinecdm.so compatível com este sistema.")
            bin_file, info = valid
            return _install_managed_binary(bin_file, info, data_dir, plat_dir)

    ok, err, info = validate_widevine_binary(src)
    if not ok:
        raise WidevineError(err)
    return WidevineCandidate(
        path=info["path"], version=info["version"],
        source="Personalizado", codecs=info["codecs"], managed=False,
    )


def _install_managed_binary(
    bin_file: Path, info: dict, data_dir: Path, plat_dir: str
) -> WidevineCandidate:
    ver = re.sub(r"[^0-9A-Za-z._-]", "", info.get("version") or "") or "local"
    base = Path(data_dir) / "widevine"
    base.mkdir(parents=True, exist_ok=True, mode=0o700)
    dest_ver = base / ver
    staging = Path(tempfile.mkdtemp(prefix=".staging-", dir=base))
    try:
        target_dir = staging / "_platform_specific" / plat_dir
        target_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(bin_file, target_dir / "libwidevinecdm.so")
        os.chmod(target_dir / "libwidevinecdm.so", 0o700)
        for m in (
            bin_file.parent / "manifest.json",
            bin_file.parent.parent.parent / "manifest.json",
        ):
            if m.is_file() and m.stat().st_size <= 262144:
                shutil.copy2(m, staging / "manifest.json")
                break
        if dest_ver.exists():
            shutil.rmtree(dest_ver)
        staging.rename(dest_ver)
    except Exception:
        shutil.rmtree(staging, ignore_errors=True)
        raise
    final_bin = (dest_ver / "_platform_specific" / plat_dir / "libwidevinecdm.so").resolve()
    ok, err, final_info = validate_widevine_binary(final_bin)
    if not ok:
        raise WidevineError(err)
    return WidevineCandidate(
        path=final_info["path"], version=final_info["version"],
        source="Brasa (local)", codecs=final_info["codecs"], managed=True,
    )


def _is_allowed_download_url(url: str) -> bool:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme == "https" and bool(parsed.hostname):
        return True
    if parsed.scheme == "http" and parsed.hostname in ("127.0.0.1", "localhost", "::1"):
        return True
    return False


class _SafeWidevineRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        resolved = urllib.parse.urljoin(req.full_url, newurl)
        if not _is_allowed_download_url(resolved):
            raise WidevineError("Redirecionamento inseguro bloqueado ao baixar o Widevine.")
        return super().redirect_request(req, fp, code, msg, headers, resolved)


def download_official_widevine(
    data_dir: Path,
    chromium_version: str = "140.0.0.0",
    *,
    cancel_event: Event | None = None,
    progress_cb=None,
    update_url: str = WIDEVINE_UPDATE_URL,
) -> WidevineCandidate:
    """Baixa o Widevine CDM oficial do Google via Omaha JSON com verificação SHA-256."""
    arch = host_arch_info()
    if arch is None:
        raise WidevineError(f"Arquitetura {platform.machine()} não suportada pelo Widevine.")
    omaha_arch, _, _ = arch
    if not _is_allowed_download_url(update_url):
        raise WidevineError("URL de atualização do Widevine inválida.")

    payload = {
        "request": {
            "@os": "linux",
            "@updater": "brasa-widevine",
            "acceptformat": "crx3,download",
            "apps": [{
                "appid": WIDEVINE_APP_ID,
                "installsource": "ondemand",
                "updatecheck": {},
                "version": _INSTALLED_VERSION_FLOOR,
            }],
            "dedup": "cr",
            "ismachine": False,
            "arch": omaha_arch,
            "os": {"arch": omaha_arch, "platform": "linux"},
            "protocol": "4.0",
            "updaterversion": chromium_version or "140.0.0.0",
        }
    }
    opener = urllib.request.build_opener(_SafeWidevineRedirect())
    req = urllib.request.Request(
        update_url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "User-Agent": "Brasa/0.1"},
        method="POST",
    )
    if progress_cb:
        progress_cb("Consultando versão oficial do Google Widevine…")
    try:
        with opener.open(req, timeout=15) as resp:
            raw_text = resp.read(262144).decode("utf-8", "replace")
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise WidevineError(f"Falha ao consultar servidor do Google: {exc}") from exc

    if cancel_event and cancel_event.is_set():
        raise WidevineError("Download cancelado.")

    body = raw_text.lstrip()
    if body.startswith(_XSSI_PREFIX):
        body = body[len(_XSSI_PREFIX):].lstrip()
    try:
        parsed = json.loads(body)
    except ValueError as exc:
        raise WidevineError("Resposta inválida do servidor do Google Widevine.") from exc

    apps = parsed.get("response", {}).get("apps", [])
    app_entry = apps[0] if apps and isinstance(apps[0], dict) else {}
    updatecheck = app_entry.get("updatecheck", {}) if app_entry.get("status") == "ok" else {}
    if updatecheck.get("status") != "ok":
        if updatecheck.get("status") == "noupdate":
            raise WidevineError("O Google não disponibiliza pacote Linux Widevine para esta arquitetura.")
        raise WidevineError("O Google não retornou um pacote Widevine disponível.")

    urls: list[str] = []
    expected_sha256 = ""
    for pipe in updatecheck.get("pipelines", []):
        for op in pipe.get("operations", []):
            if op.get("type") == "download":
                for u in op.get("urls", []):
                    cand_url = u.get("url", "")
                    if isinstance(cand_url, str) and _is_allowed_download_url(cand_url):
                        urls.append(cand_url)
                out = op.get("out", {})
                if isinstance(out, dict) and isinstance(out.get("sha256"), str):
                    expected_sha256 = out["sha256"].strip().lower()

    if not urls or not re.fullmatch(r"[0-9a-f]{64}", expected_sha256):
        raise WidevineError("Metadados de download ou hash SHA-256 ausentes na resposta do Google.")

    version = str(updatecheck.get("nextversion") or "oficial")
    with tempfile.TemporaryDirectory(prefix="brasa-wv-dl-") as tmp:
        crx_path = Path(tmp) / "widevine.crx"
        last_err: Exception | None = None
        for dl_url in urls[:4]:
            if cancel_event and cancel_event.is_set():
                raise WidevineError("Download cancelado.")
            if progress_cb:
                progress_cb(f"Baixando Widevine {version}…")
            try:
                dl_req = urllib.request.Request(dl_url, headers={"User-Agent": "Brasa/0.1"})
                digest = hashlib.sha256()
                total = 0
                with opener.open(dl_req, timeout=30) as resp, crx_path.open("wb") as out_f:
                    while chunk := resp.read(65536):
                        if cancel_event and cancel_event.is_set():
                            raise WidevineError("Download cancelado.")
                        total += len(chunk)
                        if total > _MAX_ARCHIVE_BYTES:
                            raise WidevineError("Pacote Widevine excedeu o limite de tamanho.")
                        digest.update(chunk)
                        out_f.write(chunk)
                if not hmac.compare_digest(digest.hexdigest().lower(), expected_sha256):
                    raise WidevineError("Falha na verificação SHA-256 do pacote Widevine.")
                if progress_cb:
                    progress_cb("Verificando e instalando Widevine…")
                return install_widevine_from_path(crx_path, data_dir)
            except WidevineError:
                raise
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                last_err = exc
                continue
        raise WidevineError(f"Não foi possível baixar o pacote Widevine: {last_err}")


_EME_PROBE_JS = """(() => {
    (async () => {
        const out = {
            secure: Boolean(window.isSecureContext),
            hasEME: typeof navigator.requestMediaKeySystemAccess === "function",
            codecs: {},
            widevine: {},
            clearkey: false,
        };
        const v = document.createElement("video");
        for (const [k, mime] of [
            ["H.264", 'video/mp4; codecs="avc1.42E01E"'],
            ["AAC", 'audio/mp4; codecs="mp4a.40.2"'],
            ["VP9", 'video/webm; codecs="vp9"'],
            ["AV1", 'video/mp4; codecs="av01.0.04M.08"'],
            ["Opus", 'audio/webm; codecs="opus"'],
        ]) {
            out.codecs[k] = v.canPlayType(mime) || "não";
        }
        try {
            const ck = await navigator.requestMediaKeySystemAccess("org.w3.clearkey", [{
                initDataTypes: ["cenc", "webm"],
                videoCapabilities: [{contentType: 'video/webm; codecs="vp9"'}],
            }]);
            const mk = await ck.createMediaKeys();
            out.clearkey = Boolean(mk);
        } catch {}
        for (const [label, cfg] of [
            ["H.264 + Widevine", [{
                initDataTypes: ["cenc"],
                videoCapabilities: [{contentType: 'video/mp4; codecs="avc1.42E01E"', robustness: "SW_SECURE_CRYPTO"}],
                audioCapabilities: [{contentType: 'audio/mp4; codecs="mp4a.40.2"', robustness: "SW_SECURE_CRYPTO"}],
            }]],
            ["VP9 + Widevine", [{
                initDataTypes: ["cenc", "webm"],
                videoCapabilities: [{contentType: 'video/webm; codecs="vp9"', robustness: "SW_SECURE_CRYPTO"}],
                audioCapabilities: [{contentType: 'audio/webm; codecs="opus"', robustness: "SW_SECURE_CRYPTO"}],
            }]],
        ]) {
            try {
                const access = await navigator.requestMediaKeySystemAccess("com.widevine.alpha", cfg);
                const keys = await access.createMediaKeys();
                const sess = keys.createSession("temporary");
                out.widevine[label] = {ok: Boolean(keys && sess)};
            } catch (e) {
                out.widevine[label] = {ok: false, err: String(e && e.name ? e.name : e)};
            }
        }
        window.__brasaWidevineProbe = JSON.stringify(out);
    })();
})();"""


@lru_cache(maxsize=1)
def _qt_widevine_classes():
    """Define classes Qt sob demanda para manter widevine.py livre de PySide6 no startup."""
    from http.server import BaseHTTPRequestHandler, HTTPServer
    from PySide6.QtCore import QObject, Qt, QTimer, QUrl, Signal
    from PySide6.QtWebEngineCore import QWebEnginePage, qWebEngineChromiumVersion
    from PySide6.QtWidgets import (
        QCheckBox, QComboBox, QDialog, QFileDialog, QFormLayout, QHBoxLayout,
        QLabel, QMessageBox, QPlainTextEdit, QPushButton, QVBoxLayout,
    )
    from shiboken6 import isValid

    class WidevineDownloadJob(QObject):
        progress = Signal(str)
        finished = Signal(object)
        failed = Signal(str)

        def __init__(self, data_dir: Path, parent=None):
            super().__init__(parent)
            self._data_dir = Path(data_dir)
            self._cancel = Event()

        def cancel(self):
            self._cancel.set()

        def start(self):
            ver = qWebEngineChromiumVersion()

            def worker():
                try:
                    cand = download_official_widevine(
                        self._data_dir,
                        chromium_version=ver,
                        cancel_event=self._cancel,
                        progress_cb=lambda msg: isValid(self) and self.progress.emit(msg),
                    )
                except (WidevineError, ValueError, OSError) as exc:
                    if isValid(self):
                        self.failed.emit(str(exc))
                    return
                if isValid(self):
                    self.finished.emit(cand)

            Thread(target=worker, daemon=True).start()

    class _ProbeHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            body = b"<!doctype html><html><head><meta charset='utf-8'></head><body></body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            try:
                self.wfile.write(body)
            except OSError:
                pass

        def log_message(self, *_args):
            pass

    class WidevineDialog(QDialog):
        notice = Signal(str)

        def __init__(self, data_dir: Path, options_getter, profile_getter, on_save, parent=None):
            super().__init__(parent)
            self._data_dir = Path(data_dir)
            self._options_getter = options_getter
            self._profile_getter = profile_getter
            self._on_save = on_save
            self._job: WidevineDownloadJob | None = None
            self._probe_page: QWebEnginePage | None = None
            self._probe_server: HTTPServer | None = None
            self._probe_timer: QTimer | None = None
            self._candidates: list[WidevineCandidate] = []
            self.setWindowTitle("DRM Widevine (mídia protegida)")
            self.setMinimumWidth(560)

            box = QVBoxLayout(self)
            box.setContentsMargins(22, 18, 22, 18)
            box.setSpacing(12)

            title = QLabel("DRM Widevine")
            title.setStyleSheet("font-size:18px; font-weight:650;")
            box.addWidget(title)

            self.status_label = QLabel()
            self.status_label.setWordWrap(True)
            self.status_label.setTextFormat(Qt.TextFormat.PlainText)
            self.status_label.setStyleSheet("color:#d8d8e6; font-size:12px;")
            box.addWidget(self.status_label)

            self.enabled_check = QCheckBox(
                "Ativar DRM Widevine para streaming protegido (Netflix, Spotify, Prime Video…)"
            )
            box.addWidget(self.enabled_check)

            form = QFormLayout()
            form.setHorizontalSpacing(16)
            form.setVerticalSpacing(10)
            self.source_combo = QComboBox()
            form.addRow("Binário Widevine", self.source_combo)
            box.addLayout(form)

            actions = QHBoxLayout()
            actions.setSpacing(8)
            self.pick_btn = QPushButton("Selecionar arquivo…")
            self.pick_btn.setAutoDefault(False)
            self.pick_btn.clicked.connect(self._pick_file)
            self.download_btn = QPushButton("Baixar oficial do Google")
            self.download_btn.setAutoDefault(False)
            self.download_btn.clicked.connect(self._download_official)
            self.rescan_btn = QPushButton("Redetectar")
            self.rescan_btn.setAutoDefault(False)
            self.rescan_btn.clicked.connect(self._refresh)
            actions.addWidget(self.pick_btn)
            actions.addWidget(self.download_btn)
            actions.addWidget(self.rescan_btn)
            actions.addStretch()
            box.addLayout(actions)

            self.progress_label = QLabel()
            self.progress_label.setWordWrap(True)
            self.progress_label.setStyleSheet("color:#ffba7a; font-size:12px;")
            self.progress_label.hide()
            box.addWidget(self.progress_label)

            probe_row = QHBoxLayout()
            probe_head = QLabel("Diagnóstico EME / Codecs nesta sessão")
            probe_head.setStyleSheet("font-weight:600;")
            self.probe_btn = QPushButton("Testar DRM agora")
            self.probe_btn.setAutoDefault(False)
            self.probe_btn.clicked.connect(self.run_probe)
            probe_row.addWidget(probe_head)
            probe_row.addStretch()
            probe_row.addWidget(self.probe_btn)
            box.addLayout(probe_row)

            self.probe_out = QPlainTextEdit()
            self.probe_out.setReadOnly(True)
            self.probe_out.setMaximumHeight(140)
            self.probe_out.setPlaceholderText(
                "Clique em “Testar DRM agora” para verificar com.widevine.alpha e codecs de vídeo/áudio."
            )
            box.addWidget(self.probe_out)

            note = QLabel(
                "O Widevine CDM é um módulo proprietário do Google (não distribuído com o Brasa). "
                "O Chromium carrega o módulo apenas na inicialização: após ativar, desativar ou "
                "trocar o binário, feche e abra o Brasa novamente."
            )
            note.setWordWrap(True)
            note.setStyleSheet("color:#bcbccc; font-size:12px;")
            box.addWidget(note)

            footer = QHBoxLayout()
            footer.addStretch()
            close_btn = QPushButton("Fechar")
            close_btn.setAutoDefault(False)
            close_btn.clicked.connect(self.reject)
            save_btn = QPushButton("Salvar")
            save_btn.setProperty("primary", True)
            save_btn.setDefault(True)
            save_btn.clicked.connect(self._save)
            footer.addWidget(close_btn)
            footer.addWidget(save_btn)
            box.addLayout(footer)

            self._refresh()

        def present(self):
            self._refresh()
            self.show()
            self.raise_()
            self.activateWindow()

        def _refresh(self, select_path: str | None = None):
            opts = self._options_getter()
            enabled = bool(opts.get("widevine", False))
            configured = str(opts.get("widevine_path", "") or "")
            if select_path is not None:
                configured = select_path
            self.enabled_check.setChecked(enabled)
            self._candidates = detect_widevine_candidates(self._data_dir)
            self.source_combo.clear()
            if self._candidates:
                best = self._candidates[0]
                self.source_combo.addItem(
                    f"Detecção automática ({best.source} · v{best.version})", ""
                )
            else:
                self.source_combo.addItem("Detecção automática (nenhum binário encontrado)", "")
            for cand in self._candidates:
                self.source_combo.addItem(
                    f"{cand.source} · v{cand.version} — {cand.path}", cand.path
                )
            if configured:
                idx = self.source_combo.findData(configured)
                if idx < 0:
                    ok, _, info = validate_widevine_binary(configured)
                    label = (
                        f"Personalizado · v{info['version']} — {info['path']}"
                        if ok else f"Personalizado (inválido) — {configured}"
                    )
                    self.source_combo.addItem(label, configured)
                    idx = self.source_combo.count() - 1
                self.source_combo.setCurrentIndex(idx)
            else:
                self.source_combo.setCurrentIndex(0)

            active = active_widevine_path()
            resolved = resolve_widevine_path(self._data_dir, configured)
            if active:
                ok, _, info = validate_widevine_binary(active)
                ver = f"v{info['version']}" if ok else "carregado"
                session_line = f"Sessão atual: Widevine ATIVO ({ver} · {active})"
            else:
                session_line = "Sessão atual: Widevine DESATIVADO."
            if enabled and resolved and active != resolved.path:
                session_line += "\nReinicie o Brasa para ativar o binário configurado."
            elif not enabled and active:
                session_line += "\nReinicie o Brasa para desativar o Widevine."
            elif enabled and not resolved:
                session_line += "\nNenhum libwidevinecdm.so válido encontrado — selecione um arquivo ou baixe do Google."
            self.status_label.setText(session_line)

        def _pick_file(self):
            chosen, _ = QFileDialog.getOpenFileName(
                self, "Selecionar libwidevinecdm.so ou pacote Widevine",
                str(Path.home()),
                "Widevine CDM (libwidevinecdm.so *.crx *.zip);;Todos os arquivos (*)",
            )
            if not chosen:
                return
            try:
                cand = install_widevine_from_path(Path(chosen), self._data_dir)
            except (WidevineError, ValueError, OSError) as exc:
                QMessageBox.warning(self, "DRM Widevine", str(exc))
                return
            self.enabled_check.setChecked(True)
            self._refresh(select_path=cand.path)
            self.notice.emit(f"Widevine v{cand.version} pronto. Salve e reinicie o Brasa.")

        def _download_official(self):
            if self._job is not None:
                return
            confirm = QMessageBox.question(
                self,
                "Baixar Google Widevine CDM",
                "O Brasa baixará o módulo proprietário Widevine CDM diretamente dos servidores "
                "oficiais do Google (com verificação SHA-256) para a pasta do perfil.\n\nContinuar?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if confirm != QMessageBox.StandardButton.Yes:
                return
            self.download_btn.setEnabled(False)
            self.pick_btn.setEnabled(False)
            self.progress_label.setText("Iniciando download do Google Widevine…")
            self.progress_label.show()
            job = WidevineDownloadJob(self._data_dir, self)
            self._job = job
            job.progress.connect(self.progress_label.setText)
            job.finished.connect(self._on_download_ok)
            job.failed.connect(self._on_download_fail)
            job.start()

        def _on_download_ok(self, cand: WidevineCandidate):
            if self._job is not None:
                self._job.deleteLater()
                self._job = None
            self.download_btn.setEnabled(True)
            self.pick_btn.setEnabled(True)
            self.progress_label.hide()
            self.enabled_check.setChecked(True)
            self._refresh(select_path=cand.path)
            self.notice.emit(f"Widevine v{cand.version} baixado. Salve e reinicie o Brasa.")

        def _on_download_fail(self, err: str):
            if self._job is not None:
                self._job.deleteLater()
                self._job = None
            self.download_btn.setEnabled(True)
            self.pick_btn.setEnabled(True)
            self.progress_label.hide()
            QMessageBox.warning(self, "Baixar Widevine", err)

        def _save(self):
            enabled = self.enabled_check.isChecked()
            selected = str(self.source_combo.currentData() or "")
            if selected:
                ok, err, _ = validate_widevine_binary(selected)
                if not ok:
                    QMessageBox.warning(self, "DRM Widevine", f"Binário inválido: {err}")
                    return
            opts = {**self._options_getter(), "widevine": enabled, "widevine_path": selected}
            self._on_save(opts)
            active = active_widevine_path()
            resolved = resolve_widevine_path(self._data_dir, selected) if enabled else None
            target = resolved.path if resolved else ""
            if target != active:
                self.notice.emit("Configuração DRM salva. Feche e abra o Brasa novamente para aplicar.")
            else:
                self.notice.emit("Configuração DRM Widevine salva.")
            self.accept()

        def _stop_probe(self):
            if self._probe_timer is not None:
                self._probe_timer.stop()
                self._probe_timer.deleteLater()
                self._probe_timer = None
            if self._probe_page is not None:
                if isValid(self._probe_page):
                    self._probe_page.triggerAction(QWebEnginePage.WebAction.Stop)
                    self._probe_page.deleteLater()
                self._probe_page = None
            if self._probe_server is not None:
                srv = self._probe_server
                self._probe_server = None
                def _close_srv(s=srv):
                    s.shutdown()
                    s.server_close()
                Thread(target=_close_srv, daemon=True).start()
            if isValid(self) and isValid(self.probe_btn):
                self.probe_btn.setEnabled(True)

        def run_probe(self):
            self._stop_probe()
            self.probe_btn.setEnabled(False)
            self.probe_out.setPlainText("Executando diagnóstico EME/Widevine no Qt WebEngine…")
            try:
                srv = HTTPServer(("127.0.0.1", 0), _ProbeHandler)
            except OSError as exc:
                self.probe_out.setPlainText(f"Não foi possível iniciar o teste local: {exc}")
                self.probe_btn.setEnabled(True)
                return
            self._probe_server = srv
            port = srv.server_address[1]
            Thread(target=srv.serve_forever, daemon=True).start()
            profile = self._profile_getter()
            page = QWebEnginePage(profile, self)
            self._probe_page = page
            attempts = {"n": 0}

            def poll():
                if not isValid(self) or self._probe_page is not page:
                    return
                attempts["n"] += 1
                if attempts["n"] > 45:
                    self.probe_out.setPlainText("Tempo esgotado no diagnóstico EME.")
                    self._stop_probe()
                    return

                def on_val(raw):
                    if not isValid(self) or self._probe_page is not page:
                        return
                    if not raw:
                        return
                    self._stop_probe()
                    self._render_probe_result(str(raw))

                page.runJavaScript("window.__brasaWidevineProbe || ''", on_val)

            def on_loaded(ok):
                if not isValid(self) or self._probe_page is not page:
                    return
                if not ok:
                    self.probe_out.setPlainText("Falha ao carregar contexto local de teste.")
                    self._stop_probe()
                    return
                page.runJavaScript(_EME_PROBE_JS)
                timer = QTimer(self)
                timer.setInterval(100)
                timer.timeout.connect(poll)
                timer.start()
                self._probe_timer = timer

            page.loadFinished.connect(on_loaded)
            page.load(QUrl(f"http://localhost:{port}/"))

        def _render_probe_result(self, raw: str):
            try:
                data = json.loads(raw)
            except ValueError:
                self.probe_out.setPlainText("Resposta inválida do diagnóstico.")
                return
            lines = []
            wv = data.get("widevine", {})
            any_wv = any(isinstance(v, dict) and v.get("ok") for v in wv.values())
            lines.append(
                "Widevine (com.widevine.alpha): ATIVO E FUNCIONAL"
                if any_wv else
                "Widevine (com.widevine.alpha): INATIVO nesta sessão"
            )
            for label, res in wv.items():
                if isinstance(res, dict) and res.get("ok"):
                    lines.append(f"  ✓ {label}: MediaKeys + sessão temporária OK")
                else:
                    err = res.get("err", "indisponível") if isinstance(res, dict) else "indisponível"
                    lines.append(f"  ✗ {label}: {err}")
            codecs = data.get("codecs", {})
            codec_summary = ", ".join(f"{k}={v}" for k, v in codecs.items())
            lines.append(f"Codecs HTML5: {codec_summary}")
            lines.append(f"ClearKey EME: {'OK' if data.get('clearkey') else 'indisponível'}")
            self.probe_out.setPlainText("\n".join(lines))

        def _cleanup(self):
            self._stop_probe()
            if self._job is not None:
                self._job.cancel()

        def done(self, result):
            self._cleanup()
            super().done(result)

        def closeEvent(self, event):
            self._cleanup()
            super().closeEvent(event)

    return WidevineDialog


def create_widevine_dialog(data_dir: Path, options_getter, profile_getter, on_save, parent=None):
    """Cria o diálogo de configuração e diagnóstico DRM Widevine sob demanda."""
    cls = _qt_widevine_classes()
    return cls(data_dir, options_getter, profile_getter, on_save, parent)
