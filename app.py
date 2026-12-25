#!/usr/bin/env python3
"""Brasa for Linux."""
import hashlib
import json
import os
from pathlib import Path
import signal
import socket
import sqlite3
import stat
import sys
import tempfile
from time import sleep

# Isolate the browser from development flags inherited from the desktop session.
for variable in ("QTWEBENGINE_CHROMIUM_FLAGS", "QTWEBENGINE_DISABLE_SANDBOX",
                 "QTWEBENGINE_REMOTE_DEBUGGING"):
    os.environ.pop(variable, None)

_IPC_MAX = 65536
_IPC_MAX_ARGS = 20


def _app_data_dir():
    xdg = os.environ.get("XDG_DATA_HOME", "")
    base = Path(xdg) if xdg and os.path.isabs(xdg) else Path.home() / ".local" / "share"
    return base / "Brasa"


def _private_dir(directory):
    try:
        st = os.stat(directory)
    except OSError:
        return False
    return stat.S_ISDIR(st.st_mode) and st.st_uid == os.geteuid() and not (st.st_mode & 0o077)


def instance_socket(path):
    digest = hashlib.sha256(str(path.resolve()).encode()).hexdigest()[:16]
    runtime = os.environ.get("XDG_RUNTIME_DIR", "")
    if runtime and os.path.isabs(runtime) and _private_dir(runtime):
        candidate = str(Path(runtime) / f"brasa-{digest}.sock")
        if len(candidate.encode()) < 100:
            return candidate
    local = str(path / "instancia.sock")
    if len(local.encode()) < 100:
        return local
    fallback = Path(tempfile.gettempdir()) / f"brasa-{os.geteuid()}"
    try:
        fallback.mkdir(mode=0o700, exist_ok=True)
    except OSError:
        return ""
    if not _private_dir(fallback):
        return ""
    candidate = str(fallback / f"{digest}.sock")
    return candidate if len(candidate.encode()) < 100 else ""


def forward_args(sock_name, args, attempts=4):
    if not sock_name:
        return False
    payload = json.dumps(list(args)[:_IPC_MAX_ARGS], ensure_ascii=False).encode("utf-8") + b"\n"
    if len(payload) > _IPC_MAX:
        return False
    for i in range(attempts):
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                sock.settimeout(1.0)
                sock.connect(sock_name)
                sock.sendall(payload)
                return sock.recv(16).startswith(b"ok")
        except OSError:
            if i + 1 < attempts:
                sleep(0.15)
    return False


# Fast-path: forward CLI URLs to an already-running Brasa before importing QtWebEngine.
if __name__ == "__main__":
    os.umask(0o077)
    if forward_args(instance_socket(_app_data_dir()), sys.argv[1:], attempts=1):
        sys.exit(0)

from PySide6.QtCore import (
    QCoreApplication, QEvent, QLibraryInfo, QLockFile, QSocketNotifier, QStandardPaths, QTimer,
    QTranslator,
)
from PySide6.QtGui import QFont
from PySide6.QtNetwork import QLocalServer
from PySide6.QtWidgets import QApplication, QMessageBox
from shiboken6 import isValid

from browser import Browser
from engine import address
from widevine import configure_startup_widevine


def application():
    app = QApplication([sys.argv[0]])
    app.setApplicationName("Brasa")
    app.setDesktopFileName("brasa")
    app.setApplicationVersion("0.1.0")
    app.setStyle("Fusion")
    font = QFont("Noto Sans")
    font.setPixelSize(13)
    app.setFont(font)
    translations = QLibraryInfo.path(QLibraryInfo.LibraryPath.TranslationsPath)
    for name in ("qtbase_pt_BR", "qtwebengine_pt_BR"):
        translator = QTranslator(app)
        if translator.load(name, translations):
            app.installTranslator(translator)
    return app


def open_args(window, args, replace_initial=True):
    temporary = False
    targets = []
    parse_flags = True
    for arg in args:
        if parse_flags and arg == "--":
            parse_flags = False
        elif parse_flags and arg in ("--temporaria", "--temporary"):
            temporary = True
        else:
            targets.append(arg)
    initial = window.current if (replace_initial and window.strip.count()) else None
    expires = window._temp_expiry() if temporary else None
    valid = []
    for target in targets:
        try:
            address(target, window.options["provider"])
        except ValueError as e:
            window.message(str(e))
            continue
        valid.append(target)
    if valid:
        for target in valid[:-1]:
            window.open_tab(target, expires=expires, background=True)
        window.open_tab(valid[-1], expires=expires, background=False)
        if initial and window._tab_index(initial) >= 0:
            window.remove(initial)
    elif temporary:
        tab = window.temporary()
        if initial and initial is not tab and window._tab_index(initial) >= 0:
            window.remove(initial)
    if window.strip.count() == 0:
        window.new_tab()


def listen_instance(sock_name, window):
    if not sock_name:
        return None
    QLocalServer.removeServer(sock_name)
    server = QLocalServer(window)
    server.setSocketOptions(QLocalServer.SocketOption.UserAccessOption)
    if not server.listen(sock_name):
        server.deleteLater()
        return None

    def handle(conn):
        buf = bytearray()
        done = False
        timeout = QTimer(conn, singleShot=True)

        def finish(raw=None):
            nonlocal done
            if done:
                return
            done = True
            if isValid(timeout):
                timeout.stop()
            valid = isValid(conn)
            if raw is not None and valid:
                try:
                    items = json.loads(raw.decode("utf-8"))
                except (UnicodeDecodeError, ValueError):
                    items = None
                if (isinstance(items, list) and len(items) <= _IPC_MAX_ARGS
                        and all(isinstance(x, str) and len(x) <= 4096 for x in items)):
                    conn.write(b"ok\n")
                    conn.flush()
                    if conn.bytesToWrite():
                        conn.waitForBytesWritten(300)
                    if not window.closing:
                        if window.isMinimized():
                            window.showNormal()
                        window.show()
                        window.raise_()
                        window.activateWindow()
                        open_args(window, items, replace_initial=False)
            if valid:
                conn.disconnectFromServer()
                conn.deleteLater()

        def on_read():
            if not isValid(conn):
                return
            buf.extend(bytes(conn.readAll()))
            if len(buf) > _IPC_MAX:
                finish(None)
            elif b"\n" in buf:
                finish(bytes(buf.split(b"\n", 1)[0]))

        conn.readyRead.connect(on_read)
        conn.disconnected.connect(lambda: finish(bytes(buf)) if buf else finish(None))
        timeout.timeout.connect(lambda: finish(None))
        timeout.start(1500)
        if conn.bytesAvailable():
            on_read()

    def accept():
        while (conn := server.nextPendingConnection()) is not None:
            handle(conn)

    server.newConnection.connect(accept)
    return server


def main():
    os.umask(0o077)
    configure_startup_widevine(_app_data_dir())
    app = application()
    path = Path(QStandardPaths.writableLocation(QStandardPaths.AppDataLocation))
    sock_name = None
    try:
        path.mkdir(parents=True, exist_ok=True, mode=0o700)
        sock_name = instance_socket(path)
        lock = QLockFile(str(path / "sessao.lock"))
        if not lock.tryLock(100):
            if forward_args(sock_name, sys.argv[1:]):
                return 0
            QMessageBox.information(None, "Brasa", "O perfil já está aberto ou não está disponível.")
            return 1
        window = Browser(path, start_home=not bool(sys.argv[1:]))
    except (OSError, sqlite3.Error, RuntimeError, TypeError, ValueError) as error:
        QMessageBox.critical(None, "Brasa", f"Não foi possível iniciar o navegador.\n{error}")
        return 1
    server = listen_instance(sock_name, window)
    if screen := app.primaryScreen():
        size = screen.availableGeometry().size()
        window.resize(min(1320, int(size.width() * .93)), min(840, int(size.height() * .91)))
    if sys.argv[1:]:
        # Start loading CLI targets before show() so Home wallpaper decode is skipped.
        open_args(window, sys.argv[1:], replace_initial=not window.restored)
    window.show()
    r_fd, w_fd = os.pipe()
    os.set_blocking(r_fd, False)
    os.set_blocking(w_fd, False)
    prev_fd = signal.set_wakeup_fd(w_fd, warn_on_full_buffer=False)
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: None)
    notifier = QSocketNotifier(r_fd, QSocketNotifier.Type.Read, app)

    def handle_signal():
        try:
            os.read(r_fd, 64)
        except OSError:
            pass
        window.close()

    notifier.activated.connect(handle_signal)
    try:
        result = app.exec()
    finally:
        notifier.setEnabled(False)
        signal.set_wakeup_fd(prev_fd)
        os.close(r_fd)
        os.close(w_fd)
    if server:
        server.close()
    QCoreApplication.sendPostedEvents(None, QEvent.DeferredDelete)
    return result


if __name__ == "__main__":
    sys.exit(main())
