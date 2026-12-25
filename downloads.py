"""Downloads do Brasa. A lista existe somente durante esta sessão."""

from collections import deque
import os
import re
from pathlib import Path
from time import monotonic

from PySide6.QtCore import QStandardPaths, Qt, QTimer, QUrl, Signal, Slot
from PySide6.QtGui import QDesktopServices
from PySide6.QtWebEngineCore import QWebEngineDownloadRequest
from PySide6.QtWidgets import (
    QDialog, QFileDialog, QFrame, QHBoxLayout, QLabel, QProgressBar,
    QPushButton, QScrollArea, QSizePolicy, QVBoxLayout, QWidget,
)
from shiboken6 import isValid

State = QWebEngineDownloadRequest.DownloadState
_MAX_QUEUED = 20


def _safe_name(raw: str) -> str:
    name = Path(raw.replace("\\", "/")).name
    name = re.sub(r"[\x00-\x1f\x7f/\\\u202a-\u202e\u2066-\u2069]", "", name)
    name = name.lstrip(".").strip()
    if not name or name in (".", ".."):
        return "download"
    if len(name) > 180:
        p = Path(name)
        suffix = p.suffix[:32]
        stem = p.stem[:max(1, 180 - len(suffix))] or "download"
        name = stem + suffix
    return name


def _unique_path(folder: Path, name: str, reserved: set[Path]) -> Path:
    p = Path(name)
    stem, suffix = (p.stem, p.suffix) if p.suffix and len(p.suffix) <= 16 else (name, "")
    candidate = folder / name
    n = 1
    while (candidate in reserved or candidate.exists()
           or candidate.with_name(candidate.name + ".crdownload").exists()):
        candidate = folder / f"{stem} ({n}){suffix}"
        n += 1
    return candidate


def _size(count):
    value = float(count)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1000 or unit == "TB":
            return f"{value:.1f} {unit}".replace(".0 ", " ").replace(".", ",")
        value /= 1000


def _button(text, callback):
    button = QPushButton(text)
    button.setAutoDefault(False)
    button.clicked.connect(callback)
    return button


class _FileName(QLabel):
    def __init__(self, path):
        super().__init__()
        self.filename = path.name
        self.setTextFormat(Qt.TextFormat.PlainText)
        self.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        self.setToolTip(str(path))
        self.setAccessibleName(path.name)
        font = self.font()
        font.setBold(True)
        self.setFont(font)

    def resizeEvent(self, event):
        super().resizeEvent(event)
        text = self.fontMetrics().elidedText(
            self.filename, Qt.TextElideMode.ElideMiddle, self.width()
        )
        self.setText(text)


class _Transfer(QFrame):
    changed = Signal()
    completed = Signal(str)

    def __init__(self, request, path, parent):
        super().__init__(parent)
        self.request = request
        self.profile = request.parent()
        self.path = path
        self._notified = False

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 10, 0, 10)
        top = QHBoxLayout()
        top.addWidget(_FileName(path), 1)
        if self.profile.isOffTheRecord():
            top.addWidget(QLabel("Privado"))
        self.pause = _button("Pausar", self.toggle_pause)
        self.cancel = _button("Cancelar", request.cancel)
        self.open_btn = _button("Abrir arquivo", self.open_file)
        self.folder = _button("Mostrar pasta", self.show_folder)
        for button in (self.pause, self.cancel, self.open_btn, self.folder):
            top.addWidget(button)
        layout.addLayout(top)
        self.bar = QProgressBar()
        self.bar.setTextVisible(False)
        self.bar.setFixedHeight(6)
        layout.addWidget(self.bar)
        self.status = QLabel()
        self.status.setTextFormat(Qt.TextFormat.PlainText)
        self.status.setWordWrap(True)
        layout.addWidget(self.status)

        self.last_bytes = request.receivedBytes()
        self.last_time = monotonic()
        self.speed = 0
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.refresh)
        self.timer.start(1000)
        request.receivedBytesChanged.connect(self.refresh)
        request.totalBytesChanged.connect(self.refresh)
        request.isPausedChanged.connect(self.refresh)
        request.stateChanged.connect(self.refresh)
        request.isFinishedChanged.connect(self.refresh)
        request.isFinishedChanged.connect(self.changed)
        request.destroyed.connect(self.detach)
        self.refresh()

    @Slot()
    def detach(self):
        self.timer.stop()
        self.request = None
        self.changed.emit()

    def open_file(self):
        if self.path.is_file():
            QDesktopServices.openUrl(QUrl.fromLocalFile(str(self.path)))

    def show_folder(self):
        folder = self.path.parent
        if folder.is_dir():
            QDesktopServices.openUrl(QUrl.fromLocalFile(str(folder)))

    def active(self):
        return self.request is not None and not self.request.isFinished()

    def toggle_pause(self):
        if self.request is None:
            return
        if self.request.isPaused() or self.request.state() == State.DownloadInterrupted:
            self.request.resume()
        else:
            self.request.pause()

    @Slot()
    def refresh(self):
        req = self.request
        if req is None:
            return
        current, total = req.receivedBytes(), req.totalBytes()
        state = req.state()
        if req.isFinished():
            self.timer.stop()
        completed = state == State.DownloadCompleted
        self.cancel.setVisible(self.active())
        self.pause.setVisible(self.active() and not req.isSavePageDownload())
        self.open_btn.setVisible(completed)
        self.folder.setVisible(completed)
        self.bar.setVisible(self.active())
        self.bar.setRange(0, 100 if total > 0 else 0)
        if total > 0:
            self.bar.setValue(min(100, current * 100 // total))
        if completed and not self._notified:
            self._notified = True
            self.completed.emit(self.path.name)

        now = monotonic()
        if now - self.last_time >= 0.8:
            self.speed = max(0, current - self.last_bytes) / (now - self.last_time)
            self.last_bytes, self.last_time = current, now

        info = _size(current)
        if total > 0 and current != total:
            info += f" de {_size(total)}"
        if state == State.DownloadCompleted:
            info = "Concluído  ·  " + info
        elif state == State.DownloadCancelled:
            info = "Cancelado"
        elif state == State.DownloadInterrupted:
            info = "Interrompido  ·  " + req.interruptReasonString()
            self.pause.setText("Retomar")
        elif req.isPaused():
            self.pause.setText("Retomar")
            info = "Em pausa  ·  " + info
        else:
            self.pause.setText("Pausar")
            if self.speed:
                info += f"  ·  {_size(self.speed)}/s"
                if total > current:
                    seconds = max(1, round((total - current) / self.speed))
                    eta = f"{seconds} s" if seconds < 60 else f"{round(seconds / 60)} min"
                    info += f"  ·  {eta} para terminar"
        self.status.setText(info)


class DownloadManager(QDialog):
    activeChanged = Signal(int)
    notice = Signal(str)

    def __init__(self, parent):
        super().__init__(parent)
        self.setWindowTitle("Downloads")
        self.resize(600, 420)
        self.setMinimumWidth(440)
        self.rows = []
        self.pending = None
        self.queue = deque()
        self.download_dir = ""
        self.ask_always = True
        self.count = 0

        layout = QVBoxLayout(self)
        layout.setContentsMargins(22, 18, 22, 18)
        header = QHBoxLayout()
        self.title = QLabel("Downloads")
        font = self.title.font()
        font.setPointSize(15)
        font.setBold(True)
        self.title.setFont(font)
        header.addWidget(self.title, 1)
        self.clear = _button("Limpar finalizados", self._clear)
        self.clear.setToolTip("Remove os itens da lista e mantém os arquivos no disco.")
        header.addWidget(self.clear)
        layout.addLayout(header)
        self.empty = QLabel("Nenhum download nesta sessão.")
        self.empty.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(self.empty, 1)

        self.scroll = QScrollArea()
        self.scroll.setFrameShape(QFrame.Shape.NoFrame)
        self.scroll.setWidgetResizable(True)
        body = QWidget()
        self.stack = QVBoxLayout(body)
        self.stack.setContentsMargins(0, 0, 10, 0)
        self.stack.addStretch()
        self.scroll.setWidget(body)
        layout.addWidget(self.scroll, 1)
        self._sync()

    def configure(self, directory="", ask=False):
        self.download_dir = directory or ""
        self.ask_always = bool(ask)

    def _target_dir(self, fallback=""):
        if self.download_dir:
            folder = Path(self.download_dir)
        else:
            loc = QStandardPaths.writableLocation(QStandardPaths.StandardLocation.DownloadLocation)
            folder = Path(loc) if loc else (Path(fallback) if fallback else Path.home() / "Downloads")
        try:
            folder.mkdir(parents=True, exist_ok=True)
        except OSError:
            return None
        return folder if folder.is_dir() and os.access(folder, os.W_OK) else None

    def present(self):
        self.show()
        self.raise_()
        self.activateWindow()

    def has_active(self):
        return bool(self.count or self.pending or self.queue)

    def _attach(self, request, path):
        row = _Transfer(request, path, self.scroll.widget())
        row.changed.connect(self._sync)
        row.completed.connect(lambda name: self.notice.emit(f"Download concluído: {name}"))
        self.rows.insert(0, row)
        self.stack.insertWidget(0, row)
        self._sync()
        if self.isVisible():
            self.scroll.verticalScrollBar().setValue(0)
        if row.active():
            self.notice.emit(f"Baixando {path.name}…")

    @Slot(QWebEngineDownloadRequest)
    def handle(self, request):
        profile = request.parent()
        path = Path(request.downloadDirectory()) / request.downloadFileName()
        # O Chromium já confirmou o destino ao salvar uma página completa.
        if request.state() != State.DownloadRequested:
            self._attach(request, path)
            return
        must_ask = self.ask_always or profile.isOffTheRecord()
        if not must_ask:
            folder = self._target_dir(request.downloadDirectory())
            if folder is not None:
                name = _safe_name(request.downloadFileName() or request.suggestedFileName())
                reserved = {row.path for row in self.rows if row.active()}
                path = _unique_path(folder, name, reserved)
                request.setDownloadDirectory(str(path.parent))
                request.setDownloadFileName(path.name)
                request.accept()
                self._attach(request, path)
                return
        if self.pending:
            if len(self.queue) >= _MAX_QUEUED:
                request.cancel()
            else:
                self.queue.append(request)
            return
        self._prompt(request)

    def _prompt(self, request):
        if not isValid(request) or request.state() != State.DownloadRequested:
            return
        profile = request.parent()
        title = "Salvar arquivo"
        if profile.isOffTheRecord():
            title += " privado (o arquivo ficará no disco)"
        dialog = QFileDialog(self.parentWidget(), title)
        dialog.setAcceptMode(QFileDialog.AcceptMode.AcceptSave)
        dialog.setLabelText(QFileDialog.DialogLabel.Accept, "Salvar")
        dialog.setLabelText(QFileDialog.DialogLabel.Reject, "Cancelar")
        dialog.setLabelText(QFileDialog.DialogLabel.FileName, "Nome do arquivo")
        dialog.setLabelText(QFileDialog.DialogLabel.LookIn, "Salvar em")
        dialog.setLabelText(QFileDialog.DialogLabel.FileType, "Tipo")
        dialog.setNameFilter("Todos os arquivos (*)")
        folder = self._target_dir(request.downloadDirectory())
        dialog.setDirectory(str(folder) if folder else request.downloadDirectory())
        dialog.selectFile(_safe_name(request.downloadFileName() or request.suggestedFileName()))
        self.pending = (profile, dialog)
        files = dialog.selectedFiles() if dialog.exec() else []
        self.pending = None
        dialog.deleteLater()
        if isValid(request) and request.state() == State.DownloadRequested:
            if not files:
                request.cancel()
            else:
                path = Path(files[0])
                request.setDownloadDirectory(str(path.parent))
                request.setDownloadFileName(path.name)
                request.accept()
                self._attach(request, path)
        if self.queue:
            QTimer.singleShot(0, self._drain_queue)

    def _drain_queue(self):
        while self.queue and not self.pending:
            req = self.queue.popleft()
            if isValid(req) and req.state() == State.DownloadRequested:
                self._prompt(req)
                return

    @Slot()
    def _sync(self):
        for row in self.rows[:]:
            if row.request is None:
                self._remove(row)
        count = sum(row.active() for row in self.rows)
        self.empty.setVisible(not self.rows)
        self.scroll.setVisible(bool(self.rows))
        self.clear.setEnabled(len(self.rows) > count)
        if count != self.count:
            self.count = count
            self.title.setText(f"Downloads ({count})" if count else "Downloads")
            self.activeChanged.emit(count)

    def _remove(self, row):
        self.rows.remove(row)
        self.stack.removeWidget(row)
        row.hide()
        row.deleteLater()
        if row.active():
            row.request.cancel()
        if row.request is not None:
            row.request.deleteLater()

    def _clear(self):
        for row in self.rows[:]:
            if not row.active():
                self._remove(row)
        self._sync()

    def cancel_all(self):
        while self.queue:
            req = self.queue.popleft()
            if isValid(req) and req.state() == State.DownloadRequested:
                req.cancel()
        if self.pending:
            self.pending[1].reject()
        for row in self.rows[:]:
            if row.active():
                row.request.cancel()

    def forget_profile(self, profile):
        kept = deque()
        while self.queue:
            req = self.queue.popleft()
            if isValid(req) and req.parent() is profile:
                if req.state() == State.DownloadRequested:
                    req.cancel()
            elif isValid(req):
                kept.append(req)
        self.queue = kept
        if self.pending and self.pending[0] is profile:
            self.pending[1].reject()
        for row in self.rows[:]:
            if row.profile is profile:
                self._remove(row)
        self._sync()
