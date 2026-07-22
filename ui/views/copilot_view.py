"""Vue Copilote IA — analyse locale via Ollama (127.0.0.1)."""
from __future__ import annotations

import os
from datetime import datetime
from typing import Optional

from PySide6.QtCore import QThreadPool, QTimer, QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton, QTextEdit,
)

from core.logging_config import get_logger
from core.paths import get_config_dir
from ui.workers import FuncWorker

logger = get_logger(__name__)

_OLLAMA_DOWNLOAD_URL = 'https://ollama.com/download'
_PULL_TIMEOUT_S = 600.0  # ollama pull can take several minutes


def _gather_context() -> tuple:
    """Collect log tail + recent incidents text for the copilote."""
    log_tail = ''
    logs_dir = os.path.join(get_config_dir(), 'logs')
    # Also check repo-relative logs/
    candidates = []
    try:
        if os.path.isdir(logs_dir):
            for name in os.listdir(logs_dir):
                if name.endswith('.log'):
                    candidates.append(os.path.join(logs_dir, name))
    except OSError:
        pass
    repo_logs = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(__file__))), 'logs')
    try:
        if os.path.isdir(repo_logs):
            for name in os.listdir(repo_logs):
                if name.endswith('.log'):
                    candidates.append(os.path.join(repo_logs, name))
    except OSError:
        pass

    if candidates:
        newest = max(candidates, key=lambda p: os.path.getmtime(p) if os.path.exists(p) else 0)
        try:
            with open(newest, 'r', encoding='utf-8', errors='replace') as f:
                lines = f.readlines()
            log_tail = ''.join(lines[-200:])
        except OSError as exc:
            log_tail = f'(lecture journal impossible: {exc})'
    else:
        log_tail = '(aucun fichier journal trouvé)'

    incidents_text = ''
    try:
        from core.database import get_database
        records = get_database().get_incidents(limit=30)
        parts = []
        for r in records:
            try:
                dt = datetime.fromtimestamp(r.timestamp).isoformat(sep=' ', timespec='seconds')
            except Exception:
                dt = str(r.timestamp)
            parts.append(f'[{dt}] {r.level} {r.category}: {r.title} — {r.message}')
        incidents_text = '\n'.join(parts) if parts else '(aucun incident)'
    except Exception as exc:
        incidents_text = f'(incidents indisponibles: {exc})'

    return log_tail, incidents_text


def _analyze_job() -> str:
    from modules.aiops.ollama_client import analyze_errors
    log_tail, incidents_text = _gather_context()
    return analyze_errors(log_tail, incidents_text)


def _pull_phi3_job() -> str:
    """Run ``ollama pull phi3`` via safe_subprocess (long timeout)."""
    from core.safe_subprocess import SubprocessError, run as safe_run

    try:
        result = safe_run(
            ['ollama', 'pull', 'phi3'],
            timeout=_PULL_TIMEOUT_S,
            check=False,
        )
    except SubprocessError as exc:
        return f'Échec du téléchargement du modèle phi3.\n{exc}'
    except Exception as exc:
        return f'Erreur inattendue lors du pull phi3.\n{exc}'

    out_parts = []
    if result.stdout and result.stdout.strip():
        out_parts.append(result.stdout.strip())
    if result.stderr and result.stderr.strip():
        out_parts.append(result.stderr.strip())
    detail = '\n'.join(out_parts) if out_parts else '(aucune sortie)'

    if result.returncode != 0:
        return (
            f'Échec du téléchargement du modèle phi3 '
            f'(code {result.returncode}).\n{detail}'
        )
    return f'Modèle phi3 téléchargé avec succès.\n{detail}'


class CopilotView(QWidget):
    def __init__(self, parent: Optional[QWidget] = None):
        super().__init__(parent)
        self.pool = QThreadPool.globalInstance()
        self._busy = False
        self._ollama_available = False

        layout = QVBoxLayout(self)
        layout.addWidget(QLabel('<b>Copilote IA</b>'))

        info = QLabel(
            "Ce copilote nécessite le moteur open-source Ollama "
            "(100 % local, gratuit et sans cloud). "
            "Endpoint local uniquement : http://127.0.0.1:11434. "
            "Aucune requête cloud n'est envoyée."
        )
        info.setWordWrap(True)
        info.setStyleSheet('color: #94A3B8;')
        layout.addWidget(info)

        dl_row = QHBoxLayout()
        self.download_ollama_btn = QPushButton('Télécharger Ollama')
        self.download_ollama_btn.clicked.connect(self._on_download_ollama)
        dl_row.addWidget(self.download_ollama_btn)

        self.pull_model_btn = QPushButton('Télécharger le modèle de base')
        self.pull_model_btn.setEnabled(False)
        self.pull_model_btn.setToolTip(
            'Télécharge le modèle phi3 via « ollama pull phi3 » (nécessite Ollama).'
        )
        self.pull_model_btn.clicked.connect(self._on_pull_model)
        dl_row.addWidget(self.pull_model_btn)
        dl_row.addStretch()
        layout.addLayout(dl_row)

        self.pull_status = QLabel('')
        self.pull_status.setWordWrap(True)
        self.pull_status.setStyleSheet('color: #94A3B8;')
        layout.addWidget(self.pull_status)

        row = QHBoxLayout()
        self.status_label = QLabel('Statut Ollama: …')
        row.addWidget(self.status_label)
        self.refresh_status_btn = QPushButton('Vérifier')
        self.refresh_status_btn.clicked.connect(self._refresh_status)
        row.addWidget(self.refresh_status_btn)
        self.analyze_btn = QPushButton('Analyser les erreurs récentes')
        self.analyze_btn.clicked.connect(self._on_analyze)
        row.addWidget(self.analyze_btn)
        row.addStretch()
        layout.addLayout(row)

        self.response = QTextEdit()
        self.response.setReadOnly(True)
        self.response.setPlaceholderText('La suggestion d\'Ollama apparaîtra ici…')
        layout.addWidget(self.response, 1)

        self._status_timer = QTimer(self)
        self._status_timer.setInterval(15_000)
        self._status_timer.timeout.connect(self._refresh_status)
        self._status_timer.start()
        self._refresh_status()

    @staticmethod
    def _on_download_ollama() -> None:
        QDesktopServices.openUrl(QUrl(_OLLAMA_DOWNLOAD_URL))

    def _on_pull_model(self) -> None:
        if self._busy or not self._ollama_available:
            return
        self._busy = True
        self.pull_model_btn.setEnabled(False)
        self.analyze_btn.setEnabled(False)
        self.pull_status.setText('Téléchargement du modèle phi3 en cours…')
        self.pull_status.setStyleSheet('color: #22D3EE;')
        self.response.setPlainText(
            'Téléchargement du modèle de base (phi3) via ollama pull…\n'
            'Cela peut prendre plusieurs minutes.'
        )
        worker = FuncWorker(_pull_phi3_job)
        worker.signals.finished.connect(self._on_pull_done)
        self.pool.start(worker)

    def _on_pull_done(self, result) -> None:
        self._busy = False
        self.analyze_btn.setEnabled(True)
        if isinstance(result, Exception):
            msg = f'Erreur: {result}'
            self.pull_status.setText('Échec du téléchargement du modèle.')
            self.pull_status.setStyleSheet('color: #F87171;')
            self.response.setPlainText(msg)
        else:
            text = str(result)
            self.response.setPlainText(text)
            if text.startswith('Modèle phi3 téléchargé'):
                self.pull_status.setText('Modèle phi3 prêt.')
                self.pull_status.setStyleSheet('color: #34D399;')
            else:
                self.pull_status.setText('Échec du téléchargement du modèle.')
                self.pull_status.setStyleSheet('color: #F87171;')
        self._refresh_status()

    def _refresh_status(self) -> None:
        worker = FuncWorker(self._check_available)
        worker.signals.finished.connect(self._on_status)
        self.pool.start(worker)

    @staticmethod
    def _check_available() -> bool:
        from modules.aiops.ollama_client import is_available
        return is_available()

    def _on_status(self, result) -> None:
        if isinstance(result, Exception):
            self._ollama_available = False
            self.status_label.setText(f'Statut Ollama: erreur ({result})')
            self.status_label.setStyleSheet('color: #F87171;')
            if not self._busy:
                self.pull_model_btn.setEnabled(False)
            return
        self._ollama_available = bool(result)
        if result:
            self.status_label.setText('Statut Ollama: disponible')
            self.status_label.setStyleSheet('color: #34D399;')
        else:
            self.status_label.setText('Statut Ollama: indisponible')
            self.status_label.setStyleSheet('color: #FBBF24;')
        if not self._busy:
            self.pull_model_btn.setEnabled(self._ollama_available)

    def _on_analyze(self) -> None:
        if self._busy:
            return
        self._busy = True
        self.analyze_btn.setEnabled(False)
        self.pull_model_btn.setEnabled(False)
        self.response.setPlainText('Analyse en cours…')
        worker = FuncWorker(_analyze_job)
        worker.signals.finished.connect(self._on_analyze_done)
        self.pool.start(worker)

    def _on_analyze_done(self, result) -> None:
        self._busy = False
        self.analyze_btn.setEnabled(True)
        self.pull_model_btn.setEnabled(self._ollama_available)
        if isinstance(result, Exception):
            self.response.setPlainText(f'Erreur: {result}')
            return
        self.response.setPlainText(str(result))

    def shutdown(self) -> None:
        try:
            self._status_timer.stop()
        except Exception:
            pass
