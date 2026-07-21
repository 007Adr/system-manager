"""UDP Stability / Jitter Analyzer tab: real-time diagnostic for
latency-sensitive traffic (games, VoIP), streaming per-sample results
while the probe runs and finishing with a jitter/loss verdict."""
from __future__ import annotations

from typing import Optional

from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton, QLineEdit,
    QSpinBox, QProgressBar, QGroupBox, QGridLayout
)
from PySide6.QtCore import QObject, QRunnable, Signal, Slot, QThreadPool, Qt

from core.logging_config import get_logger
from modules.network.stability_analyzer import (
    measure_udp_stability, StabilityReport, StabilitySample,
    DEFAULT_PROBE_HOST, DEFAULT_PROBE_PORT,
)

logger = get_logger(__name__)

_VERDICT_COLORS = {
    'Excellent': '#34D399',
    'Bon': '#22D3EE',
    'Correct': '#FBBF24',
    'Instable': '#FB923C',
    'Mauvais': '#F87171',
    'Erreur': '#F87171',
    'Indéterminé': '#94A3B8',
}


class _StabilitySignals(QObject):
    sample = Signal(object)
    finished = Signal(object)


class _StabilityWorker(QRunnable):
    def __init__(self, target: str, port: int, count: int, interval: float):
        super().__init__()
        self.target = target
        self.port = port
        self.count = count
        self.interval = interval
        self.signals = _StabilitySignals()
        self._stop_requested = False

    def stop(self) -> None:
        self._stop_requested = True

    @Slot()
    def run(self) -> None:
        def on_sample(sample: StabilitySample) -> None:
            try:
                self.signals.sample.emit(sample)
            except RuntimeError:
                pass  # receiving widget torn down mid-probe

        try:
            report = measure_udp_stability(
                target=self.target, port=self.port, count=self.count,
                interval=self.interval, on_sample=on_sample,
                should_stop=lambda: self._stop_requested,
            )
        except Exception as exc:  # last-resort guard: never crash the pool thread
            logger.exception('UDP stability probe crashed')
            report = exc
        try:
            self.signals.finished.emit(report)
        except RuntimeError:
            pass


class StabilityView(QWidget):
    def __init__(self, parent: Optional[QWidget] = None):
        super().__init__(parent)
        layout = QVBoxLayout(self)

        header = QLabel("<b>Analyseur de Stabilité UDP (Jitter / Perte / Tickrate)</b>")
        layout.addWidget(header)

        info = QLabel(
            "Mesure la gigue et la perte de paquets sur un vrai aller-retour UDP "
            "(requête DNS légère vers le port 53), plus représentatif du trafic temps "
            "réel (jeux, VoIP) que le ping ICMP classique."
        )
        info.setWordWrap(True)
        info.setStyleSheet('color: #94A3B8;')
        layout.addWidget(info)

        ctrl_box = QGroupBox('Paramètres')
        ctrl_layout = QHBoxLayout(ctrl_box)
        ctrl_layout.addWidget(QLabel('Cible UDP:'))
        self.target_edit = QLineEdit(DEFAULT_PROBE_HOST)
        self.target_edit.setMaximumWidth(140)
        ctrl_layout.addWidget(self.target_edit)
        ctrl_layout.addWidget(QLabel('Port:'))
        self.port_spin = QSpinBox()
        self.port_spin.setRange(1, 65535)
        self.port_spin.setValue(DEFAULT_PROBE_PORT)
        ctrl_layout.addWidget(self.port_spin)
        ctrl_layout.addWidget(QLabel('Échantillons:'))
        self.count_spin = QSpinBox()
        self.count_spin.setRange(5, 200)
        self.count_spin.setValue(40)
        ctrl_layout.addWidget(self.count_spin)
        ctrl_layout.addStretch()

        self.start_btn = QPushButton('Démarrer l\'analyse')
        self.start_btn.clicked.connect(self._on_start_clicked)
        ctrl_layout.addWidget(self.start_btn)
        self.stop_btn = QPushButton('Arrêter')
        self.stop_btn.setEnabled(False)
        self.stop_btn.clicked.connect(self._on_stop_clicked)
        ctrl_layout.addWidget(self.stop_btn)
        layout.addWidget(ctrl_box)

        self.progress_bar = QProgressBar()
        self.progress_bar.setMaximum(100)
        layout.addWidget(self.progress_bar)

        results_box = QGroupBox('Résultats')
        results_grid = QGridLayout(results_box)
        self.avg_label = QLabel('--')
        self.jitter_label = QLabel('--')
        self.loss_label = QLabel('--')
        self.verdict_label = QLabel('--')
        verdict_font = self.verdict_label.font()
        verdict_font.setBold(True)
        verdict_font.setPointSize(14)
        self.verdict_label.setFont(verdict_font)

        results_grid.addWidget(QLabel('Latence moyenne (RTT):'), 0, 0)
        results_grid.addWidget(self.avg_label, 0, 1)
        results_grid.addWidget(QLabel('Gigue (jitter):'), 1, 0)
        results_grid.addWidget(self.jitter_label, 1, 1)
        results_grid.addWidget(QLabel('Perte de paquets:'), 2, 0)
        results_grid.addWidget(self.loss_label, 2, 1)
        results_grid.addWidget(QLabel('Verdict:'), 3, 0)
        results_grid.addWidget(self.verdict_label, 3, 1)
        self.verdict_detail_label = QLabel('')
        self.verdict_detail_label.setWordWrap(True)
        self.verdict_detail_label.setStyleSheet('color: #94A3B8;')
        results_grid.addWidget(self.verdict_detail_label, 4, 0, 1, 2)
        layout.addWidget(results_box)

        layout.addStretch()

        self.pool = QThreadPool.globalInstance()
        self._worker: Optional[_StabilityWorker] = None

    def _on_start_clicked(self) -> None:
        if self._worker is not None:
            return
        target = self.target_edit.text().strip() or DEFAULT_PROBE_HOST
        port = self.port_spin.value()
        count = self.count_spin.value()

        self.start_btn.setEnabled(False)
        self.stop_btn.setEnabled(True)
        self.progress_bar.setValue(0)
        self.progress_bar.setMaximum(count)
        self.verdict_label.setText('Analyse en cours...')
        self.verdict_label.setStyleSheet('color: #22D3EE;')
        self.verdict_detail_label.setText('')

        worker = _StabilityWorker(target=target, port=port, count=count, interval=0.05)
        worker.signals.sample.connect(self._on_sample)
        worker.signals.finished.connect(self._on_finished)
        self._worker = worker
        self.pool.start(worker)

    def _on_stop_clicked(self) -> None:
        if self._worker is not None:
            self._worker.stop()
            self.stop_btn.setEnabled(False)

    def _on_sample(self, sample: StabilitySample) -> None:
        self.progress_bar.setValue(sample.sequence + 1)

    def _on_finished(self, result) -> None:
        self.start_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        self._worker = None

        if isinstance(result, Exception):
            self.verdict_label.setText('Erreur')
            self.verdict_label.setStyleSheet(f"color: {_VERDICT_COLORS['Erreur']};")
            self.verdict_detail_label.setText(str(result))
            return

        report: StabilityReport = result
        self.progress_bar.setValue(self.progress_bar.maximum())
        self.avg_label.setText(f'{report.avg_rtt_ms:.1f} ms' if report.avg_rtt_ms is not None else 'N/A')
        self.jitter_label.setText(f'{report.jitter_ms:.1f} ms' if report.jitter_ms is not None else 'N/A')
        self.loss_label.setText(f'{report.loss_percent:.1f} % ({report.sent - report.received}/{report.sent} perdus)')
        self.verdict_label.setText(report.verdict)
        color = _VERDICT_COLORS.get(report.verdict, '#94A3B8')
        self.verdict_label.setStyleSheet(f'color: {color};')
        self.verdict_detail_label.setText(report.verdict_detail)

    def shutdown(self) -> None:
        if self._worker is not None:
            try:
                self._worker.stop()
            except Exception:
                logger.debug('Failed to stop stability worker during shutdown', exc_info=True)
