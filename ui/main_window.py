import logging

from PySide6.QtWidgets import (
    QMainWindow, QWidget, QVBoxLayout, QStackedWidget, QHBoxLayout,
    QFileDialog, QMessageBox, QApplication
)
from PySide6.QtCore import Qt, QObject, QRunnable, QThreadPool, Signal, Slot

from ui.widgets.sidebar import Sidebar
from ui.views.dashboard_view import DashboardView
from ui.views.storage_view import StorageView
from ui.views.network_view import NetworkView
from ui.views.routing_view import RoutingView
from ui.views.security_view import SecurityView
from ui.views.performance_view import PerformanceView

from ui.services.tray_manager import TrayManager, load_app_icon
from ui.services.alert_service import AlertService
from ui.styles import theme_manager
from modules.network.latency import get_default_monitor
from modules.reporting.report_generator import generate_system_report

logger = logging.getLogger('system_manager.ui.main_window')


class _ReportWorkerSignals(QObject):
    finished = Signal(object)


class _ReportWorker(QRunnable):
    """Runs the CSV report generation off the UI thread (disk/network I/O)."""

    def __init__(self, path: str):
        super().__init__()
        self.path = path
        self.signals = _ReportWorkerSignals()

    @Slot()
    def run(self):
        try:
            generate_system_report(self.path)
            result = self.path
        except Exception as e:
            result = e
        self.signals.finished.emit(result)


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle('System Manager')
        self.resize(1100, 720)
        self.setWindowIcon(load_app_icon())

        self._is_quitting = False
        self._tray_hint_shown = False
        self._current_theme = theme_manager.load_saved_theme()

        central = QWidget()
        main_layout = QHBoxLayout(central)
        main_layout.setContentsMargins(0, 0, 0, 0)

        # Sidebar
        self.sidebar = Sidebar(self, width=220)
        self.sidebar.navigation_requested.connect(self.on_navigate)
        main_layout.addWidget(self.sidebar)

        # Stacked views
        self.stack = QStackedWidget()
        self.views = {
            'dashboard': DashboardView(),
            'storage': StorageView(),
            'network': NetworkView(),
            'routing': RoutingView(),
            'security': SecurityView(),
            'performance': PerformanceView()
        }
        for v in self.views.values():
            self.stack.addWidget(v)
            if hasattr(v, 'export_requested'):
                v.export_requested.connect(self._on_export_report)

        main_layout.addWidget(self.stack, 1)

        self.setCentralWidget(central)

        # status bar
        self.status = self.statusBar()
        self.status.showMessage('Ready')

        self._build_menus()

        # System tray + background alerting
        self.tray = TrayManager(app_name='System Manager', parent=self)
        self.tray.show_requested.connect(self._show_and_raise)
        self.tray.quit_requested.connect(self._request_quit)

        self.alert_service = AlertService(parent=self)
        self.alert_service.alert_raised.connect(self._on_alert_raised)
        self.alert_service.start()

        # default navigation to dashboard
        self.on_navigate('dashboard')

    # --- menus ---------------------------------------------------------------

    def _build_menus(self):
        menubar = self.menuBar()

        file_menu = menubar.addMenu('&Fichier')
        export_action = file_menu.addAction('Exporter le rapport (CSV)...')
        export_action.triggered.connect(self._on_export_report)
        file_menu.addSeparator()
        quit_action = file_menu.addAction('Quitter')
        quit_action.triggered.connect(self._request_quit)

        view_menu = menubar.addMenu('&Affichage')
        self.theme_action = view_menu.addAction('Basculer Mode Clair / Sombre')
        self.theme_action.triggered.connect(self._on_toggle_theme)

    # --- navigation ------------------------------------------------------------

    def on_navigate(self, key: str):
        view = self.views.get(key)
        if view:
            self.stack.setCurrentWidget(view)
            self.status.showMessage(f'View: {key}')

    # --- theme -------------------------------------------------------------------

    def _on_toggle_theme(self):
        app = QApplication.instance()
        self._current_theme = theme_manager.toggle_theme(app, self._current_theme)
        label = 'Sombre' if self._current_theme == 'dark' else 'Clair'
        self.status.showMessage(f'Thème appliqué : {label}', 3000)

    # --- report export -----------------------------------------------------------

    def _on_export_report(self):
        path, _ = QFileDialog.getSaveFileName(
            self, 'Exporter le rapport système', 'system_report.csv', 'CSV Files (*.csv)'
        )
        if not path:
            return
        self.status.showMessage('Génération du rapport en cours...')
        worker = _ReportWorker(path)
        worker.signals.finished.connect(self._on_report_generated)
        QThreadPool.globalInstance().start(worker)

    def _on_report_generated(self, result):
        if isinstance(result, Exception):
            self.status.showMessage('Échec de l\'export du rapport', 6000)
            QMessageBox.warning(self, 'Erreur', f"Erreur lors de la génération du rapport:\n{result}")
            return
        self.status.showMessage(f'Rapport exporté: {result}', 6000)
        QMessageBox.information(self, 'Export terminé', f'Rapport exporté avec succès:\n{result}')

    # --- alerting / tray -----------------------------------------------------------

    def _on_alert_raised(self, event):
        try:
            self.tray.notify(event.title, event.message, level=event.level.value)
        except Exception:
            logger.exception('Failed to relay alert to tray')
        self.status.showMessage(f'{event.title}: {event.message}', 8000)

    def _show_and_raise(self):
        self.showNormal()
        self.raise_()
        self.activateWindow()

    def _request_quit(self):
        """Real quit (from tray menu or File > Quitter), unlike the red X
        which only minimizes to tray when the tray icon is available."""
        self._is_quitting = True
        self.close()

    # --- lifecycle -----------------------------------------------------------------

    def closeEvent(self, event):
        if self.tray.available and not self._is_quitting:
            event.ignore()
            self.hide()
            if not self._tray_hint_shown:
                self.tray.notify(
                    'System Manager',
                    "L'application continue de s'exécuter en arrière-plan. "
                    "Cliquez sur l'icône pour la rouvrir, ou utilisez 'Quitter'.",
                    level='info',
                )
                self._tray_hint_shown = True
            return

        self._shutdown_all()
        event.accept()
        app = QApplication.instance()
        if app is not None:
            app.quit()

    def _shutdown_all(self):
        """Stop every timer/thread/worker so the process can exit cleanly."""
        try:
            self.alert_service.shutdown()
        except Exception:
            logger.exception('Error shutting down alert service')

        for key, view in self.views.items():
            if hasattr(view, 'shutdown'):
                try:
                    view.shutdown()
                except Exception:
                    logger.exception('Error shutting down view %s', key)

        try:
            get_default_monitor().stop_all()
        except Exception:
            logger.exception('Error stopping ping monitor')

        try:
            self.tray.shutdown()
        except Exception:
            logger.exception('Error hiding tray icon')

        try:
            # Give slower workers (PowerShell-based probes on Windows) a
            # generous grace period to finish before the process exits and
            # their Qt signal targets get torn down.
            QThreadPool.globalInstance().waitForDone(5000)
        except Exception:
            logger.exception('Error waiting for thread pool to drain')
