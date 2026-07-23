import os
from typing import Callable, Dict, Optional

from PySide6.QtWidgets import (
    QMainWindow, QWidget, QVBoxLayout, QStackedWidget, QHBoxLayout,
    QFileDialog, QMessageBox, QApplication, QGraphicsOpacityEffect, QLabel,
    QInputDialog,
)
from PySide6.QtCore import (
    Qt, QObject, QRunnable, QThreadPool, Signal, Slot, QPropertyAnimation,
    QEasingCurve, QTimer,
)
from PySide6.QtGui import QKeySequence, QShortcut, QActionGroup

from ui.widgets.sidebar import Sidebar
from ui.views.dashboard_view import DashboardView
from ui.views.storage_view import StorageView
from ui.views.network_view import NetworkView
from ui.views.routing_view import RoutingView
from ui.views.security_view import SecurityView
from ui.views.infrastructure_view import InfrastructureView
from ui.views.hypervisor_view import HypervisorView
from ui.views.performance_view import PerformanceView
from ui.views.incidents_view import IncidentsView
from ui.views.deployment_view import DeploymentView
from ui.views.command_center_view import CommandCenterView
from ui.views.automation_view import AutomationView
from ui.views.copilot_view import CopilotView

from ui.services.tray_manager import TrayManager, load_app_icon
from ui.services.alert_service import AlertService
from ui.services.daemon_status import (
    create_status_label,
    degraded_message,
    get_daemon_status_service,
)
from ui.styles import theme_manager
from ui.widgets.pip_widget import PipWidget
from ui.widgets.command_palette import CommandPalette
from client.ipc_client import daemon_mode_enabled
from core.database import get_database
from core.logging_config import get_logger
from core import destructive_guard
from core import profiles as profile_mod
from modules.network.latency import get_default_monitor
from modules.reporting.report_generator import generate_system_report
from modules.reporting.html_report_generator import generate_html_report
from modules.reporting.pdf_report_generator import generate_pdf_report
from core.paths import get_desktop_dir

logger = get_logger(__name__)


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


class _HtmlReportWorkerSignals(QObject):
    finished = Signal(object)


class _HtmlReportWorker(QRunnable):
    """Runs the HTML report generation off the UI thread (disk/network/DB I/O)."""

    def __init__(self, path: str):
        super().__init__()
        self.path = path
        self.signals = _HtmlReportWorkerSignals()

    @Slot()
    def run(self):
        try:
            generate_html_report(self.path)
            result = self.path
        except Exception as e:
            result = e
        self.signals.finished.emit(result)


class _PdfReportWorkerSignals(QObject):
    finished = Signal(object)


class _PdfReportWorker(QRunnable):
    """Runs the PDF audit report generation off the UI thread (disk/network/DB I/O)."""

    def __init__(self, path: str):
        super().__init__()
        self.path = path
        self.signals = _PdfReportWorkerSignals()

    @Slot()
    def run(self):
        try:
            generate_pdf_report(self.path)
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

        # Stacked views — constructed lazily on first visit (see
        # _get_or_create_view) so heavy imports (pyqtgraph, psutil-backed
        # probes) only pay their startup cost for views the user actually
        # opens, keeping app launch snappy.
        self.stack = QStackedWidget()
        self._view_factories: Dict[str, Callable[[], QWidget]] = {
            'dashboard': DashboardView,
            'command_center': CommandCenterView,
            'storage': StorageView,
            'network': NetworkView,
            'routing': RoutingView,
            'security': SecurityView,
            'infrastructure': InfrastructureView,
            'hypervisor': HypervisorView,
            'performance': PerformanceView,
            'incidents': IncidentsView,
            'deployment': DeploymentView,
            'automation': AutomationView,
            'copilot': CopilotView,
        }
        self.views: Dict[str, QWidget] = {}
        self._nav_animation: Optional[QPropertyAnimation] = None
        self._pip_widget: Optional[PipWidget] = None
        self._command_palette: Optional[CommandPalette] = None
        self.pool = QThreadPool.globalInstance()
        self._scheduler_timer: Optional[QTimer] = None

        main_layout.addWidget(self.stack, 1)

        self.setCentralWidget(central)

        # status bar
        self.status = self.statusBar()
        self._daemon_status_label = create_status_label(self)
        self.status.addPermanentWidget(self._daemon_status_label)
        self._daemon_status = get_daemon_status_service(self)
        self._daemon_status.status_changed.connect(self._on_daemon_status_changed)
        self._daemon_status.start()

        self._build_menus()

        # Ctrl+K command palette: navigate anywhere, run reports/theme/ZTNA
        # toggles, or type "kill <pid>" for a one-off process kill.
        self._command_palette_shortcut = QShortcut(QKeySequence('Ctrl+K'), self)
        self._command_palette_shortcut.activated.connect(self._on_open_command_palette)

        # System tray + background alerting
        self.tray = TrayManager(app_name='System Manager', parent=self)
        self.tray.show_requested.connect(self._show_and_raise)
        self.tray.quit_requested.connect(self._request_quit)

        self.alert_service = AlertService(parent=self)
        self.alert_service.alert_raised.connect(self._on_alert_raised)
        self.alert_service.start()

        # When daemon mode is active and reachable, jobs run inside the daemon
        # (avoid double scheduler). Otherwise keep legacy in-GUI scheduler.
        self._init_background_jobs()

        # default navigation to dashboard
        self._apply_profile_to_sidebar()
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
        view_menu.addSeparator()
        self.pip_action = view_menu.addAction('Mode Picture-in-Picture')
        self.pip_action.triggered.connect(self._on_toggle_pip)

        security_menu = menubar.addMenu('&Sécurité')
        self.readonly_action = security_menu.addAction('Mode lecture seule…')
        self.readonly_action.triggered.connect(self._on_toggle_read_only)

        profile_menu = menubar.addMenu('&Profil')
        self._profile_actions = QActionGroup(self)
        self._profile_actions.setExclusive(True)
        active_key = profile_mod.get_active_profile_key()
        for profile in profile_mod.list_profiles():
            action = profile_menu.addAction(profile.label)
            action.setCheckable(True)
            action.setData(profile.key)
            action.setChecked(profile.key == active_key)
            action.setToolTip(profile.description)
            self._profile_actions.addAction(action)
            action.triggered.connect(lambda checked=False, key=profile.key: self._on_set_profile(key))

    # --- navigation ------------------------------------------------------------

    def _get_or_create_view(self, key: str) -> Optional[QWidget]:
        view = self.views.get(key)
        if view is not None:
            return view
        factory = self._view_factories.get(key)
        if factory is None:
            return None
        try:
            view = factory()
        except Exception as e:
            logger.exception("Failed to construct view '%s'", key)
            view = QWidget()
            layout = QVBoxLayout(view)
            error_label = QLabel(
                f"Erreur lors du chargement de la vue '{key}' : {e}"
            )
            error_label.setWordWrap(True)
            layout.addWidget(error_label)
            layout.addStretch()
        self.views[key] = view
        self.stack.addWidget(view)
        if hasattr(view, 'export_requested'):
            view.export_requested.connect(self._on_export_report)
        if hasattr(view, 'html_report_requested'):
            view.html_report_requested.connect(self._on_export_html_report)
        if hasattr(view, 'pdf_report_requested'):
            view.pdf_report_requested.connect(self._on_export_pdf_report)
        if key == 'command_center':
            if hasattr(view, 'open_ssh_requested'):
                view.open_ssh_requested.connect(self._on_cc_open_ssh)
            if hasattr(view, 'open_latency_requested'):
                view.open_latency_requested.connect(self._on_cc_open_latency)
            if hasattr(view, 'run_playbook_requested'):
                view.run_playbook_requested.connect(self._on_cc_run_playbook)
        return view

    def on_navigate(self, key: str):
        if not profile_mod.is_view_allowed(key):
            self.status.showMessage(f'Vue « {key} » non autorisée pour ce profil', 5000)
            return
        view = self._get_or_create_view(key)
        if view is None:
            return
        self.sidebar.select(key)
        self._transition_to(view)
        self.status.showMessage(f'View: {key}')

    def _on_cc_open_ssh(self, payload: object) -> None:
        data = payload if isinstance(payload, dict) else {}
        host = str(data.get('host') or '').strip()
        if not host:
            return
        if not profile_mod.is_view_allowed('deployment'):
            self.status.showMessage('Automatisation SSH non autorisée pour ce profil', 5000)
            return
        view = self._get_or_create_view('deployment')
        if view is None:
            return
        if hasattr(view, 'apply_connection_context'):
            view.apply_connection_context(
                host,
                username=str(data.get('username') or ''),
                port=int(data.get('port') or 22),
            )
        self.sidebar.select('deployment')
        self._transition_to(view)
        self.status.showMessage(f'Automatisation SSH : {host}', 5000)

    def _on_cc_open_latency(self, target: str) -> None:
        host = (target or '').strip()
        if not host:
            return
        if not profile_mod.is_view_allowed('network'):
            self.status.showMessage('Vue Réseau non autorisée pour ce profil', 5000)
            return
        view = self._get_or_create_view('network')
        if view is None:
            return
        if hasattr(view, 'focus_latency'):
            view.focus_latency(host)
        self.sidebar.select('network')
        self._transition_to(view)
        self.status.showMessage(f'Latence : {host}', 5000)

    def _on_cc_run_playbook(self, payload: object) -> None:
        data = payload if isinstance(payload, dict) else {}
        name = str(data.get('playbook') or '').strip()
        if not name:
            return
        if not profile_mod.is_view_allowed('automation'):
            self.status.showMessage('Automatisation non autorisée pour ce profil', 5000)
            return
        view = self._get_or_create_view('automation')
        if view is None:
            return
        self.sidebar.select('automation')
        self._transition_to(view)
        if hasattr(view, 'run_named_playbook_dry'):
            view.run_named_playbook_dry(name, data)
        elif hasattr(view, 'apply_node_context'):
            view.apply_node_context(data)
        self.status.showMessage(f'Playbook « {name} » (simulation)', 5000)

    def _apply_profile_to_sidebar(self):
        allowed = set(profile_mod.allowed_views())
        self.sidebar.apply_allowed_views(allowed)
        # If current stack view is no longer allowed, jump to first allowed.
        current = self.stack.currentWidget()
        current_key = None
        for k, v in self.views.items():
            if v is current:
                current_key = k
                break
        if current_key and current_key not in allowed:
            for key in profile_mod.allowed_views():
                self.sidebar.select(key)
                self.on_navigate(key)
                break

    def _on_set_profile(self, key: str):
        try:
            profile = profile_mod.set_active_profile(key)
        except ValueError as e:
            QMessageBox.warning(self, 'Profil', str(e))
            return
        self._apply_profile_to_sidebar()
        self.status.showMessage(f'Profil actif : {profile.label}', 5000)

    def _on_toggle_read_only(self):
        if destructive_guard.is_read_only():
            password, ok = QInputDialog.getText(
                self, 'Mode lecture seule',
                'Mot de passe pour désactiver le mode lecture seule :',
            )
            if not ok:
                return
            if destructive_guard.disable_read_only(password):
                self.status.showMessage('Mode lecture seule désactivé', 5000)
                QMessageBox.information(self, 'Sécurité', 'Mode lecture seule désactivé.')
            else:
                QMessageBox.warning(self, 'Sécurité', 'Mot de passe incorrect.')
            return

        password, ok = QInputDialog.getText(
            self, 'Mode lecture seule',
            'Choisissez un mot de passe pour verrouiller les actions destructives :',
        )
        if not ok:
            return
        try:
            destructive_guard.enable_read_only(password)
        except ValueError as e:
            QMessageBox.warning(self, 'Sécurité', str(e))
            return
        self.status.showMessage('Mode lecture seule activé', 5000)
        QMessageBox.information(
            self, 'Sécurité',
            'Mode lecture seule activé. Les actions destructives sont bloquées.',
        )

    def _transition_to(self, view: QWidget):
        """Smooth fade-in when switching between sidebar tabs, instead of
        an abrupt cut, without blocking the UI thread (pure Qt property
        animation on a graphics-effect opacity value)."""
        if self.stack.currentWidget() is view:
            return
        self.stack.setCurrentWidget(view)

        effect = QGraphicsOpacityEffect(view)
        view.setGraphicsEffect(effect)
        anim = QPropertyAnimation(effect, b'opacity', view)
        anim.setDuration(220)
        anim.setStartValue(0.0)
        anim.setEndValue(1.0)
        anim.setEasingCurve(QEasingCurve.OutCubic)

        def _cleanup():
            try:
                view.setGraphicsEffect(None)
            except RuntimeError:
                pass

        anim.finished.connect(_cleanup)
        # Keep a reference so Python's GC doesn't collect the animation
        # mid-flight (Qt only holds a weak/parent-child relationship here).
        self._nav_animation = anim
        anim.start()

    # --- theme -------------------------------------------------------------------

    def _on_toggle_theme(self):
        app = QApplication.instance()
        self._current_theme = theme_manager.toggle_theme(app, self._current_theme)
        label = 'Sombre' if self._current_theme == 'dark' else 'Clair'
        self.status.showMessage(f'Thème appliqué : {label}', 3000)

    # --- picture-in-picture --------------------------------------------------------

    def _on_toggle_pip(self):
        """Hide the main window and show the small always-on-top PiP widget
        (lazy singleton; a failure here is logged and non-fatal so it can't
        take down the whole app)."""
        if self._pip_widget is not None and self._pip_widget.isVisible():
            # Already open: bring it to front instead of creating a duplicate.
            self._pip_widget.raise_()
            self._pip_widget.activateWindow()
            return
        try:
            if self._pip_widget is None:
                self._pip_widget = PipWidget()
                self._pip_widget.restore_requested.connect(self._on_pip_restore_requested)
            self.hide()
            self._pip_widget.show()
            self._pip_widget.raise_()
        except Exception:
            logger.exception('Failed to open the Picture-in-Picture widget')
            self.show()

    def _on_pip_restore_requested(self):
        if self._pip_widget is not None:
            self._pip_widget.hide()
        self.show()
        self.raise_()
        self.activateWindow()

    # --- command palette -----------------------------------------------------------

    def _on_open_command_palette(self):
        """Ctrl+K: lazily create the singleton palette, then (re)build its
        command list and reset its state on every open so it reflects the
        app's current views/status instead of a stale snapshot."""
        try:
            if self._command_palette is None:
                self._command_palette = CommandPalette(self, parent=self)
            self._command_palette.refresh_and_show()
        except Exception:
            logger.exception('Failed to open the command palette')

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

    # --- HTML report export --------------------------------------------------------

    def _on_export_html_report(self):
        default_path = os.path.join(get_desktop_dir(), 'system_report.html')
        path, _ = QFileDialog.getSaveFileName(
            self, 'Générer le rapport HTML', default_path, 'HTML Files (*.html)'
        )
        if not path:
            return
        self.status.showMessage('Génération du rapport HTML en cours...')
        worker = _HtmlReportWorker(path)
        worker.signals.finished.connect(self._on_html_report_generated)
        QThreadPool.globalInstance().start(worker)

    def _on_html_report_generated(self, result):
        if isinstance(result, Exception):
            self.status.showMessage('Échec de l\'export du rapport HTML', 6000)
            QMessageBox.warning(self, 'Erreur', f"Erreur lors de la génération du rapport HTML:\n{result}")
            return
        self.status.showMessage(f'Rapport HTML exporté: {result}', 6000)
        QMessageBox.information(self, 'Export terminé', f'Rapport HTML exporté avec succès:\n{result}')

    # --- PDF report export ---------------------------------------------------------

    def _on_export_pdf_report(self):
        default_path = os.path.join(get_desktop_dir(), 'system_report.pdf')
        path, _ = QFileDialog.getSaveFileName(
            self, "Générer le rapport d'audit PDF", default_path, 'PDF Files (*.pdf)'
        )
        if not path:
            return
        self.status.showMessage('Génération du rapport PDF en cours...')
        worker = _PdfReportWorker(path)
        worker.signals.finished.connect(self._on_pdf_report_generated)
        QThreadPool.globalInstance().start(worker)

    def _on_pdf_report_generated(self, result):
        if isinstance(result, Exception):
            self.status.showMessage('Échec de l\'export du rapport PDF', 6000)
            QMessageBox.warning(self, 'Erreur', f"Erreur lors de la génération du rapport PDF:\n{result}")
            return
        self.status.showMessage(f'Rapport PDF exporté: {result}', 6000)
        QMessageBox.information(self, 'Export terminé', f'Rapport PDF exporté avec succès:\n{result}')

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

    def _on_daemon_status_changed(self, connected: bool, label: str) -> None:
        if connected:
            self.status.showMessage(label, 3000)
        else:
            # Degraded GUI: privileged actions disabled; read-only still works
            import os
            flag = os.environ.get('SM_USE_DAEMON', '1').strip().lower()
            if flag not in ('0', 'false', 'no', 'off'):
                self.status.showMessage(degraded_message(), 8000)

    def _init_background_jobs(self) -> None:
        """Register scheduler handlers and start the 2s tick timer.

        Skipped when the privileged daemon is in use — jobs live there instead.
        """
        if daemon_mode_enabled():
            logger.info('Daemon mode active: GUI job scheduler disabled (runs in daemon)')
            self._scheduler_timer = None
            return

        try:
            from core.job_scheduler import get_scheduler
            scheduler = get_scheduler()
        except Exception:
            logger.warning('Job scheduler unavailable; background jobs not started', exc_info=True)
            return

        def _telemetry_collect(payload=None):
            try:
                from modules.telemetry.collector import sample_once
                sample_once()
            except Exception:
                try:
                    from modules.telemetry.collector import get_collector
                    get_collector().sample_once()
                except Exception:
                    logger.debug('telemetry_collect failed', exc_info=True)

        def _retention(payload=None):
            try:
                from core.timeseries import get_timeseries
                ts = get_timeseries()
                if getattr(ts, 'available', False):
                    if hasattr(ts, 'rollup_and_prune'):
                        ts.rollup_and_prune()
                    else:
                        ts.prune_raw()
            except Exception:
                logger.debug('retention job failed', exc_info=True)
            try:
                get_database().prune_older_than(days=30)
            except Exception:
                logger.debug('incident prune failed', exc_info=True)

        def _self_heal(payload=None):
            try:
                from modules.automation.self_healing import tick
                tick()
            except Exception:
                logger.debug('self_heal_tick failed', exc_info=True)

        def _hunt(payload=None):
            try:
                from modules.security.hunter import hunt_once
                hunt_once()
            except Exception:
                logger.debug('hunt_tick failed', exc_info=True)

        try:
            scheduler.register_handler('telemetry_collect', _telemetry_collect)
            scheduler.register_handler('retention', _retention)
            scheduler.register_handler('self_heal_tick', _self_heal)
            scheduler.register_handler('hunt_tick', _hunt)
            scheduler.schedule_interval('telemetry_collect', 10, {})
            scheduler.schedule_interval('retention', 3600, {})
            scheduler.schedule_interval('self_heal_tick', 60, {})
            scheduler.schedule_interval('hunt_tick', 120, {})
        except Exception:
            logger.exception('Failed to register/schedule background jobs')

        # Kick an immediate telemetry sample if collector is present
        try:
            from modules.telemetry.collector import sample_once
            sample_once()
        except Exception:
            logger.debug('Initial telemetry sample skipped', exc_info=True)

        self._scheduler_timer = QTimer(self)
        self._scheduler_timer.setInterval(2000)
        self._scheduler_timer.timeout.connect(self._on_scheduler_tick)
        self._scheduler_timer.start()

    def _on_scheduler_tick(self) -> None:
        try:
            from core.job_scheduler import get_scheduler
            get_scheduler().tick()
        except Exception:
            logger.debug('scheduler tick failed', exc_info=True)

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
            if getattr(self, '_daemon_status', None) is not None:
                self._daemon_status.stop()
        except Exception:
            logger.debug('Error stopping daemon status service', exc_info=True)

        if self._scheduler_timer is not None:
            try:
                self._scheduler_timer.stop()
            except Exception:
                logger.exception('Error stopping scheduler timer')

        # Only shut down the in-process scheduler if we own it (not daemon mode)
        if not daemon_mode_enabled():
            try:
                from core.job_scheduler import get_scheduler
                get_scheduler().shutdown()
            except Exception:
                logger.debug('Error shutting down job scheduler', exc_info=True)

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

        if self._pip_widget is not None:
            try:
                self._pip_widget.close()
            except Exception:
                logger.exception('Error closing the Picture-in-Picture widget')

        if self._command_palette is not None:
            try:
                self._command_palette.close()
            except Exception:
                logger.exception('Error closing the command palette')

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

        try:
            from core.timeseries import get_timeseries
            ts = get_timeseries()
            if hasattr(ts, 'close'):
                ts.close()
        except Exception:
            logger.debug('Error closing timeseries store', exc_info=True)

        try:
            get_database().close()
        except Exception:
            logger.exception('Error closing telemetry database')
