"""Inspector View: Active connections monitor and port scanner."""
from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QTabWidget, QTableWidget, QTableWidgetItem,
    QCheckBox, QLineEdit, QLabel, QPushButton, QHeaderView, QMenu, QMessageBox,
    QFileDialog, QProgressBar, QComboBox, QSpinBox, QAbstractItemView
)
from PySide6.QtCore import (
    QTimer, Qt, QRunnable, Slot, QObject, Signal, QThreadPool, QPoint, QMutex,
    QThread
)
from PySide6.QtGui import QAction, QFont
import os
import psutil
import csv
from datetime import datetime
import subprocess
import platform

from modules.network.inspector import (
    ConnectionMonitor, PortScanner, get_connection_monitor,
    get_service_name, quick_ping
)
from ui.widgets.context_actions import add_block_ip_action, add_traceroute_action


class WorkerSignals(QObject):
    """Signals for worker threads."""
    finished = Signal(object)
    progress = Signal(str)


class ConnectionsWorker(QRunnable):
    """Fetch connections in background."""
    def __init__(self):
        super().__init__()
        self.signals = WorkerSignals()
        self.monitor = get_connection_monitor()
    
    @Slot()
    def run(self):
        try:
            conns = self.monitor.get_active_connections()
            result = ('connections', conns, None)
        except Exception as e:
            result = ('connections', [], str(e))
        try:
            self.signals.finished.emit(result)
        except RuntimeError:
            # The receiving widget was torn down (app quitting) while this
            # background fetch was still resolving DNS/psutil data; nothing
            # left to update, so just drop the result.
            pass


class PortScanWorker(QRunnable):
    """Scan ports in background."""
    def __init__(self, target: str, ports: list = None, timeout: float = 2.0):
        super().__init__()
        self.target = target
        self.ports = ports
        self.timeout = timeout
        self.signals = WorkerSignals()
        self.scanner = PortScanner(timeout=timeout)
    
    @Slot()
    def run(self):
        try:
            try:
                self.signals.progress.emit(f"Scan de {self.target}...")
            except RuntimeError:
                pass
            results = self.scanner.scan_ports(self.target, self.ports)
            result = ('port_scan', results, None)
        except Exception as e:
            result = ('port_scan', [], str(e))
        try:
            self.signals.finished.emit(result)
        except RuntimeError:
            # Receiving widget already torn down (app quitting mid-scan).
            pass
    
    def stop(self):
        self.scanner.request_stop()


class ActiveConnectionsTab(QWidget):
    """Tab for monitoring active network connections."""
    
    def __init__(self, parent=None):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        
        # Header
        header = QLabel('<b>Connexions Actives</b>')
        layout.addWidget(header)
        
        # Filter controls row
        filter_row = QHBoxLayout()
        
        self.hide_loopback_cb = QCheckBox('Masquer loopback (127.0.0.1)')
        self.hide_loopback_cb.setChecked(False)
        self.hide_loopback_cb.stateChanged.connect(self._on_filter_changed)
        
        self.established_only_cb = QCheckBox('Afficher uniquement ESTABLISHED')
        self.established_only_cb.setChecked(False)
        self.established_only_cb.stateChanged.connect(self._on_filter_changed)
        
        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText('Filtrer par processus, IP, port...')
        self.search_input.textChanged.connect(self._on_filter_changed)
        
        filter_row.addWidget(self.hide_loopback_cb)
        filter_row.addWidget(self.established_only_cb)
        filter_row.addWidget(QLabel('Recherche:'))
        filter_row.addWidget(self.search_input)
        layout.addLayout(filter_row)
        
        # Refresh button
        self.refresh_btn = QPushButton('Actualiser maintenant')
        self.refresh_btn.clicked.connect(self._on_refresh_clicked)
        layout.addWidget(self.refresh_btn)
        
        # Connections table
        self.table = QTableWidget(0, 8)
        self.table.setHorizontalHeaderLabels([
            'Processus', 'PID', 'Proto', 'IP Local', 'Port Local',
            'IP Distant', 'Port Distant', 'État'
        ])
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.ResizeToContents)
        header.setSectionResizeMode(1, QHeaderView.ResizeToContents)
        header.setSectionResizeMode(2, QHeaderView.ResizeToContents)
        header.setSectionResizeMode(3, QHeaderView.ResizeToContents)
        header.setSectionResizeMode(4, QHeaderView.ResizeToContents)
        header.setSectionResizeMode(5, QHeaderView.ResizeToContents)
        header.setSectionResizeMode(6, QHeaderView.ResizeToContents)
        header.setSectionResizeMode(7, QHeaderView.ResizeToContents)
        self.table.setSortingEnabled(True)
        self.table.setAlternatingRowColors(True)
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.ExtendedSelection)
        self.table.setContextMenuPolicy(Qt.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self._on_table_context_menu)
        self.table.setMaximumHeight(400)
        layout.addWidget(self.table)
        
        # Export button
        export_row = QHBoxLayout()
        self.export_btn = QPushButton('Exporter en CSV')
        self.export_btn.clicked.connect(self._on_export_csv)
        export_row.addStretch()
        export_row.addWidget(self.export_btn)
        layout.addLayout(export_row)
        
        # Status label
        self.status_label = QLabel('Prêt')
        layout.addWidget(self.status_label)
        
        # State
        self.pool = QThreadPool.globalInstance()
        self._all_connections = []
        self._current_worker = None
        
        # Auto-refresh timer (3 seconds)
        self.refresh_timer = QTimer(self)
        self.refresh_timer.timeout.connect(self._on_auto_refresh)
        self.refresh_timer.start(3000)
        
        # Initial fetch
        self._on_refresh_clicked()
    
    def _on_auto_refresh(self):
        """Auto-refresh connections."""
        if self._current_worker is None:
            self._on_refresh_clicked()
    
    def _on_refresh_clicked(self):
        """Manual refresh button."""
        if self._current_worker is not None:
            return
        
        worker = ConnectionsWorker()
        worker.signals.finished.connect(self._on_connections_fetched)
        self._current_worker = worker
        self.refresh_btn.setEnabled(False)
        self.status_label.setText('Chargement...')
        self.pool.start(worker)
    
    @Slot(object)
    def _on_connections_fetched(self, result):
        """Process fetched connections."""
        self._current_worker = None
        self.refresh_btn.setEnabled(True)
        
        msg_type, data, error = result
        if error:
            self.status_label.setText(f'Erreur: {error}')
            return
        
        self._all_connections = data
        self._update_table_rows()
        self.status_label.setText(f'Connexions actives: {len(data)}')
    
    def _update_table_rows(self):
        """Update table with current connections (smart update, no flicker)."""
        filtered = self._get_filtered_connections()
        
        # Resize table if needed. NOTE: `QTableWidget` has no
        # `insertRows`/`removeRows` (only the singular `insertRow`/
        # `removeRow`) — `setRowCount` is the correct one-shot equivalent
        # for growing/shrinking to `target_rows` (pre-existing bug fixed
        # here because it was crashing this view's 3s auto-refresh
        # whenever the row count changed; unrelated to the context-menu
        # additions below, but needed for this view to run at all).
        current_rows = self.table.rowCount()
        target_rows = len(filtered)
        if target_rows != current_rows:
            self.table.setRowCount(target_rows)
        
        # Update cell contents
        for row, conn in enumerate(filtered):
            proc_item = QTableWidgetItem(conn.process_name)
            proc_item.setFlags(proc_item.flags() ^ Qt.ItemIsEditable)
            
            pid_item = QTableWidgetItem(str(conn.pid))
            pid_item.setFlags(pid_item.flags() ^ Qt.ItemIsEditable)
            
            proto_item = QTableWidgetItem(conn.protocol)
            proto_item.setFlags(proto_item.flags() ^ Qt.ItemIsEditable)
            
            local_ip_item = QTableWidgetItem(conn.local_ip)
            local_ip_item.setFlags(local_ip_item.flags() ^ Qt.ItemIsEditable)
            
            local_port_item = QTableWidgetItem(str(conn.local_port))
            local_port_item.setFlags(local_port_item.flags() ^ Qt.ItemIsEditable)
            
            remote_ip_item = QTableWidgetItem(conn.remote_ip)
            remote_ip_item.setFlags(remote_ip_item.flags() ^ Qt.ItemIsEditable)
            
            remote_port_item = QTableWidgetItem(str(conn.remote_port))
            remote_port_item.setFlags(remote_port_item.flags() ^ Qt.ItemIsEditable)
            
            state_item = QTableWidgetItem(conn.state)
            state_item.setFlags(state_item.flags() ^ Qt.ItemIsEditable)
            
            self.table.setItem(row, 0, proc_item)
            self.table.setItem(row, 1, pid_item)
            self.table.setItem(row, 2, proto_item)
            self.table.setItem(row, 3, local_ip_item)
            self.table.setItem(row, 4, local_port_item)
            self.table.setItem(row, 5, remote_ip_item)
            self.table.setItem(row, 6, remote_port_item)
            self.table.setItem(row, 7, state_item)
    
    def _get_filtered_connections(self):
        """Apply filters to connections."""
        filtered = self._all_connections
        
        # Hide loopback
        if self.hide_loopback_cb.isChecked():
            filtered = [c for c in filtered if c.local_ip != '127.0.0.1' and c.remote_ip != '127.0.0.1']
        
        # Established only
        if self.established_only_cb.isChecked():
            filtered = [c for c in filtered if c.state == 'ESTABLISHED']
        
        # Search text
        search_text = self.search_input.text().lower()
        if search_text:
            filtered = [c for c in filtered if (
                search_text in c.process_name.lower() or
                search_text in c.local_ip.lower() or
                search_text in c.remote_ip.lower() or
                search_text in str(c.local_port) or
                search_text in str(c.remote_port)
            )]
        
        return filtered
    
    def _on_filter_changed(self):
        """Filters changed."""
        self._update_table_rows()
    
    def _on_table_context_menu(self, pos: QPoint):
        """Right-click context menu."""
        item = self.table.itemAt(pos)
        if not item:
            return
        
        row = item.row()
        if row < 0 or row >= len(self._get_filtered_connections()):
            return
        
        filtered = self._get_filtered_connections()
        conn = filtered[row]
        
        menu = QMenu(self)
        
        # Kill process
        kill_action = menu.addAction('Tuer le processus')
        
        # Copy IP
        copy_ip_action = menu.addAction('Copier l\'IP distante')
        
        # Ping
        ping_action = menu.addAction('Ping / Diagnostic')

        menu.addSeparator()
        # Traceroute + Block IP reuse the shared context-menu helpers so
        # they behave identically to the same actions on other views.
        add_traceroute_action(menu, conn.remote_ip, self.pool, self)
        add_block_ip_action(menu, conn.remote_ip, self.pool, self)

        menu.addSeparator()
        export_selection_action = menu.addAction('Exporter la sélection en CSV')
        
        action = menu.exec_(self.table.viewport().mapToGlobal(pos))
        
        if action == kill_action:
            self._do_kill_process(conn.pid, conn.process_name)
        elif action == copy_ip_action:
            from PySide6.QtWidgets import QApplication
            QApplication.clipboard().setText(conn.remote_ip)
            QMessageBox.information(self, 'Copié', f'IP {conn.remote_ip} copiée au presse-papiers')
        elif action == ping_action:
            self._do_ping(conn.remote_ip)
        elif action == export_selection_action:
            self._on_export_selection_csv()

    def _on_export_selection_csv(self):
        """Export only the currently-selected rows to CSV (right-click
        menu), as opposed to the toolbar button which exports everything."""
        selected_rows = sorted({idx.row() for idx in self.table.selectionModel().selectedRows()})
        if not selected_rows:
            selected_rows = sorted({item.row() for item in self.table.selectedItems()})
        if not selected_rows:
            QMessageBox.information(self, 'Aucune sélection', 'Sélectionnez au moins une ligne à exporter.')
            return

        filtered = self._get_filtered_connections()
        rows_to_export = [filtered[r] for r in selected_rows if r < len(filtered)]
        if not rows_to_export:
            return

        path, _ = QFileDialog.getSaveFileName(
            self, 'Exporter la sélection', 'connections_selection.csv', 'CSV Files (*.csv)'
        )
        if not path:
            return

        try:
            with open(path, 'w', newline='', encoding='utf-8') as f:
                writer = csv.writer(f)
                writer.writerow([
                    'Processus', 'PID', 'Protocole', 'IP Local', 'Port Local',
                    'IP Distant', 'Port Distant', 'État'
                ])
                for conn in rows_to_export:
                    writer.writerow([
                        conn.process_name, conn.pid, conn.protocol,
                        conn.local_ip, conn.local_port,
                        conn.remote_ip, conn.remote_port, conn.state
                    ])
            QMessageBox.information(self, 'Succès', f'{len(rows_to_export)} ligne(s) exportée(s) vers {path}')
        except OSError as e:
            QMessageBox.warning(self, 'Erreur', f'Erreur lors de l\'export: {e}')
    
    def _do_kill_process(self, pid: int, proc_name: str):
        """Kill a process."""
        reply = QMessageBox.question(
            self, 'Confirmation',
            f'Êtes-vous sûr de vouloir tuer le processus {proc_name} (PID: {pid})?'
        )
        if reply != QMessageBox.Yes:
            return
        
        try:
            proc = psutil.Process(pid)
            proc.terminate()
            QMessageBox.information(self, 'Succès', f'Processus {pid} arrêté')
        except psutil.NoSuchProcess:
            QMessageBox.warning(self, 'Erreur', f'Processus {pid} introuvable')
        except psutil.AccessDenied:
            QMessageBox.warning(self, 'Erreur', f'Permission refusée. Relancez en Administrateur.')
        except Exception as e:
            QMessageBox.warning(self, 'Erreur', f'Impossible d\'arrêter le processus: {e}')
        
        # Refresh
        self._on_refresh_clicked()
    
    def _do_ping(self, ip: str):
        """Ping an IP address."""
        success, latency = quick_ping(ip)
        if success:
            msg = f'Ping vers {ip} réussi'
            if latency:
                msg += f'\nLatence: {latency:.1f}ms'
        else:
            msg = f'Ping vers {ip} échoué (hôte injoignable ou timeout)'
        
        QMessageBox.information(self, 'Résultat du Ping', msg)
    
    def _on_export_csv(self):
        """Export connections to CSV."""
        path, _ = QFileDialog.getSaveFileName(
            self, 'Exporter les connexions', 'connections.csv', 'CSV Files (*.csv)'
        )
        if not path:
            return
        
        try:
            with open(path, 'w', newline='', encoding='utf-8') as f:
                writer = csv.writer(f)
                writer.writerow([
                    'Processus', 'PID', 'Protocole', 'IP Local', 'Port Local',
                    'IP Distant', 'Port Distant', 'État'
                ])
                for conn in self._all_connections:
                    writer.writerow([
                        conn.process_name, conn.pid, conn.protocol,
                        conn.local_ip, conn.local_port,
                        conn.remote_ip, conn.remote_port, conn.state
                    ])
            QMessageBox.information(self, 'Succès', f'Exported to {path}')
        except Exception as e:
            QMessageBox.warning(self, 'Erreur', f'Erreur lors de l\'export: {e}')

    def shutdown(self):
        """Stop the auto-refresh timer so no callback fires after teardown."""
        try:
            self.refresh_timer.stop()
        except Exception:
            pass


class PortScannerTab(QWidget):
    """Tab for TCP port scanning."""
    
    def __init__(self, parent=None):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        
        # Header
        header = QLabel('<b>Scanner de Ports</b>')
        layout.addWidget(header)
        
        # Target input row
        target_row = QHBoxLayout()
        target_row.addWidget(QLabel('Cible (IP/Hostname):'))
        self.target_input = QLineEdit()
        self.target_input.setText('127.0.0.1')
        target_row.addWidget(self.target_input)
        layout.addLayout(target_row)
        
        # Port range options
        range_row = QHBoxLayout()
        range_row.addWidget(QLabel('Plage de ports:'))
        
        self.range_combo = QComboBox()
        self.range_combo.addItem('Top 100', 'top100')
        self.range_combo.addItem('Top 1000', 'top1000')
        self.range_combo.addItem('Personnalisé', 'custom')
        range_row.addWidget(self.range_combo)
        
        self.port_start_label = QLabel('De:')
        self.port_start_input = QSpinBox()
        self.port_start_input.setMinimum(1)
        self.port_start_input.setMaximum(65535)
        self.port_start_input.setValue(1)
        self.port_start_input.setVisible(False)
        
        self.port_end_label = QLabel('À:')
        self.port_end_input = QSpinBox()
        self.port_end_input.setMinimum(1)
        self.port_end_input.setMaximum(65535)
        self.port_end_input.setValue(1024)
        self.port_end_input.setVisible(False)
        
        range_row.addWidget(self.port_start_label)
        range_row.addWidget(self.port_start_input)
        range_row.addWidget(self.port_end_label)
        range_row.addWidget(self.port_end_input)
        range_row.addStretch()
        
        self.range_combo.currentIndexChanged.connect(self._on_range_changed)
        layout.addLayout(range_row)
        
        # Scan button
        self.scan_btn = QPushButton('Démarrer le scan')
        self.scan_btn.clicked.connect(self._on_scan_clicked)
        layout.addWidget(self.scan_btn)
        
        # Progress bar
        self.progress_bar = QProgressBar()
        self.progress_bar.setVisible(False)
        layout.addWidget(self.progress_bar)
        
        # Results table
        self.results_table = QTableWidget(0, 3)
        self.results_table.setHorizontalHeaderLabels(['Port', 'État', 'Service'])
        header = self.results_table.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.ResizeToContents)
        header.setSectionResizeMode(1, QHeaderView.ResizeToContents)
        header.setSectionResizeMode(2, QHeaderView.Stretch)
        self.results_table.setSortingEnabled(True)
        self.results_table.setAlternatingRowColors(True)
        layout.addWidget(self.results_table)
        
        # Summary
        self.summary_label = QLabel('Pas de scan effectué')
        layout.addWidget(self.summary_label)
        
        # State
        self.pool = QThreadPool.globalInstance()
        self._current_worker = None
    
    def _on_range_changed(self):
        """Port range selection changed."""
        mode = self.range_combo.currentData()
        custom_visible = (mode == 'custom')
        self.port_start_label.setVisible(custom_visible)
        self.port_start_input.setVisible(custom_visible)
        self.port_end_label.setVisible(custom_visible)
        self.port_end_input.setVisible(custom_visible)
    
    def _on_scan_clicked(self):
        """Start port scan."""
        if self._current_worker is not None:
            QMessageBox.warning(self, 'En cours', 'Un scan est déjà en cours')
            return
        
        target = self.target_input.text().strip()
        if not target:
            QMessageBox.warning(self, 'Erreur', 'Entrez une cible (IP ou hostname)')
            return
        
        # Determine ports
        mode = self.range_combo.currentData()
        if mode == 'top100':
            ports = PortScanner.TOP_100_PORTS
        elif mode == 'top1000':
            # Extended list (we'll use top 100 for demo, can extend)
            ports = PortScanner.TOP_100_PORTS
        else:  # custom
            start = self.port_start_input.value()
            end = self.port_end_input.value()
            if start > end:
                start, end = end, start
            ports = list(range(start, end + 1))
        
        # Start scan
        self.progress_bar.setVisible(True)
        self.progress_bar.setMaximum(0)  # indeterminate
        self.results_table.setRowCount(0)
        self.scan_btn.setEnabled(False)
        self.summary_label.setText(f'Scan en cours sur {target}...')
        
        worker = PortScanWorker(target, ports, timeout=2.0)
        worker.signals.finished.connect(self._on_scan_complete)
        worker.signals.progress.connect(lambda msg: self.summary_label.setText(msg))
        self._current_worker = worker
        self.pool.start(worker)
    
    @Slot(object)
    def _on_scan_complete(self, result):
        """Process scan results."""
        self._current_worker = None
        self.progress_bar.setVisible(False)
        self.scan_btn.setEnabled(True)
        
        msg_type, data, error = result
        if error:
            self.summary_label.setText(f'Erreur: {error}')
            return
        
        results = data
        
        # Filter open ports
        open_ports = [r for r in results if r.state == 'open']
        
        # Populate table
        self.results_table.setRowCount(len(open_ports))
        for row, scan_result in enumerate(open_ports):
            port_item = QTableWidgetItem(str(scan_result.port))
            port_item.setFlags(port_item.flags() ^ Qt.ItemIsEditable)
            
            state_item = QTableWidgetItem(scan_result.state)
            state_item.setFlags(state_item.flags() ^ Qt.ItemIsEditable)
            
            service = scan_result.service or 'Unknown'
            service_item = QTableWidgetItem(service)
            service_item.setFlags(service_item.flags() ^ Qt.ItemIsEditable)
            
            self.results_table.setItem(row, 0, port_item)
            self.results_table.setItem(row, 1, state_item)
            self.results_table.setItem(row, 2, service_item)
        
        self.summary_label.setText(
            f'Scan complété: {len(open_ports)} port(s) ouvert(s) / {len(results)} scannés'
        )

    def shutdown(self):
        """Cancel any in-flight scan so its worker stops touching UI state."""
        if self._current_worker is not None:
            try:
                self._current_worker.stop()
            except Exception:
                pass


class InspectorView(QWidget):
    """Main Inspector View with tabbed interface."""
    
    def __init__(self, parent=None):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        
        self.tabs = QTabWidget()
        
        self.connections_tab = ActiveConnectionsTab()
        self.scanner_tab = PortScannerTab()
        
        self.tabs.addTab(self.connections_tab, 'Connexions Actives')
        self.tabs.addTab(self.scanner_tab, 'Port Scanner')
        
        layout.addWidget(self.tabs)

    def shutdown(self):
        """Propagate shutdown to nested tabs (timers + in-flight workers)."""
        for tab in (self.connections_tab, self.scanner_tab):
            if hasattr(tab, 'shutdown'):
                try:
                    tab.shutdown()
                except Exception:
                    pass
