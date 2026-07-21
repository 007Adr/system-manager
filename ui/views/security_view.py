from PySide6.QtWidgets import QWidget, QVBoxLayout, QTableWidget, QTableWidgetItem, QPushButton, QHeaderView, QLabel, QHBoxLayout, QMenu, QMessageBox
from PySide6.QtGui import QAction, QCursor
from PySide6.QtCore import Qt, QRunnable, Slot, QObject, Signal, QThreadPool, QPoint

import psutil

from modules.security.ports import list_listening_ports


class WorkerSignals(QObject):
    finished = Signal(object)


class FuncWorker(QRunnable):
    def __init__(self, fn, *args, **kwargs):
        super().__init__()
        self.fn = fn
        self.args = args
        self.kwargs = kwargs
        self.signals = WorkerSignals()

    @Slot()
    def run(self):
        try:
            res = self.fn(*self.args, **self.kwargs)
        except Exception as e:
            res = e
        self.signals.finished.emit(res)


from PySide6.QtWidgets import QWidget, QVBoxLayout, QTableWidget, QTableWidgetItem, QPushButton, QHeaderView, QLabel, QHBoxLayout, QMenu, QMessageBox, QTabWidget
from PySide6.QtGui import QAction, QCursor
from PySide6.QtCore import Qt, QRunnable, Slot, QObject, Signal, QThreadPool, QPoint

import psutil

from modules.security.ports import list_listening_ports
from ui.views.shares_view import SharesView
from ui.views.firewall_view import FirewallView


class WorkerSignals(QObject):
    finished = Signal(object)


class FuncWorker(QRunnable):
    def __init__(self, fn, *args, **kwargs):
        super().__init__()
        self.fn = fn
        self.args = args
        self.kwargs = kwargs
        self.signals = WorkerSignals()

    @Slot()
    def run(self):
        try:
            res = self.fn(*self.args, **self.kwargs)
        except Exception as e:
            res = e
        self.signals.finished.emit(res)


class SecurityView(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        main_layout = QVBoxLayout(self)

        self.tabs = QTabWidget()
        main_layout.addWidget(self.tabs)

        # Ports tab
        ports_tab = QWidget()
        ports_layout = QVBoxLayout(ports_tab)
        header = QLabel('<b>Audit des ports en écoute</b>')
        ports_layout.addWidget(header)

        btn_row = QHBoxLayout()
        self.refresh_btn = QPushButton('Refresh')
        self.refresh_btn.clicked.connect(lambda: self.load_ports(refresh=True))
        btn_row.addWidget(self.refresh_btn)
        btn_row.addStretch()
        ports_layout.addLayout(btn_row)

        # Table: Protocol, Address, Port, PID, Process
        self.table = QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels(['Protocole', 'Adresse locale', 'Port', 'PID', 'Processus'])
        header_h = self.table.horizontalHeader()
        for col in range(self.table.columnCount() - 1):
            header_h.setSectionResizeMode(col, QHeaderView.ResizeToContents)
        header_h.setSectionResizeMode(self.table.columnCount() - 1, QHeaderView.Stretch)
        self.table.setSortingEnabled(True)
        ports_layout.addWidget(self.table)

        # context menu
        self.table.setContextMenuPolicy(Qt.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self._on_context_menu)

        self.tabs.addTab(ports_tab, 'Ports en écoute')

        # Shares tab
        self.shares_view = SharesView()
        self.tabs.addTab(self.shares_view, 'Partages locaux')

        # Firewall tab
        self.firewall_view = FirewallView()
        self.tabs.addTab(self.firewall_view, 'Pare-feu')

        self.pool = QThreadPool.globalInstance()
        self.load_ports()

    def load_ports(self, refresh: bool = False):
        worker = FuncWorker(list_listening_ports)
        worker.signals.finished.connect(self.on_ports_loaded)
        self.pool.start(worker)

    def on_ports_loaded(self, result):
        if isinstance(result, Exception):
            header = self.findChild(QLabel)
            if header:
                header.setText(f"<b>Audit des ports en écoute</b> — Error: {result}")
            return
        ports = result
        self.table.setRowCount(0)
        for p in ports:
            row = self.table.rowCount()
            self.table.insertRow(row)
            self.table.setItem(row, 0, QTableWidgetItem(p.protocol))
            self.table.setItem(row, 1, QTableWidgetItem(str(p.local_address or '')))
            self.table.setItem(row, 2, QTableWidgetItem(str(p.local_port or '')))
            self.table.setItem(row, 3, QTableWidgetItem(str(p.pid or '')))
            self.table.setItem(row, 4, QTableWidgetItem(str(p.process_name or '')))
        self.table.resizeRowsToContents()

    def _on_context_menu(self, point: QPoint):
        item = self.table.itemAt(point)
        if not item:
            return
        row = item.row()
        pid_item = self.table.item(row, 3)
        proc_item = self.table.item(row, 4)
        if not pid_item:
            return
        try:
            pid = int(pid_item.text())
        except Exception:
            QMessageBox.information(self, 'Information', 'PID invalide.')
            return
        proc_name = proc_item.text() if proc_item else ''

        menu = QMenu(self)
        kill_action = QAction('Tuer le processus (Kill)', self)
        menu.addAction(kill_action)

        def do_kill(mode: str = 'kill'):
            # mode: 'terminate' (SIGTERM) or 'kill' (SIGKILL)
            reply = QMessageBox.question(
                self,
                'Confirmation',
                f"Êtes-vous sûr de vouloir {'forcer l\'arrêt' if mode=='kill' else 'arrêter'} le processus {proc_name} (PID: {pid}) ?",
                QMessageBox.Yes | QMessageBox.No
            )
            if reply != QMessageBox.Yes:
                return
            try:
                p = psutil.Process(pid)
                if mode == 'terminate':
                    p.terminate()
                else:
                    p.kill()
                p.wait(timeout=3)
                QMessageBox.information(self, 'Succès', f'Processus {proc_name} (PID: {pid}) arrêté avec succès ({"KILL" if mode=="kill" else "TERM"}).')
                # update status bar if possible
                try:
                    w = self.window()
                    if w and hasattr(w, 'statusBar'):
                        w.statusBar().showMessage(f'Processus {proc_name} (PID: {pid}) arrêté.', 5000)
                except Exception:
                    pass
                # refresh table
                self.load_ports(refresh=True)
            except psutil.AccessDenied:
                QMessageBox.critical(self, 'Accès refusé', 'Action interdite : élevez les privilèges et relancez l\'application en tant qu\'Administrateur.')
            except psutil.NoSuchProcess:
                QMessageBox.information(self, 'Info', 'Le processus n\'existe plus.')
                self.load_ports(refresh=True)
            except Exception as exc:
                QMessageBox.critical(self, 'Erreur', f'Impossible de tuer le processus: {exc}')

        # add both terminate and kill actions
        term_action = QAction('Arrêter (TERM)', self)
        force_action = QAction('Forcer (KILL)', self)
        term_action.triggered.connect(lambda: do_kill('terminate'))
        force_action.triggered.connect(lambda: do_kill('kill'))
        menu.addAction(term_action)
        menu.addAction(force_action)
        menu.exec_(self.table.viewport().mapToGlobal(point))
