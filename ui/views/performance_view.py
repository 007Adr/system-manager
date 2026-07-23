from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QLabel, QHBoxLayout, QTableWidget, QTableWidgetItem,
    QSizePolicy, QHeaderView, QCheckBox, QMessageBox, QMenu, QTabWidget,
    QTreeWidget, QTreeWidgetItem, QPushButton, QAbstractItemView,
)
from PySide6.QtCore import QTimer, Qt, QPoint, QThreadPool
import pyqtgraph as pg
from collections import deque
from typing import List
import psutil

from modules.performance.metrics import _collector, MetricsCollector, ProcessEntry
from modules.system.process_control import build_process_tree
from client.privileged import process_kill_tree
from ui.services.daemon_status import degraded_message, privileged_actions_allowed
from ui.workers import FuncWorker


def _format_bytes(n: int) -> str:
    try:
        n = int(n or 0)
    except Exception:
        return "0 B"
    for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
        if n < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024.0
    return f"{n:.1f} PB"


def _format_mbps(bps: float) -> str:
    if bps is None:
        return "0.0 MB/s"
    mib = bps / (1024.0 * 1024.0)
    return f"{mib:.2f} MB/s"


class ProcessTreeTab(QWidget):
    """Process forest visualizer with kill-tree action."""

    def __init__(self, parent=None):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.addWidget(QLabel('<b>Arborescence des processus</b>'))

        btn_row = QHBoxLayout()
        self.refresh_btn = QPushButton('Actualiser')
        self.refresh_btn.clicked.connect(self.reload)
        btn_row.addWidget(self.refresh_btn)
        self.kill_btn = QPushButton('Tuer l\'arbre')
        self.kill_btn.clicked.connect(self._on_kill_tree)
        btn_row.addWidget(self.kill_btn)
        btn_row.addStretch()
        layout.addLayout(btn_row)

        self.tree = QTreeWidget()
        self.tree.setHeaderLabels(['Nom', 'PID', 'Utilisateur', 'CPU %', 'RAM (Mo)'])
        self.tree.header().setSectionResizeMode(0, QHeaderView.Stretch)
        for col in range(1, 5):
            self.tree.header().setSectionResizeMode(col, QHeaderView.ResizeToContents)
        self.tree.setAlternatingRowColors(True)
        self.tree.setSelectionMode(QAbstractItemView.SingleSelection)
        self.tree.setContextMenuPolicy(Qt.CustomContextMenu)
        self.tree.customContextMenuRequested.connect(self._on_context_menu)
        layout.addWidget(self.tree)

        self.status_label = QLabel('Prêt')
        layout.addWidget(self.status_label)

        self.pool = QThreadPool.globalInstance()
        self.reload()

    def reload(self):
        self.status_label.setText('Chargement…')
        self.refresh_btn.setEnabled(False)
        worker = FuncWorker(build_process_tree)
        worker.signals.finished.connect(self._on_loaded)
        self.pool.start(worker)

    def _on_loaded(self, result):
        self.refresh_btn.setEnabled(True)
        if isinstance(result, Exception):
            self.status_label.setText(f'Erreur: {result}')
            return
        self.tree.clear()

        def add_nodes(nodes, parent_item=None):
            for node in nodes or []:
                cols = [
                    node.name,
                    str(node.pid),
                    node.username or '',
                    f'{node.cpu_percent:.1f}',
                    f'{node.memory_mb:.1f}',
                ]
                item = QTreeWidgetItem(cols)
                item.setData(1, Qt.UserRole, node.pid)
                if parent_item is None:
                    self.tree.addTopLevelItem(item)
                else:
                    parent_item.addChild(item)
                add_nodes(node.children, item)

        add_nodes(result or [])
        self.status_label.setText(f'{self.tree.topLevelItemCount()} racine(s)')

    def _selected_pid(self):
        item = self.tree.currentItem()
        if item is None:
            return None
        try:
            return int(item.data(1, Qt.UserRole) or item.text(1))
        except (TypeError, ValueError):
            return None

    def _on_kill_tree(self):
        pid = self._selected_pid()
        if pid is None:
            QMessageBox.information(self, 'Arborescence', 'Sélectionnez un processus.')
            return
        reply = QMessageBox.question(
            self,
            'Confirmation',
            f'Tuer le processus {pid} et tous ses descendants ?',
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.No,
        )
        if reply != QMessageBox.Yes:
            return
        if not privileged_actions_allowed():
            QMessageBox.warning(self, 'Arborescence', degraded_message())
            return
        worker = FuncWorker(process_kill_tree, pid)
        worker.signals.finished.connect(self._on_kill_done)
        self.pool.start(worker)

    def _on_kill_done(self, result):
        if isinstance(result, Exception):
            QMessageBox.warning(self, 'Arborescence', str(result))
            return
        if not getattr(result, 'success', False):
            failed = getattr(result, 'failed', []) or []
            detail = '; '.join(
                f"{f.get('pid')}: {f.get('error')}" for f in failed[:5]
            ) or 'échec'
            QMessageBox.warning(self, 'Arborescence', f'Échec partiel: {detail}')
        else:
            QMessageBox.information(
                self, 'Arborescence',
                f"Arbre tué ({getattr(result, 'killed_count', 0)} processus).",
            )
        self.reload()

    def _on_context_menu(self, pos: QPoint):
        item = self.tree.itemAt(pos)
        if item is None:
            return
        self.tree.setCurrentItem(item)
        menu = QMenu(self)
        action = menu.addAction("Tuer l'arbre")
        chosen = menu.exec(self.tree.viewport().mapToGlobal(pos))
        if chosen == action:
            self._on_kill_tree()


class PerformanceView(QWidget):
    def __init__(self, parent=None, history=120, top_n=15):
        super().__init__(parent)
        self.history_len = history
        self.top_n = top_n

        # collector instance
        self.collector: MetricsCollector = _collector

        # history buffers
        self.cpu_history = deque(maxlen=self.history_len)        # global avg
        self.per_core_history: List[deque] = []                  # list of deques per core
        self.ram_history = deque(maxlen=self.history_len)
        self.disk_read_history = deque(maxlen=self.history_len)
        self.disk_write_history = deque(maxlen=self.history_len)
        self.time_history = deque(maxlen=self.history_len)

        # UI — tabs: live metrics + process tree
        outer = QVBoxLayout(self)
        self.tabs = QTabWidget()
        outer.addWidget(self.tabs)

        metrics_tab = QWidget()
        root = QVBoxLayout(metrics_tab)
        header = QLabel("<b>Performances (Temps réel)</b>")
        header.setAlignment(Qt.AlignLeft)
        root.addWidget(header)

        # Toggles row for CPU series
        toggles_row = QHBoxLayout()
        self.checkbox_global = QCheckBox("Afficher Moyenne Globale")
        self.checkbox_global.setChecked(True)
        self.checkbox_per_core = QCheckBox("Afficher par cœur (per-core)")
        self.checkbox_per_core.setChecked(False)
        toggles_row.addWidget(self.checkbox_global)
        toggles_row.addWidget(self.checkbox_per_core)
        toggles_row.addStretch()
        root.addLayout(toggles_row)

        # connect toggles
        self.checkbox_global.toggled.connect(self._on_toggle_global)
        self.checkbox_per_core.toggled.connect(self._on_toggle_per_core)

        # CPU plot
        self.cpu_plot = pg.PlotWidget(title="CPU % (global + per-core)")
        self.cpu_plot.showGrid(x=True, y=True)
        self.cpu_plot.setYRange(0, 100)
        self.cpu_plot.addLegend(offset=(10, 10))
        self.cpu_curve_global = self.cpu_plot.plot(pen=pg.mkPen(color=(200, 50, 50), width=3), name="Global")
        self.cpu_core_curves: List[pg.PlotDataItem] = []
        root.addWidget(self.cpu_plot, stretch=2)

        # RAM plot
        self.ram_plot = pg.PlotWidget(title="RAM %")
        self.ram_plot.showGrid(x=True, y=True)
        self.ram_plot.setYRange(0, 100)
        self.ram_curve = self.ram_plot.plot(pen=pg.mkPen(color=(50, 150, 250), width=2), name="RAM%")
        root.addWidget(self.ram_plot, stretch=1)

        # Disk I/O plot
        self.io_plot = pg.PlotWidget(title="Disk I/O (MB/s)")
        self.io_plot.showGrid(x=True, y=True)
        self.io_curve_read = self.io_plot.plot(pen=pg.mkPen(color=(20, 200, 20), width=2), name="Read")
        self.io_curve_write = self.io_plot.plot(pen=pg.mkPen(color=(200, 20, 200), width=2), name="Write")
        root.addWidget(self.io_plot, stretch=1)

        # Stats row
        stats_row = QHBoxLayout()
        self.cpu_label = QLabel("CPU: -- %")
        self.ram_label = QLabel("RAM: --")
        self.io_label = QLabel("I/O: --")
        stats_row.addWidget(self.cpu_label)
        stats_row.addStretch()
        stats_row.addWidget(self.ram_label)
        stats_row.addStretch()
        stats_row.addWidget(self.io_label)
        root.addLayout(stats_row)

        # Top processes table
        self.table = QTableWidget(self.top_n, 4)
        self.table.setHorizontalHeaderLabels(["Nom", "PID", "% CPU", "RAM (MB)"])
        self.table.horizontalHeader().setSectionResizeMode(0, QHeaderView.Stretch)
        self.table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeToContents)
        self.table.setSortingEnabled(True)
        self.table.setAlternatingRowColors(True)
        self.table.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Preferred)
        self.table.setContextMenuPolicy(Qt.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self._on_table_context_menu)
        # initialize empty non-editable items for performance updates
        for r in range(self.top_n):
            for c in range(4):
                it = QTableWidgetItem("")
                it.setFlags(it.flags() ^ Qt.ItemIsEditable)
                if c in (2, 3):
                    it.setTextAlignment(Qt.AlignRight | Qt.AlignVCenter)
                self.table.setItem(r, c, it)

        root.addWidget(QLabel("<i>Top processus (par CPU)</i>"))
        root.addWidget(self.table, stretch=1)

        self.tabs.addTab(metrics_tab, 'Temps réel')
        self.process_tree_tab = ProcessTreeTab()
        self.tabs.addTab(self.process_tree_tab, 'Arborescence')

        # timers
        self.update_interval_ms = 1000   # graphs update every 1s
        self.proc_interval_ms = 3000     # processes update every 3s

        self._tick_timer = QTimer(self)
        self._tick_timer.setInterval(self.update_interval_ms)
        self._tick_timer.timeout.connect(self._on_tick)
        self._tick_timer.start()

        self._proc_timer = QTimer(self)
        self._proc_timer.setInterval(self.proc_interval_ms)
        self._proc_timer.timeout.connect(self._update_process_table)
        self._proc_timer.start()

        # first sample to initialize per-core structures
        self._init_from_first_sample()

    def _init_from_first_sample(self):
        m = self.collector.get_metrics()
        core_count = len(m.per_core_percent) if m.per_core_percent else 0
        # initialize histories with zeros
        for _ in range(self.history_len):
            self.cpu_history.append(0.0)
            self.ram_history.append(0.0)
            self.disk_read_history.append(0.0)
            self.disk_write_history.append(0.0)
            self.time_history.append(0.0)

        # per-core deques and curves
        self.per_core_history = []
        self.cpu_core_curves = []
        palette = pg.intColor
        for i in range(core_count):
            dq = deque([0.0]*self.history_len, maxlen=self.history_len)
            self.per_core_history.append(dq)
            color = palette(i, maxValue=core_count) if core_count > 0 else (100, 100, 100)
            curve = self.cpu_plot.plot(pen=pg.mkPen(color=color, width=1), name=f"Core {i}")
            # default per-core visibility follows checkbox (initially False)
            curve.setVisible(self.checkbox_per_core.isChecked())
            self.cpu_core_curves.append(curve)

    def _on_toggle_global(self, checked: bool):
        try:
            self.cpu_curve_global.setVisible(checked)
        except Exception:
            pass

    def _on_toggle_per_core(self, checked: bool):
        for c in self.cpu_core_curves:
            try:
                c.setVisible(checked)
            except Exception:
                pass

    def _on_tick(self):
        m = self.collector.get_metrics()

        # time
        self.time_history.append(m.timestamp)

        # CPU
        self.cpu_history.append(m.cpu_percent)
        core_count = len(m.per_core_percent)
        if core_count != len(self.per_core_history):
            # rebuild curves to match new core count
            for c in self.cpu_core_curves:
                try:
                    self.cpu_plot.removeItem(c)
                except Exception:
                    pass
            self.per_core_history = []
            self.cpu_core_curves = []
            palette = pg.intColor
            for i in range(core_count):
                dq = deque([0.0]*self.history_len, maxlen=self.history_len)
                self.per_core_history.append(dq)
                color = palette(i, maxValue=core_count) if core_count > 0 else (100, 100, 100)
                curve = self.cpu_plot.plot(pen=pg.mkPen(color=color, width=1), name=f"Core {i}")
                curve.setVisible(self.checkbox_per_core.isChecked())
                self.cpu_core_curves.append(curve)

        for i in range(core_count):
            try:
                val = float(m.per_core_percent[i])
            except Exception:
                val = 0.0
            self.per_core_history[i].append(val)

        # RAM
        self.ram_history.append(m.memory_percent)

        # Disk I/O
        read_bps = m.disk_read_rate_bps or 0.0
        write_bps = m.disk_write_rate_bps or 0.0
        self.disk_read_history.append(read_bps)
        self.disk_write_history.append(write_bps)

        # x axis
        x = list(range(-len(self.time_history)+1, 1))

        # update curves
        try:
            if self.checkbox_global.isChecked():
                self.cpu_curve_global.setData(x, list(self.cpu_history))
            else:
                # still update data so toggling back shows recent values
                self.cpu_curve_global.setData(x, list(self.cpu_history))
                self.cpu_curve_global.setVisible(False)
        except Exception:
            pass

        for i, curve in enumerate(self.cpu_core_curves):
            try:
                curve.setData(x, list(self.per_core_history[i]))
            except Exception:
                pass

        try:
            self.ram_curve.setData(x, list(self.ram_history))
        except Exception:
            pass

        read_mbs = [v / (1024.0*1024.0) for v in self.disk_read_history]
        write_mbs = [v / (1024.0*1024.0) for v in self.disk_write_history]
        try:
            self.io_curve_read.setData(x, read_mbs)
            self.io_curve_write.setData(x, write_mbs)
        except Exception:
            pass

        # update labels
        self.cpu_label.setText(f"CPU: {m.cpu_percent:.1f} %")
        ram_total = _format_bytes(m.memory_total)
        ram_used = _format_bytes(m.memory_used)
        ram_avail = _format_bytes(m.memory_available)
        self.ram_label.setText(f"RAM: {ram_used} / {ram_total} ({m.memory_percent:.1f}%)")
        self.io_label.setText(f"I/O: R={_format_mbps(m.disk_read_rate_bps)} W={_format_mbps(m.disk_write_rate_bps)}")

    def _update_process_table(self):
        procs: List[ProcessEntry] = []
        try:
            procs = self.collector.get_top_processes(limit=self.top_n)
        except Exception:
            procs = []

        # update existing rows to avoid flicker
        self.table.setSortingEnabled(False)
        for row_idx in range(self.top_n):
            if row_idx < len(procs):
                p = procs[row_idx]
                name_item = self.table.item(row_idx, 0)
                pid_item = self.table.item(row_idx, 1)
                cpu_item = self.table.item(row_idx, 2)
                ram_item = self.table.item(row_idx, 3)

                if name_item:
                    name_item.setText(p.name or "Inconnu")
                if pid_item:
                    pid_item.setText(str(p.pid))
                if cpu_item:
                    cpu_item.setText(f"{p.cpu_percent:.1f}")
                if ram_item:
                    ram_mb = p.memory_rss / (1024.0 * 1024.0)
                    ram_item.setText(f"{ram_mb:.2f}")

                self.table.setRowHidden(row_idx, False)
            else:
                # hide unused row
                self.table.setRowHidden(row_idx, True)
                # clear content to be safe
                for c in range(4):
                    item = self.table.item(row_idx, c)
                    if item:
                        item.setText("")

        self.table.setSortingEnabled(True)
        # keep header modes and resize for contents where appropriate
        self.table.resizeColumnsToContents()
        self.table.horizontalHeader().setSectionResizeMode(0, QHeaderView.Stretch)

    def _on_table_context_menu(self, pos: QPoint):
        # map pos to global
        gv = self.table.viewport().mapToGlobal(pos)
        item = self.table.itemAt(pos)
        if not item:
            return
        row = item.row()
        pid_item = self.table.item(row, 1)
        if not pid_item:
            return
        try:
            pid = int(pid_item.text())
        except Exception:
            return

        menu = QMenu(self)
        kill_action = menu.addAction("Tuer le processus (Kill)")
        action = menu.exec(gv)
        if action == kill_action:
            self._kill_process_with_confirmation(pid)

    def _kill_process_with_confirmation(self, pid: int):
        reply = QMessageBox.question(
            self,
            "Confirmer kill",
            f"Voulez-vous vraiment tuer le processus PID {pid} ?",
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.No
        )
        if reply != QMessageBox.Yes:
            return

        try:
            p = psutil.Process(pid)
        except psutil.NoSuchProcess:
            QMessageBox.information(self, "Processus introuvable", f"Processus {pid} introuvable.")
            # refresh table
            self._update_process_table()
            return
        except psutil.AccessDenied:
            QMessageBox.warning(self, "Accès refusé", "Accès refusé pour interagir avec ce processus. Re-lancez en administrateur.")
            return
        except Exception as e:
            QMessageBox.warning(self, "Erreur", f"Erreur lors de l'accès au processus: {e}")
            return

        try:
            p.terminate()
        except psutil.AccessDenied:
            QMessageBox.warning(self, "Accès refusé", "Opération non autorisée. Relancez en administrateur.")
            return
        except Exception as e:
            QMessageBox.warning(self, "Erreur", f"Échec de terminate(): {e}")
            return

        try:
            p.wait(timeout=3)
            # success
            self._notify_status(f"Processus {pid} terminé (terminate).")
        except psutil.TimeoutExpired:
            # try force kill
            choice = QMessageBox.question(
                self,
                "Force kill ?",
                f"Le processus {pid} n'a pas répondu à terminate(). Souhaitez-vous forcer le kill ?",
                QMessageBox.Yes | QMessageBox.No,
                QMessageBox.No
            )
            if choice != QMessageBox.Yes:
                self._notify_status(f"Processus {pid} n'a pas été terminé.")
                return
            try:
                p.kill()
            except psutil.AccessDenied:
                QMessageBox.warning(self, "Accès refusé", "Échec de kill() — permissions insuffisantes.")
                return
            except Exception as e:
                QMessageBox.warning(self, "Erreur", f"Échec de kill(): {e}")
                return
            try:
                p.wait(timeout=3)
                self._notify_status(f"Processus {pid} tué (kill).")
            except psutil.TimeoutExpired:
                QMessageBox.warning(self, "Échec", "Le processus n'a pas pu être tué.")
                return

        # refresh process table immediately
        self._update_process_table()

    def _notify_status(self, text: str):
        # show in main window status bar if available, else fallback to info box
        try:
            win = self.window()
            if win and hasattr(win, "statusBar"):
                sb = win.statusBar()
                if sb:
                    sb.showMessage(text, 5000)  # message for 5s
                    return
        except Exception:
            pass
        # fallback: brief info dialog (non-blocking)
        try:
            # non-modal information might be noisy; only use if no statusbar
            QMessageBox.information(self, "Info", text)
        except Exception:
            pass

    def shutdown(self):
        """Stop the graph/process timers so no callback fires after teardown."""
        for timer in (self._tick_timer, self._proc_timer):
            try:
                timer.stop()
            except Exception:
                pass
