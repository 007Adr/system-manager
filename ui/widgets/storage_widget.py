from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QTableWidget, QTableWidgetItem, QLabel,
    QPushButton, QHBoxLayout, QHeaderView, QStyledItemDelegate
)
from PySide6.QtCore import Qt, QRunnable, Slot, QObject, Signal, QThreadPool, QSize
from PySide6.QtGui import QPainter, QColor, QFontMetrics

try:
    import qtawesome as qta
except Exception:
    qta = None

from modules.storage.disk_manager import list_disks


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
        result = None
        try:
            result = self.fn(*self.args, **self.kwargs)
        except Exception as e:
            result = e
        self.signals.finished.emit(result)


class UsageDelegate(QStyledItemDelegate):
    """Custom delegate to paint an in-cell progress bar with color thresholds and centered metric text."""

    def paint(self, painter: QPainter, option, index):
        # Get percentage from UserRole (float 0..100) or DisplayRole
        val = index.data(Qt.UserRole)
        if val is None:
            try:
                val = float(index.data(Qt.DisplayRole) or 0.0)
            except Exception:
                val = 0.0
        try:
            percent = max(0.0, min(100.0, float(val)))
        except Exception:
            percent = 0.0

        # Try to read used and total bytes/GB from additional roles
        used = index.data(Qt.UserRole + 1)
        total = index.data(Qt.UserRole + 2)
        try:
            used_val = float(used) if used is not None else None
        except Exception:
            used_val = None
        try:
            total_val = float(total) if total is not None else None
        except Exception:
            total_val = None

        rect = option.rect.adjusted(6, 6, -6, -6)
        painter.save()
        painter.setRenderHint(QPainter.Antialiasing, True)

        radius = min(8, rect.height() // 2)

        # Background rounded rect
        bg_color = QColor(245, 245, 245)
        pen_color = QColor(200, 200, 200)
        painter.setPen(pen_color)
        painter.setBrush(bg_color)
        painter.drawRoundedRect(rect, radius, radius)

        # Filled portion
        fill_width = int(rect.width() * (percent / 100.0))
        if fill_width < 1:
            fill_width = 0
        fill_rect = rect.adjusted(0, 0, -(rect.width() - fill_width), 0) if fill_width > 0 else None

        # Color thresholds
        if percent > 90.0:
            color = QColor(200, 40, 40)  # red
        elif percent > 70.0:
            color = QColor(255, 140, 0)  # orange
        else:
            color = QColor(50, 180, 60)  # green

        if fill_rect:
            painter.setPen(Qt.NoPen)
            painter.setBrush(color)
            # If fill width small, draw rounded rect but cap radius to width
            fill_radius = max(1, min(radius, fill_rect.height() // 2, fill_rect.width() // 2))
            painter.drawRoundedRect(fill_rect, fill_radius, fill_radius)

        # Border (draw on top)
        painter.setPen(pen_color)
        painter.setBrush(Qt.NoBrush)
        painter.drawRoundedRect(rect, radius, radius)

        # Text overlay: prefer 'used GB / total GB' if available, otherwise percent
        fm = QFontMetrics(painter.font())
        if used_val is not None and total_val is not None:
            text = f"{int(used_val)} GB / {int(total_val)} GB"
        else:
            text = f"{int(percent)}%"

        text_w = fm.horizontalAdvance(text)
        text_h = fm.height()
        tx = rect.x() + (rect.width() - text_w) / 2
        ty = rect.y() + (rect.height() + text_h) / 2 - fm.descent()

        # Determine text color for contrast: if filled area covers majority (>50%) use white, else dark
        text_color = QColor(30, 30, 30)
        try:
            if percent >= 50.0:
                # if filled color is dark-ish, use white for contrast
                text_color = QColor(255, 255, 255)
            else:
                text_color = QColor(30, 30, 30)
        except Exception:
            text_color = QColor(30, 30, 30)

        painter.setPen(text_color)
        painter.drawText(int(tx), int(ty), text)

        painter.restore()

    def sizeHint(self, option, index):
        return QSize(160, 28)


class StorageWidget(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.layout = QVBoxLayout(self)
        self.header = QLabel('<b>Storage</b>')
        self.layout.addWidget(self.header)

        btn_row = QHBoxLayout()
        self.refresh_btn = QPushButton('Refresh')
        self.refresh_btn.clicked.connect(lambda: self.load_disks(refresh=True))
        btn_row.addWidget(self.refresh_btn)
        btn_row.addStretch()
        self.layout.addLayout(btn_row)

        # Columns: Device, Mount, FS, Total (GB), Usage (% progress), Removable, System, Model, Serial
        self.table = QTableWidget(0, 9)
        self.table.setHorizontalHeaderLabels([
            'Device', 'Mount', 'FS', 'Total (GB)', 'Usage', 'Removable', 'System', 'Model', 'Serial'
        ])

        header = self.table.horizontalHeader()
        # Resize: all but last -> ResizeToContents, last -> Stretch
        for col in range(self.table.columnCount() - 1):
            header.setSectionResizeMode(col, QHeaderView.ResizeToContents)
        header.setSectionResizeMode(self.table.columnCount() - 1, QHeaderView.Stretch)

        # Install delegate for Usage column (index 4)
        self.usage_delegate = UsageDelegate(self.table)
        self.table.setItemDelegateForColumn(4, self.usage_delegate)

        self.layout.addWidget(self.table)

        self.pool = QThreadPool.globalInstance()

    def load_disks(self, refresh: bool = False):
        worker = FuncWorker(list_disks, refresh)
        worker.signals.finished.connect(self.on_disks_loaded)
        self.pool.start(worker)

    def on_disks_loaded(self, result):
        if isinstance(result, Exception):
            # show error
            self.header.setText(f"<b>Storage</b> — Error: {result}")
            return
        disks = result
        self.table.setRowCount(0)
        for d in disks:
            row = self.table.rowCount()
            self.table.insertRow(row)

            # Device with icon
            device_item = QTableWidgetItem(getattr(d, 'device_name', ''))
            try:
                model_str = (getattr(d, 'model', '') or '')
                icon = None
                if qta:
                    m = model_str.upper()
                    if 'SSD' in m or 'NVME' in m or 'PCI' in m:
                        icon = qta.icon('fa.microchip')
                    else:
                        icon = qta.icon('fa.hdd')
                if icon:
                    device_item.setIcon(icon)
            except Exception:
                pass

            mount_item = QTableWidgetItem(getattr(d, 'mount_point', ''))
            fs_item = QTableWidgetItem(getattr(d, 'filesystem', ''))

            total = getattr(d, 'total_gb', 0.0) or 0.0
            used = getattr(d, 'used_gb', 0.0) or 0.0
            free = getattr(d, 'free_gb', 0.0) or 0.0

            total_item = QTableWidgetItem(f"{total}")
            total_item.setTextAlignment(Qt.AlignRight | Qt.AlignVCenter)

            # Usage item: store percent in UserRole and blank display
            percent = 0.0
            try:
                if total > 0:
                    percent = (used / total) * 100.0
            except Exception:
                percent = 0.0
            usage_item = QTableWidgetItem('')
            usage_item.setData(Qt.UserRole, percent)
            # store used and total GB for delegate text
            usage_item.setData(Qt.UserRole + 1, used)
            usage_item.setData(Qt.UserRole + 2, total)
            # tooltip with precise values
            try:
                usage_item.setToolTip(f"{used:.2f} GB / {total:.2f} GB ({percent:.1f}%)")
            except Exception:
                usage_item.setToolTip(f"{percent:.1f}%")

            removable_item = QTableWidgetItem(str(getattr(d, 'is_removable', False)))
            system_item = QTableWidgetItem(str(getattr(d, 'is_system', False)))
            model_item = QTableWidgetItem(str(getattr(d, 'model', '') or ''))
            serial_item = QTableWidgetItem(str(getattr(d, 'serial', '') or ''))

            # Set alignment for numeric columns
            self.table.setItem(row, 0, device_item)
            self.table.setItem(row, 1, mount_item)
            self.table.setItem(row, 2, fs_item)
            self.table.setItem(row, 3, total_item)
            self.table.setItem(row, 4, usage_item)
            self.table.setItem(row, 5, removable_item)
            self.table.setItem(row, 6, system_item)
            self.table.setItem(row, 7, model_item)
            self.table.setItem(row, 8, serial_item)

        # Optionally, refresh header geometry
        self.table.resizeRowsToContents()
        self.table.viewport().update()
