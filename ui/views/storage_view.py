from PySide6.QtWidgets import QWidget, QVBoxLayout, QHBoxLayout, QTabWidget
from ui.widgets.storage_widget import StorageWidget, SmartHealthWidget
from ui.widgets.filesystem_widget import FilesystemWidget
from ui.views.disk_analyzer_view import DiskAnalyzerView


class StorageView(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        
        # Tab widget for Disks and Analyzer
        self.tabs = QTabWidget()
        
        # Tab 1: Disks overview (existing widgets) + S.M.A.R.T. health below
        disks_tab = QWidget()
        disks_tab_layout = QVBoxLayout(disks_tab)
        disks_layout = QHBoxLayout()
        self.storage = StorageWidget()
        self.filesystem = FilesystemWidget()
        disks_layout.addWidget(self.storage, 2)
        disks_layout.addWidget(self.filesystem, 1)
        disks_tab_layout.addLayout(disks_layout, 2)
        self.smart_health = SmartHealthWidget()
        disks_tab_layout.addWidget(self.smart_health, 1)
        self.tabs.addTab(disks_tab, 'Disques locaux')
        
        # Tab 2: Disk Analyzer
        self.analyzer = DiskAnalyzerView()
        self.tabs.addTab(self.analyzer, 'Analyseur d\'espace')
        
        layout.addWidget(self.tabs)

    def shutdown(self):
        """Cancel any in-flight disk scan before the app closes."""
        if hasattr(self.analyzer, 'shutdown'):
            try:
                self.analyzer.shutdown()
            except Exception:
                pass
