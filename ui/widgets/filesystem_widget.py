from PySide6.QtWidgets import QWidget, QVBoxLayout, QLabel, QFormLayout, QLineEdit, QPushButton
from PySide6.QtCore import Qt, QRunnable, Slot, QObject, Signal, QThreadPool

from modules.filesystem.path_resolver import resolve_user_paths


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


class FilesystemWidget(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.layout = QVBoxLayout(self)
        self.header = QLabel('<b>Filesystem / User Paths</b>')
        self.layout.addWidget(self.header)

        self.form = QFormLayout()
        self.username = QLineEdit(); self.username.setReadOnly(True)
        self.home = QLineEdit(); self.home.setReadOnly(True)
        self.desktop = QLineEdit(); self.desktop.setReadOnly(True)
        self.downloads = QLineEdit(); self.downloads.setReadOnly(True)
        self.documents = QLineEdit(); self.documents.setReadOnly(True)
        self.is_admin = QLineEdit(); self.is_admin.setReadOnly(True)

        self.form.addRow('Username:', self.username)
        self.form.addRow('Home:', self.home)
        self.form.addRow('Desktop:', self.desktop)
        self.form.addRow('Downloads:', self.downloads)
        self.form.addRow('Documents:', self.documents)
        self.form.addRow('Is Admin:', self.is_admin)

        self.layout.addLayout(self.form)

        row = QWidget()
        row_layout = QFormLayout(row)
        self.refresh_btn = QPushButton('Refresh')
        self.refresh_btn.clicked.connect(lambda: self.load_profile(refresh=True))
        row_layout.addRow(self.refresh_btn)
        self.layout.addWidget(row)

        self.pool = QThreadPool.globalInstance()

    def load_profile(self, refresh: bool = False):
        worker = FuncWorker(resolve_user_paths)
        worker.signals.finished.connect(self.on_profile_loaded)
        self.pool.start(worker)

    def on_profile_loaded(self, result):
        if isinstance(result, Exception):
            self.header.setText(f'<b>Filesystem / User Paths</b> — Error: {result}')
            return
        profile = result
        self.username.setText(profile.username or '')
        self.home.setText(profile.home_path or '')
        self.desktop.setText(profile.desktop_path or '')
        self.downloads.setText(profile.downloads_path or '')
        self.documents.setText(profile.documents_path or '')
        self.is_admin.setText(str(profile.is_admin))
