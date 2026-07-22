"""Entrypoint pour l'application PySide6."""
import sys

from core.logging_config import setup_logging
setup_logging()

# Hide every child console on Windows (PowerShell/ping/arp) — critical for the
# windowed PyInstaller .exe where otherwise consoles flash continuously.
from core.safe_subprocess import install_no_window_patch
install_no_window_patch()

try:
    from PySide6.QtWidgets import QApplication
    from ui.main_window import MainWindow
    from ui.services.tray_manager import load_app_icon
    from ui.styles import theme_manager
except Exception as e:
    print('PySide6 is required to run the UI:', e)
    sys.exit(1)


def main():
    app = QApplication(sys.argv)
    app.setApplicationName('System Manager')
    app.setOrganizationName('System Manager')
    app.setWindowIcon(load_app_icon())
    # Keep running in the system tray when the main window is closed; the
    # app only truly exits via MainWindow's explicit quit path.
    app.setQuitOnLastWindowClosed(False)

    theme_manager.apply_theme(app, theme_manager.load_saved_theme())

    win = MainWindow()
    win.show()
    sys.exit(app.exec())


if __name__ == '__main__':
    main()
