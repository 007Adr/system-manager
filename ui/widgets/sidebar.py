from PySide6.QtWidgets import QWidget, QVBoxLayout, QListWidget, QListWidgetItem
from PySide6.QtCore import Signal, Qt

try:
    import qtawesome as qta
except Exception:
    qta = None


class Sidebar(QWidget):
    """
    Sidebar navigation emitting navigation_requested(key: str).
    Keys: 'dashboard','storage','network','security','performance'
    """
    navigation_requested = Signal(str)

    def __init__(self, parent=None, width=220):
        super().__init__(parent)
        self.setFixedWidth(width)
        self._build_ui()

    def _build_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(8, 8, 8, 8)
        layout.setSpacing(6)

        self.list = QListWidget()
        self.list.setAlternatingRowColors(True)
        self.list.setSelectionMode(QListWidget.SingleSelection)
        self.list.setFocusPolicy(Qt.NoFocus)
        self.list.itemActivated.connect(self._on_item_activated)
        layout.addWidget(self.list)

        # Add navigation items (key stored in item.data(Qt.UserRole))
        def add_item(text, key, icon_name=None):
            item = QListWidgetItem(text)
            item.setData(Qt.UserRole, key)
            if qta and icon_name:
                try:
                    item.setIcon(qta.icon(icon_name))
                except Exception:
                    pass
            self.list.addItem(item)

        add_item("Dashboard", "dashboard", "fa.home" if qta else None)
        add_item("Stockage", "storage", "fa.hdd" if qta else None)
        add_item("Réseau", "network", "fa.network-wired" if qta else None)
        add_item("Routage", "routing", "fa.exchange-alt" if qta else None)
        add_item("Sécurité", "security", "fa.shield-alt" if qta else None)
        add_item("Performances", "performance", "fa.tachometer" if qta else None)

        # Select default
        if self.list.count():
            self.list.setCurrentRow(0)

        current = self.list.currentItem()
        if current:
            key = current.data(Qt.UserRole)
            # emit after UI constructed
            self.navigation_requested.emit(key)

    def _on_item_activated(self, item: QListWidgetItem):
        key = item.data(Qt.UserRole)
        if key:
            self.navigation_requested.emit(key)

    def select(self, key: str):
        """Programmatic selection by key."""
        for i in range(self.list.count()):
            item = self.list.item(i)
            if item.data(Qt.UserRole) == key:
                self.list.setCurrentRow(i)
                return
