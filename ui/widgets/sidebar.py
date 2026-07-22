"""Sidebar navigation with a smoothly animated accent indicator that
slides to track the currently selected item (QPropertyAnimation on the
indicator's geometry, eased with OutCubic for a fluid, premium feel)."""
from PySide6.QtWidgets import QWidget, QVBoxLayout, QListWidget, QListWidgetItem
from PySide6.QtCore import Signal, Qt, QRect, QPropertyAnimation, QEasingCurve, QTimer

try:
    import qtawesome as qta
except ImportError:
    qta = None

_INDICATOR_WIDTH = 4
_INDICATOR_COLOR = '#22D3EE'
_ANIM_DURATION_MS = 220


class Sidebar(QWidget):
    """
    Sidebar navigation emitting navigation_requested(key: str).
    Keys: 'dashboard','storage','network','routing','security','performance',
    'infrastructure','incidents'
    """
    navigation_requested = Signal(str)

    def __init__(self, parent=None, width=220):
        super().__init__(parent)
        self.setFixedWidth(width)
        self._indicator_anim: QPropertyAnimation = None
        self._build_ui()

    def _build_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(8, 8, 8, 8)
        layout.setSpacing(6)

        self.list = QListWidget()
        self.list.setAlternatingRowColors(False)
        self.list.setSelectionMode(QListWidget.SingleSelection)
        self.list.setFocusPolicy(Qt.NoFocus)
        self.list.itemActivated.connect(self._on_item_activated)
        self.list.currentRowChanged.connect(self._on_current_row_changed)
        layout.addWidget(self.list)

        # Animated accent bar overlaid on the sidebar, positioned to track
        # the vertical span of the selected list item.
        self.indicator = QWidget(self)
        self.indicator.setStyleSheet(
            f"background-color: {_INDICATOR_COLOR}; border-radius: 2px;"
        )
        self.indicator.setFixedWidth(_INDICATOR_WIDTH)
        self.indicator.hide()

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
        add_item("Command Center", "command_center", "fa5s.project-diagram" if qta else None)
        add_item("Stockage", "storage", "fa.hdd" if qta else None)
        add_item("Réseau", "network", "fa.network-wired" if qta else None)
        add_item("Routage", "routing", "fa.exchange-alt" if qta else None)
        add_item("Sécurité", "security", "fa.shield-alt" if qta else None)
        add_item("Infrastructure", "infrastructure", "fa.server" if qta else None)
        add_item("Hyperviseur", "hypervisor", "fa5s.server" if qta else None)
        add_item("Performances", "performance", "fa.tachometer" if qta else None)
        add_item("Historique", "incidents", "fa.history" if qta else None)
        add_item("Automatisation SSH (Batch)", "deployment", "fa5s.terminal" if qta else None)
        add_item("Automatisation", "automation", "fa5s.cogs" if qta else None)
        add_item("Copilote IA", "copilot", "fa5s.robot" if qta else None)

        # Select default
        if self.list.count():
            self.list.setCurrentRow(0)

        current = self.list.currentItem()
        if current:
            key = current.data(Qt.UserRole)
            # Position the indicator once layout has settled, then emit.
            QTimer.singleShot(0, lambda: self._move_indicator(self.list.currentRow(), animate=False))
            self.navigation_requested.emit(key)

    def _on_item_activated(self, item: QListWidgetItem):
        key = item.data(Qt.UserRole)
        if key:
            self.navigation_requested.emit(key)

    def _on_current_row_changed(self, row: int):
        self._move_indicator(row, animate=True)

    def _move_indicator(self, row: int, animate: bool) -> None:
        item = self.list.item(row)
        if item is None:
            self.indicator.hide()
            return
        rect = self.list.visualItemRect(item)
        if rect.isNull() or rect.height() <= 0:
            # Viewport geometry not settled yet (e.g. during construction);
            # retry on the next event loop tick instead of animating to (0, 0).
            QTimer.singleShot(0, lambda: self._move_indicator(row, animate=False))
            return
        top_left_in_sidebar = self.list.mapTo(self, rect.topLeft())
        target = QRect(0, top_left_in_sidebar.y() + 2, _INDICATOR_WIDTH, rect.height() - 4)

        if animate and self.indicator.isVisible():
            if self._indicator_anim is not None:
                self._indicator_anim.stop()
            anim = QPropertyAnimation(self.indicator, b"geometry", self)
            anim.setDuration(_ANIM_DURATION_MS)
            anim.setEasingCurve(QEasingCurve.OutCubic)
            anim.setStartValue(self.indicator.geometry())
            anim.setEndValue(target)
            anim.start()
            self._indicator_anim = anim
        else:
            self.indicator.setGeometry(target)

        self.indicator.show()
        self.indicator.raise_()

    def resizeEvent(self, event):
        super().resizeEvent(event)
        self._move_indicator(self.list.currentRow(), animate=False)

    def select(self, key: str):
        """Programmatic selection by key."""
        for i in range(self.list.count()):
            item = self.list.item(i)
            if item.data(Qt.UserRole) == key:
                self.list.setCurrentRow(i)
                return

    def apply_allowed_views(self, allowed_keys) -> None:
        """Show/hide sidebar entries according to the active profile."""
        allowed = set(allowed_keys or ())
        first_visible_row = None
        for i in range(self.list.count()):
            item = self.list.item(i)
            key = item.data(Qt.UserRole)
            hidden = key not in allowed
            item.setHidden(hidden)
            if not hidden and first_visible_row is None:
                first_visible_row = i
        current = self.list.currentItem()
        if current is None or current.isHidden():
            if first_visible_row is not None:
                self.list.setCurrentRow(first_visible_row)
                key = self.list.item(first_visible_row).data(Qt.UserRole)
                if key:
                    self.navigation_requested.emit(key)
        self._move_indicator(self.list.currentRow(), animate=False)