"""Reusable rounded "pill" badge widget: a QLabel with a semi-transparent
colored background, used to render compact status indicators (interface
connectivity, ZTNA state, ...) directly inside table cells via
``QTableWidget.setCellWidget``."""
from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QLabel, QWidget, QHBoxLayout

_KIND_COLORS = {
    'success': ('rgba(34, 197, 94, 0.20)', '#4ade80'),
    'danger': ('rgba(239, 68, 68, 0.20)', '#f87171'),
    'warn': ('rgba(245, 158, 11, 0.20)', '#fbbf24'),
    'info': ('rgba(56, 189, 248, 0.20)', '#38bdf8'),
    'ztna': ('rgba(168, 85, 247, 0.22)', '#c084fc'),
    'neutral': ('rgba(148, 163, 184, 0.18)', '#94a3b8'),
}


class Badge(QLabel):
    """A small rounded, colored status label ("Connecté", "ZTNA Actif", ...)."""

    def __init__(self, text: str = '', kind: str = 'neutral', parent: QWidget = None):
        super().__init__(text, parent)
        self.setAlignment(Qt.AlignCenter)
        self._kind = ''
        self.set_kind(kind)

    def set_kind(self, kind: str) -> None:
        if kind == self._kind:
            return
        self._kind = kind
        bg, fg = _KIND_COLORS.get(kind, _KIND_COLORS['neutral'])
        self.setStyleSheet(
            f"QLabel {{ background-color: {bg}; color: {fg}; "
            f"border-radius: 9px; padding: 2px 10px; font-weight: 600; font-size: 11px; }}"
        )

    def set_text_and_kind(self, text: str, kind: str) -> None:
        if self.text() != text:
            self.setText(text)
        self.set_kind(kind)


def make_badge_cell(text: str, kind: str) -> QWidget:
    """Wrap a Badge in a centered container widget, suitable for
    ``QTableWidget.setCellWidget``/``QTableView`` index widgets (badges
    must not stretch to fill the whole cell)."""
    container = QWidget()
    layout = QHBoxLayout(container)
    layout.setContentsMargins(4, 2, 4, 2)
    layout.setAlignment(Qt.AlignCenter)
    badge = Badge(text, kind)
    layout.addWidget(badge)
    container.badge = badge  # type: ignore[attr-defined]
    return container
