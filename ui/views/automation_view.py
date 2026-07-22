"""Vue Automatisation : playbooks + auto-réparation."""
from __future__ import annotations

import json
from datetime import datetime
from typing import Any, Dict, List, Optional

from PySide6.QtCore import QThreadPool, Qt
from PySide6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton, QListWidget,
    QListWidgetItem, QComboBox, QPlainTextEdit, QMessageBox, QGroupBox,
    QSplitter, QFormLayout, QLineEdit, QSpinBox,
)

from core.logging_config import get_logger
from core.paths import get_config_path
from ui.workers import FuncWorker

logger = get_logger(__name__)

_SSH_CONNECTIONS_FILE = get_config_path('ssh_connections.json')
_SSH_NAMESPACE = 'ssh'


def _load_ssh_connections() -> Dict[str, dict]:
    try:
        with open(_SSH_CONNECTIONS_FILE, 'r', encoding='utf-8') as f:
            data = json.load(f)
        if isinstance(data, dict):
            return data
    except FileNotFoundError:
        pass
    except (OSError, ValueError):
        logger.debug('ssh_connections.json unreadable', exc_info=True)
    return {}


class AutomationView(QWidget):
    def __init__(self, parent: Optional[QWidget] = None):
        super().__init__(parent)
        self.pool = QThreadPool.globalInstance()
        self._busy = False
        self._mapping_combos: Dict[str, QComboBox] = {}
        self._pending_apply: Optional[Dict[str, Any]] = None

        layout = QVBoxLayout(self)
        layout.addWidget(QLabel('<b>Automatisation</b>'))

        info = QLabel(
            "Playbooks YAML (observation / suggestion / auto) et moteur d'auto-réparation. "
            "Renseignez le contexte avant Simulation / Appliquer. "
            "Le mode « Appliquer » exécute réellement les étapes ; préférez d'abord « Simulation »."
        )
        info.setWordWrap(True)
        info.setStyleSheet('color: #94A3B8;')
        layout.addWidget(info)

        # --- Context form ---------------------------------------------------
        ctx_box = QGroupBox('Contexte playbook')
        ctx_outer = QVBoxLayout(ctx_box)

        saved_row = QHBoxLayout()
        saved_row.addWidget(QLabel('Connexion SSH:'))
        self.ssh_combo = QComboBox()
        self.ssh_combo.setMinimumWidth(240)
        self.ssh_combo.currentIndexChanged.connect(self._on_ssh_connection_selected)
        saved_row.addWidget(self.ssh_combo)
        refresh_ssh_btn = QPushButton('Actualiser connexions')
        refresh_ssh_btn.clicked.connect(self._reload_ssh_combo)
        saved_row.addWidget(refresh_ssh_btn)
        saved_row.addStretch()
        ctx_outer.addLayout(saved_row)

        form = QFormLayout()
        self.host_input = QLineEdit()
        self.host_input.setPlaceholderText('hôte SSH / Proxmox')
        form.addRow('Hôte:', self.host_input)

        self.port_input = QSpinBox()
        self.port_input.setRange(1, 65535)
        self.port_input.setValue(22)
        form.addRow('Port:', self.port_input)

        self.user_input = QLineEdit()
        self.user_input.setPlaceholderText('utilisateur')
        form.addRow('Utilisateur:', self.user_input)

        self.password_input = QLineEdit()
        self.password_input.setEchoMode(QLineEdit.Password)
        self.password_input.setPlaceholderText('mot de passe (optionnel)')
        form.addRow('Mot de passe:', self.password_input)

        self.key_input = QLineEdit()
        self.key_input.setPlaceholderText('chemin clé privée (optionnel)')
        form.addRow('Clé privée:', self.key_input)

        self.ip_input = QLineEdit()
        self.ip_input.setPlaceholderText('IP à bloquer / cible')
        form.addRow('IP:', self.ip_input)

        self.vmid_input = QLineEdit()
        self.vmid_input.setPlaceholderText('ID VM Proxmox')
        form.addRow('VMID:', self.vmid_input)

        self.node_input = QLineEdit()
        self.node_input.setPlaceholderText('nœud Proxmox')
        form.addRow('Nœud:', self.node_input)

        self.vm_type_input = QLineEdit()
        self.vm_type_input.setPlaceholderText('qemu / lxc')
        self.vm_type_input.setText('qemu')
        form.addRow('Type VM:', self.vm_type_input)

        ctx_outer.addLayout(form)
        layout.addWidget(ctx_box)

        splitter = QSplitter(Qt.Horizontal)

        # --- Playbooks ------------------------------------------------------
        left = QGroupBox('Playbooks')
        left_l = QVBoxLayout(left)
        self.playbook_list = QListWidget()
        left_l.addWidget(self.playbook_list)

        btn_row = QHBoxLayout()
        self.refresh_pb_btn = QPushButton('Actualiser')
        self.refresh_pb_btn.clicked.connect(self._reload_playbooks)
        btn_row.addWidget(self.refresh_pb_btn)
        self.dry_run_btn = QPushButton('Simulation (dry-run)')
        self.dry_run_btn.clicked.connect(lambda: self._run_selected(dry_run=True))
        btn_row.addWidget(self.dry_run_btn)
        self.apply_btn = QPushButton('Appliquer')
        self.apply_btn.clicked.connect(lambda: self._run_selected(dry_run=False))
        btn_row.addWidget(self.apply_btn)
        left_l.addLayout(btn_row)
        splitter.addWidget(left)

        # --- Self-heal ------------------------------------------------------
        right = QGroupBox('Auto-réparation')
        right_l = QVBoxLayout(right)

        mode_row = QHBoxLayout()
        mode_row.addWidget(QLabel('Mode:'))
        self.mode_combo = QComboBox()
        self.mode_combo.addItem('Observer', 'observe')
        self.mode_combo.addItem('Suggérer', 'suggest')
        self.mode_combo.addItem('Automatique', 'auto')
        self.mode_combo.currentIndexChanged.connect(self._on_mode_changed)
        mode_row.addWidget(self.mode_combo)
        self.tick_btn = QPushButton('Évaluer maintenant')
        self.tick_btn.clicked.connect(self._on_tick)
        mode_row.addWidget(self.tick_btn)
        self.clear_btn = QPushButton('Effacer suggestions')
        self.clear_btn.clicked.connect(self._on_clear_suggestions)
        mode_row.addWidget(self.clear_btn)
        mode_row.addStretch()
        right_l.addLayout(mode_row)

        map_box = QGroupBox('Mapping condition → playbook')
        map_l = QFormLayout(map_box)
        self._mapping_form = map_l
        map_btn_row = QHBoxLayout()
        self.save_mapping_btn = QPushButton('Enregistrer le mapping')
        self.save_mapping_btn.clicked.connect(self._on_save_mappings)
        map_btn_row.addWidget(self.save_mapping_btn)
        map_btn_row.addStretch()
        map_l.addRow(map_btn_row)
        right_l.addWidget(map_box)

        right_l.addWidget(QLabel('Suggestions:'))
        self.suggestions_list = QListWidget()
        right_l.addWidget(self.suggestions_list)

        rem_row = QHBoxLayout()
        self.remediate_btn = QPushButton('Exécuter la remédiation')
        self.remediate_btn.setToolTip(
            'Simulation puis application du playbook associé à la suggestion sélectionnée, '
            'avec le contexte du formulaire (et celui de la suggestion).'
        )
        self.remediate_btn.clicked.connect(self._on_execute_remediation)
        rem_row.addWidget(self.remediate_btn)
        rem_row.addStretch()
        right_l.addLayout(rem_row)

        right_l.addWidget(QLabel('Derniers événements d\'audit:'))
        self.audit_list = QListWidget()
        right_l.addWidget(self.audit_list)

        splitter.addWidget(right)
        layout.addWidget(splitter, 1)

        self.output = QPlainTextEdit()
        self.output.setReadOnly(True)
        self.output.setPlaceholderText('Sortie des playbooks…')
        layout.addWidget(self.output)

        self.status_label = QLabel('Prêt')
        layout.addWidget(self.status_label)

        self._sync_mode_combo()
        self._reload_ssh_combo()
        self._reload_playbooks()
        self._reload_mapping_ui()
        self._reload_suggestions()
        self._reload_audit()

    # --- Context ------------------------------------------------------------

    def _reload_ssh_combo(self) -> None:
        self.ssh_combo.blockSignals(True)
        self.ssh_combo.clear()
        self.ssh_combo.addItem('— Saisie manuelle —', None)
        connections = _load_ssh_connections()
        known_ids = set(connections.keys())
        try:
            from core.credential_vault import list_known_account_ids
            known_ids |= set(list_known_account_ids(_SSH_NAMESPACE))
        except Exception:
            pass
        for account_id in sorted(known_ids):
            self.ssh_combo.addItem(account_id, account_id)
        self.ssh_combo.blockSignals(False)

    def _on_ssh_connection_selected(self, _index: int = 0) -> None:
        account_id = self.ssh_combo.currentData()
        if not account_id:
            return
        meta = _load_ssh_connections().get(account_id) or {}
        if meta:
            self.host_input.setText(str(meta.get('host') or ''))
            try:
                self.port_input.setValue(int(meta.get('port') or 22))
            except (TypeError, ValueError):
                self.port_input.setValue(22)
            self.user_input.setText(str(meta.get('username') or meta.get('user') or ''))
            key = meta.get('key_filename') or meta.get('key') or ''
            self.key_input.setText(str(key))
            host = self.host_input.text().strip()
            if host and not self.ip_input.text().strip():
                # Prefill IP field when host looks like an address.
                parts = host.replace(':', '.').split('.')
                if len(parts) == 4 and all(p.isdigit() for p in parts[:4] if p):
                    self.ip_input.setText(host)
        try:
            from core.credential_vault import get_credential
            secret = get_credential(_SSH_NAMESPACE, str(account_id))
            if secret:
                self.password_input.setText(secret)
        except Exception:
            logger.debug('Vault secret not loaded for %s', account_id, exc_info=True)

    def _collect_context(self) -> Dict[str, Any]:
        ctx: Dict[str, Any] = {}
        host = self.host_input.text().strip()
        user = self.user_input.text().strip()
        password = self.password_input.text()
        key = self.key_input.text().strip()
        ip = self.ip_input.text().strip()
        vmid = self.vmid_input.text().strip()
        node = self.node_input.text().strip()
        vm_type = self.vm_type_input.text().strip() or 'qemu'
        port = int(self.port_input.value())

        if host:
            ctx['host'] = host
            ctx['proxmox_host'] = host
        if user:
            ctx['user'] = user
            ctx['proxmox_user'] = user
        if password:
            ctx['password'] = password
        if key:
            ctx['key'] = key
            ctx['key_filename'] = key
        if ip:
            ctx['ip'] = ip
        if vmid:
            try:
                ctx['vmid'] = int(vmid)
            except ValueError:
                ctx['vmid'] = vmid
        if node:
            ctx['node'] = node
        if vm_type:
            ctx['vm_type'] = vm_type
        ctx['port'] = port
        return ctx

    def _prefill_from_suggestion(self, suggestion: Dict[str, Any]) -> None:
        sug_ctx = suggestion.get('context') if isinstance(suggestion, dict) else None
        if not isinstance(sug_ctx, dict):
            return
        if sug_ctx.get('host') or sug_ctx.get('proxmox_host'):
            self.host_input.setText(str(sug_ctx.get('host') or sug_ctx.get('proxmox_host') or ''))
        if sug_ctx.get('user') or sug_ctx.get('proxmox_user'):
            self.user_input.setText(str(sug_ctx.get('user') or sug_ctx.get('proxmox_user') or ''))
        if sug_ctx.get('ip'):
            self.ip_input.setText(str(sug_ctx['ip']))
        if sug_ctx.get('vmid') is not None:
            self.vmid_input.setText(str(sug_ctx['vmid']))
        if sug_ctx.get('node'):
            self.node_input.setText(str(sug_ctx['node']))
        if sug_ctx.get('vm_type'):
            self.vm_type_input.setText(str(sug_ctx['vm_type']))

    def apply_node_context(self, payload: Dict[str, Any]) -> None:
        """Prefill the context form from a Command Center node payload."""
        if not isinstance(payload, dict):
            return
        host = str(payload.get('host') or payload.get('ip') or '').strip()
        user = str(payload.get('username') or payload.get('user') or '').strip()
        if host:
            self.host_input.setText(host)
            self.ip_input.setText(str(payload.get('ip') or host))
        if user:
            self.user_input.setText(user)
        try:
            self.port_input.setValue(int(payload.get('port') or 22))
        except (TypeError, ValueError):
            self.port_input.setValue(22)
        label = payload.get('label') or host
        self.status_label.setText(f'Contexte Command Center: {label}')

    def select_playbook(self, name: str) -> bool:
        name = (name or '').strip()
        if not name:
            return False
        for i in range(self.playbook_list.count()):
            item = self.playbook_list.item(i)
            if item and item.data(Qt.UserRole) == name:
                self.playbook_list.setCurrentRow(i)
                return True
        return False

    def run_named_playbook_dry(self, name: str, payload: Optional[Dict[str, Any]] = None) -> None:
        """Select playbook, apply node context, and start a dry-run."""
        if payload:
            self.apply_node_context(payload)
        if not self.select_playbook(name):
            QMessageBox.information(self, 'Playbook', f'Playbook « {name} » introuvable.')
            return
        self._start_playbook(name, self._collect_context(), dry_run=True, after='offer_apply')

    # --- Mode / playbooks ---------------------------------------------------

    def _sync_mode_combo(self) -> None:
        try:
            from modules.automation.self_healing import get_healing_mode
            mode = get_healing_mode()
        except Exception:
            mode = 'suggest'
        idx = self.mode_combo.findData(mode)
        if idx >= 0:
            self.mode_combo.blockSignals(True)
            self.mode_combo.setCurrentIndex(idx)
            self.mode_combo.blockSignals(False)

    def _on_mode_changed(self) -> None:
        mode = self.mode_combo.currentData()
        try:
            from modules.automation.self_healing import set_healing_mode
            set_healing_mode(mode)
            self.status_label.setText(f'Mode auto-réparation: {mode}')
        except Exception as exc:
            QMessageBox.warning(self, 'Mode', str(exc))

    def _playbook_names(self) -> List[str]:
        names: List[str] = []
        for i in range(self.playbook_list.count()):
            item = self.playbook_list.item(i)
            name = item.data(Qt.UserRole) if item else None
            if name:
                names.append(str(name))
        if names:
            return names
        try:
            from modules.automation.playbooks import load_playbooks
            return [str(p.get('name')) for p in load_playbooks() if p.get('name')]
        except Exception:
            return []

    def _reload_playbooks(self) -> None:
        self.playbook_list.clear()
        try:
            from modules.automation.playbooks import load_playbooks
            playbooks = load_playbooks()
        except Exception as exc:
            self.status_label.setText(f'Erreur playbooks: {exc}')
            return
        for pb in playbooks:
            name = pb.get('name') or '?'
            desc = pb.get('description') or ''
            mode = pb.get('mode_default') or ''
            item = QListWidgetItem(f'{name}  [{mode}] — {desc}')
            item.setData(Qt.UserRole, name)
            self.playbook_list.addItem(item)
        self.status_label.setText(f'{len(playbooks)} playbook(s)')
        self._reload_mapping_ui()

    def _reload_mapping_ui(self) -> None:
        # Clear previous condition rows (keep the save button row at the end).
        form = self._mapping_form
        while form.rowCount() > 1:
            form.removeRow(0)
        self._mapping_combos.clear()

        try:
            from modules.automation.self_healing import (
                get_playbook_mappings, list_condition_keys,
            )
            keys = list_condition_keys()
            mappings = get_playbook_mappings()
        except Exception:
            keys = ['high_cpu', 'proxmox_stopped_vm']
            mappings = {k: '' for k in keys}

        names = self._playbook_names()
        labels = {
            'high_cpu': 'CPU élevé',
            'proxmox_stopped_vm': 'VM Proxmox arrêtée',
        }
        for key in keys:
            combo = QComboBox()
            combo.addItem('— Aucun —', '')
            for name in names:
                combo.addItem(name, name)
            current = mappings.get(key) or ''
            idx = combo.findData(current)
            if idx < 0 and current:
                combo.addItem(current, current)
                idx = combo.findData(current)
            if idx >= 0:
                combo.setCurrentIndex(idx)
            self._mapping_combos[key] = combo
            form.insertRow(form.rowCount() - 1, labels.get(key, key) + ':', combo)

    def _on_save_mappings(self) -> None:
        mappings = {
            key: combo.currentData() or ''
            for key, combo in self._mapping_combos.items()
        }
        try:
            from modules.automation.self_healing import set_playbook_mappings
            set_playbook_mappings(mappings)
        except Exception as exc:
            QMessageBox.warning(self, 'Mapping', str(exc))
            return
        self.status_label.setText('Mapping condition → playbook enregistré')

    def _run_selected(self, dry_run: bool) -> None:
        item = self.playbook_list.currentItem()
        if item is None:
            QMessageBox.information(self, 'Playbook', 'Sélectionnez un playbook.')
            return
        name = item.data(Qt.UserRole)
        context = self._collect_context()
        if not dry_run:
            reply = QMessageBox.question(
                self, 'Confirmation',
                f"Appliquer réellement le playbook « {name} » ?",
                QMessageBox.Yes | QMessageBox.No, QMessageBox.No,
            )
            if reply != QMessageBox.Yes:
                return
        self._start_playbook(name, context, dry_run=dry_run)

    def _start_playbook(
        self,
        name: str,
        context: Dict[str, Any],
        dry_run: bool,
        after: Optional[str] = None,
    ) -> None:
        if self._busy:
            return
        self._busy = True
        self._pending_apply = None
        if after == 'offer_apply':
            self._pending_apply = {'name': name, 'context': dict(context)}
        self.status_label.setText('Exécution…')
        from modules.automation.playbooks import run_playbook
        worker = FuncWorker(run_playbook, name, context, dry_run)
        worker.signals.finished.connect(self._on_playbook_done)
        self.pool.start(worker)

    def _on_playbook_done(self, result) -> None:
        self._busy = False
        pending = self._pending_apply
        self._pending_apply = None
        if isinstance(result, Exception):
            self.status_label.setText(f'Erreur: {result}')
            self.output.appendPlainText(str(result))
            return
        success, messages = result
        self.output.appendPlainText('\n'.join(messages))
        self.output.appendPlainText('---')
        self.status_label.setText('Succès' if success else 'Échec partiel / total')
        self._reload_audit()

        if pending and isinstance(pending, dict):
            name = pending.get('name') or ''
            context = pending.get('context') or {}
            reply = QMessageBox.question(
                self,
                'Appliquer la remédiation',
                f"La simulation du playbook « {name} » est terminée "
                f"({'OK' if success else 'avec des erreurs'}).\n\n"
                "Appliquer réellement maintenant ?",
                QMessageBox.Yes | QMessageBox.No,
                QMessageBox.No if not success else QMessageBox.Yes,
            )
            if reply == QMessageBox.Yes:
                self._start_playbook(name, context, dry_run=False)

    # --- Self-heal tick / suggestions ---------------------------------------

    def _on_tick(self) -> None:
        if self._busy:
            return
        self._busy = True
        self.status_label.setText('Évaluation auto-réparation…')
        from modules.automation.self_healing import tick
        worker = FuncWorker(tick)
        worker.signals.finished.connect(self._on_tick_done)
        self.pool.start(worker)

    def _on_tick_done(self, result) -> None:
        self._busy = False
        if isinstance(result, Exception):
            self.status_label.setText(f'Erreur: {result}')
            return
        self._reload_suggestions()
        self._reload_audit()
        n = len(result or [])
        self.status_label.setText(f'{n} nouvelle(s) suggestion(s)')

    def _on_clear_suggestions(self) -> None:
        try:
            from modules.automation.self_healing import clear_suggestions
            clear_suggestions()
        except Exception as exc:
            QMessageBox.warning(self, 'Suggestions', str(exc))
            return
        self._reload_suggestions()

    def _reload_suggestions(self) -> None:
        self.suggestions_list.clear()
        try:
            from modules.automation.self_healing import get_suggestions
            items = get_suggestions()
        except Exception:
            items = []
        for it in reversed(items[-100:]):
            ts = it.get('ts') or 0
            try:
                dt = datetime.fromtimestamp(ts).strftime('%H:%M:%S')
            except Exception:
                dt = '?'
            pb = it.get('playbook') or '—'
            text = f"[{dt}] {it.get('title')}: {it.get('message')}  → {pb}"
            item = QListWidgetItem(text)
            item.setData(Qt.UserRole, it)
            self.suggestions_list.addItem(item)

    def _on_execute_remediation(self) -> None:
        item = self.suggestions_list.currentItem()
        if item is None:
            QMessageBox.information(
                self, 'Remédiation', 'Sélectionnez une suggestion.',
            )
            return
        suggestion = item.data(Qt.UserRole)
        if not isinstance(suggestion, dict):
            QMessageBox.warning(self, 'Remédiation', 'Suggestion invalide.')
            return

        playbook = (suggestion.get('playbook') or '').strip()
        if not playbook:
            # Fall back to mapping for the suggestion category.
            try:
                from modules.automation.self_healing import get_playbook_mappings
                playbook = (get_playbook_mappings().get(suggestion.get('category') or '') or '').strip()
            except Exception:
                playbook = ''
        if not playbook:
            QMessageBox.information(
                self,
                'Remédiation',
                "Aucun playbook associé à cette suggestion.\n"
                "Configurez le mapping condition → playbook ci-dessus.",
            )
            return

        self._prefill_from_suggestion(suggestion)
        try:
            from modules.automation.self_healing import enrich_context_for_suggestion
            context = enrich_context_for_suggestion(suggestion, self._collect_context())
        except Exception:
            context = self._collect_context()
            sug_ctx = suggestion.get('context') or {}
            if isinstance(sug_ctx, dict):
                for key, val in sug_ctx.items():
                    if key not in context and val not in (None, ''):
                        context[key] = val

        reply = QMessageBox.question(
            self,
            'Remédiation',
            f"Exécuter la remédiation « {playbook} » ?\n"
            "Une simulation (dry-run) sera lancée d'abord, puis confirmation pour appliquer.",
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.No,
        )
        if reply != QMessageBox.Yes:
            return
        self._start_playbook(playbook, context, dry_run=True, after='offer_apply')

    def _reload_audit(self) -> None:
        self.audit_list.clear()
        try:
            from core.database import get_database
            events = get_database().get_audit_events(limit=30)
        except Exception:
            events = []
        for ev in events:
            try:
                dt = datetime.fromtimestamp(ev.timestamp).strftime('%H:%M:%S')
            except Exception:
                dt = '?'
            dry = ' [dry]' if getattr(ev, 'dry_run', False) else ''
            self.audit_list.addItem(
                f"[{dt}] {ev.action}{dry} — {ev.message or ev.target}"
            )

    def shutdown(self) -> None:
        pass
