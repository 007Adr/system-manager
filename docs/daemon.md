# System Manager Daemon — opérations

Le daemon est le **processus privilégié** (root / Administrateur) qui exécute
les mutations système. La GUI tourne en utilisateur standard et parle au
daemon via IPC locale JSON-RPC 2.0.

## Transport

| OS | Endpoint |
|----|----------|
| Linux / macOS | Unix socket `~/.system_manager/run/daemon.sock` |
| Windows | Named pipe `\\.\pipe\system-manager-daemon` (fallback TCP `127.0.0.1:47321` si pywin32 absent) |

Authentification : token Bearer généré au démarrage, écrit dans
`~/.system_manager/daemon.token` (permissions `0600`).

## Lancement (développement)

```bash
# Terminal admin / root
python -m daemon

# Session utilisateur
python main.py
```

Feature flag :

- `SM_USE_DAEMON=1` (défaut) — mutations via daemon si joignable
- `SM_USE_DAEMON=0` — legacy in-process (GUI doit être élevée pour les mutations)

## Packaging

```bash
# GUI
python build.py
# ou: pyinstaller --noconfirm system_manager.spec

# Daemon
pyinstaller --noconfirm daemon.spec
```

Sorties :

- `dist/SystemManager/`
- `dist/SystemManagerDaemon/`

## Service Linux (systemd)

Exemple d’unité : [`packaging/system-manager-daemon.service`](../packaging/system-manager-daemon.service)

```bash
sudo cp packaging/system-manager-daemon.service /etc/systemd/system/
# Ajuster ExecStart / WorkingDirectory selon l’install
sudo systemctl daemon-reload
sudo systemctl enable --now system-manager-daemon
journalctl -u system-manager-daemon -f
```

## Service Windows

Voir [`packaging/install_windows_service_nssm.bat`](../packaging/install_windows_service_nssm.bat)
(NSSM). Alternative : wrapper `pywin32` `win32serviceutil` (non fourni ici).

## Logs

| Chemin | Rôle |
|--------|------|
| `~/.system_manager/logs/` (si configuré) / journal systemd | Sortie daemon |
| SQLite `audit_events` | Traçabilité des mutations RPC |

## Mode dégradé (GUI)

Si le daemon est absent, la barre d’état affiche **« Daemon : absent »**.
Les actions privilégiées (pare-feu, kill, cleaner, Proxmox, SSH run) sont
refusées avec un message clair. Les vues en lecture seule restent utilisables.

## Méthodes RPC (MVP + phase 2)

- `system.health.ping`
- `security.firewall.list_rules` / `block_ip` / `set_rule_enabled` / `delete_rule` / `add_simple_rule` / `reorder_rule`
- `system.process.kill_pid` / `kill_tree`
- `system.cleaner.run_full_cleanup` / `clean_temp_files`
- `system.proxmox.vm_action`
- `system.ssh.run_commands`

Chaque requête peut porter un champ `actor` (hook RBAC futur).
