# System Manager

**Centre de commandement SOC / NOC 100 % local** — client lourd PySide6 (Windows / Linux).  
Aucune dépendance à un backend web distant pour faire tourner l’application. Les cibles (Proxmox, SSH, ZTNA) sont des infrastructures que **vous** contrôlez.

L’UI ne bloque jamais : I/O via `QThreadPool` / `FuncWorker`, scheduler de jobs local, données sous `~/.system_manager`.

## Fonctionnalités essentielles

| Zone | Contenu |
|------|---------|
| **Dashboard** | KPI (IP publique, uptime, score sécu), graphes live 60 s + historique DuckDB (1 h / 24 h), top processus, dernières alertes |
| **Command Center** | Graphe topologique local (LAN, SSH, Proxmox, ZTNA) + panneau détails et actions (SSH, latence, playbook) |
| **Réseau** | Interfaces / ZTNA, latence multi-cibles, traceroute, inspecteur, stabilité UDP, topologie |
| **Sécurité** | Pare-feu, partages, FIM, rogue DHCP/DNS (Npcap), score de posture, **Chasse aux menaces** (baselines ports) |
| **Automatisation** | Playbooks YAML + Jinja2, self-healing (observe / suggest / auto), audit trail SQLite |
| **Automatisation SSH (Batch)** | Connexions vault (keyring), exécution séquentielle ou fan-out multi-hôtes |
| **Infrastructure / Hyperviseur** | Scan LAN + contrôle Proxmox VE (API token) |
| **Copilote IA** | Optionnel via **Ollama** en local (`127.0.0.1:11434`), modèle par défaut `phi3` — jamais de cloud |
| **Rapports** | CSV / HTML / PDF d’audit |
| **Ops UI** | Tray + alertes, Ctrl+K, thèmes Deep Space / clair, profils (BDD / SysAdmin / Complet), mode lecture seule |

## Prérequis

- Python **3.9+**
- Optionnels selon fonctions : **Npcap** (Scapy), **smartctl**, droits admin, clients WireGuard / Tailscale / Twingate, **Ollama** (copilote)

## Installation & lancement

```bash
python -m venv .venv
# Windows
.venv\Scripts\activate
# Linux / macOS
source .venv/bin/activate

pip install -r requirements.txt -r requirements-dev.txt
python main.py
```

## Build exécutable (PyInstaller onedir)

```powershell
python build.py
```

Sortie : `dist/SystemManager/` (zippez **tout** le dossier pour une release).  
SQLite / DuckDB **non** embarqués : créés au runtime sous `~/.system_manager/`.

## Données locales

| Chemin | Rôle |
|--------|------|
| `~/.system_manager/telemetry.sqlite3` | Incidents, FIM, audit, jobs |
| `~/.system_manager/telemetry.duckdb` | Séries temporelles (CPU, latence, …) |
| `~/.system_manager/playbooks/` | Playbooks YAML |
| `~/.system_manager/*.json` | Thème, profil, SSH/Proxmox (secrets dans le **keyring** OS) |
| `logs/system_manager.log` | Journal applicatif (rotation) |

## Architecture (aperçu)

```
main.py
core/          # paths, SQLite, DuckDB, job_scheduler, vault, destructive_guard
modules/       # logique Qt-free (network, security, automation, telemetry, aiops, …)
ui/            # views, workers, tray, thèmes Deep Space
build.py + system_manager.spec
```

Principes : modules sans Qt · workers asynchrones · secrets hors fichiers · actions destructives gardées (dry-run / lecture seule).

## Tests

```bash
pytest
```

## Licence / notes

Voir `RELEASE_NOTES.md` pour l’historique des releases. Application conçue pour un usage opérateur local (home-lab / BDE / SOC de poste).
