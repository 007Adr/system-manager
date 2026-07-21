# System Manager v2.0.0 — « God Mode »

**Release Windows · architecture 100 % locale · PySide6**

---

## FR — Notes de version

System Manager **v2.0.0** marque la bascule « God Mode » : une console SOC / NetDevOps unifiée, exécutée entièrement en local (aucune télémétrie cloud), avec une UX pensée pour les interventions rapides et les audits.

### Points forts

| Domaine | Capacité |
|--------|----------|
| **Pilotage** | Palette de commandes **Ctrl+K**, menus contextuels riches, mode **Picture-in-Picture (PiP)** |
| **Infra** | Intégration **Proxmox VE**, arbre de processus, hyperviseurs / scan LAN |
| **NetDevOps** | Client **SSH** + déploiement de commandes, scanner de **topologie**, contrôle **ZTNA** |
| **Sécurité** | **FIM** (intégrité fichiers), détection **rogue DHCP/DNS**, pare-feu avec **glisser-déposer**, score de sécurité |
| **Stockage** | S.M.A.R.T., nettoyeur système, analyseur de disques |
| **Gouvernance** | **Multi-profils** (Base de données / SysAdmin / Complet), **mode lecture seule** protégé |
| **Reporting** | Rapports **PDF** et **HTML** d’audit, export CSV, historique d’incidents SQLite |

### Détail des nouveautés

#### UX & productivité
- **Palette Ctrl+K** — navigation instantanée vers n’importe quelle vue, thèmes, rapports, actions ZTNA.
- **PiP** — mini-fenêtre toujours au premier plan pour garder un œil sur les KPI sans monopoliser l’écran.
- **Menus contextuels** — actions contextuelles sur processus, connexions, hôtes, règles de pare-feu.
- Thèmes **Deep Space** (sombre) / clair, barre latérale animée, navigation paresseuse (lazy).

#### Infrastructure & virtualisation
- Vue **Hyperviseur / Proxmox** — connexions API via `proxmoxer`, credentials stockés dans le coffre OS (`keyring`).
- Détection des services locaux critiques (web, BDD, RDP/SSH, Docker, hyperviseurs).
- Scan LAN des hôtes de virtualisation (OUI MAC + ports de management).

#### Réseau & NetDevOps
- **Terminal SSH & déploiement** — exécution de commandes / playbooks légers sur équipements réseau.
- **Scanner de topologie** — découverte et rôles des nœuds du LAN.
- **Contrôle ZTNA** — bascule WireGuard / Tailscale / Twingate depuis l’UI.
- Analyseur de **stabilité UDP** (jitter, perte, RTT), traceroute asynchrone, latence multi-cibles, inspecteur de connexions.

#### Sécurité offensive / défensive (locale)
- **FIM** — baselines SHA-256 persistées en SQLite, détection de modifications.
- **Rogue DHCP / DNS** — capture Scapy (nécessite **Npcap** sous Windows + souvent droits admin).
- Pare-feu Windows avec **réordonnancement DnD** des règles.
- Classification des ports (web / BDD / tunnels) et score de sécurité A–F.

#### Stockage & système
- Lecture **S.M.A.R.T.** (nécessite `smartctl` / outils OS selon la plateforme).
- **Nettoyeur** système guidé, explorateur de fichiers hiérarchique non bloquant.
- **Arbre de processus** avec actions de contrôle (soumises au garde-fou lecture seule).

#### Profils & garde-fous
- Profils **Base de Données**, **SysAdmin/Infra**, **Complet** — filtrage des vues sidebar.
- **Mode lecture seule** — mot de passe local, bloque les actions destructives (kill, règles FW, etc.).
- Sous-processus sécurisés et confirmations pour les opérations sensibles.

#### Reporting & données
- Générateurs de rapports **PDF** (ReportLab) et **HTML**.
- Historique d’**incidents** en SQLite local (`~/.system_manager/telemetry.sqlite3`).
- Architecture **local-only** : config, coffre credentials OS, logs rotatifs — rien n’est envoyé à un SaaS.

---

## EN — Release highlights

**System Manager v2.0.0 (“God Mode”)** is a local-only Windows/Linux PySide6 SOC console: Ctrl+K command palette, PiP, rich context menus, Proxmox + SSH NetDevOps, topology & ZTNA, S.M.A.R.T., FIM, rogue DHCP/DNS, firewall drag-and-drop, process tree, cleaner, multi-profiles, password-protected read-only mode, and PDF/HTML audit reports.

---

## Package Windows (GitHub Release)

### Contenu recommandé de l’asset

```
SystemManager/                 ← zipper CE dossier entier
├── SystemManager.exe          ← lanceur windowed (pas de console)
└── _internal/                 ← Qt, Python deps, QSS, fonts qtawesome, …
```

Build **onedir** (recommandé) : démarrage plus fiable qu’un onefile pour une stack Qt + Scapy + Paramiko + ReportLab.

### Prérequis OS (non embarqués)

| Composant | Pourquoi |
|-----------|----------|
| **Npcap** | Capture paquets Scapy (rogue DHCP/DNS) |
| **smartctl** (smartmontools) | Données S.M.A.R.T. |
| **Droits administrateur** | Pare-feu, capture raw, certaines actions système |
| Clients ZTNA (`wg`, Tailscale, Twingate) | Contrôle des tunnels depuis l’UI |

La base SQLite et la config utilisateur sont créées au **premier lancement** dans `%USERPROFILE%\.system_manager\` — aucun fichier DB n’est fourni dans le zip.

### Construire depuis les sources

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt -r requirements-dev.txt
python build.py --dry-run    # vérifie PyInstaller
python build.py              # produit dist\SystemManager\
```

Puis compressez `dist\SystemManager\` pour l’asset de release GitHub. Le corps de cette release peut être collé tel quel dans *GitHub → Releases → Release notes*.

---

## Remerciements / mention

Édition **God Mode** — monitoring réseau & système, NetDevOps et hygiène sécurité, **sans quitter le poste**.
