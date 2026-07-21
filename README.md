# System Manager

Plateforme de monitoring réseau et système multiplateforme (Windows / Linux)
construite avec **PySide6**. L'interface graphique ne bloque jamais : toute
opération I/O (scan réseau, disque, résolution DNS, PowerShell/subprocess...)
est déportée dans `QThreadPool` / `QRunnable` ou des threads dédiés, et les
tableaux se mettent à jour cellule par cellule pour éviter tout clignotement.

## Sommaire

- [Fonctionnalités](#fonctionnalités)
- [Architecture](#architecture)
- [Installation (développement)](#installation-développement)
- [Lancer l'application](#lancer-lapplication)
- [Tests](#tests)
- [Build — exécutable autonome (PyInstaller)](#build--exécutable-autonome-pyinstaller)
- [Configuration utilisateur](#configuration-utilisateur)
- [Compatibilité multiplateforme](#compatibilité-multiplateforme)

## Fonctionnalités

- **Dashboard** — design system "Deep Space" (`#0F172A`/`#1E293B`, cartes
  avec ombre portée `QGraphicsDropShadowEffect`) :
  - **Bannière KPI** : IP publique + FAI (résolution asynchrone, ipapi.co),
    Uptime système, **Score de Sécurité** (0-100, note A-F).
  - Mini-graphiques `pyqtgraph` néon (cyan/magenta/vert fluo, remplissage
    semi-transparent `fillLevel=0`, anticrénelé, sans grille) pour le CPU,
    la RAM et la latence réseau sur les 60 dernières secondes.
  - Détails sécurité (partages publics), espace disque, export d'un
    rapport CSV consolidé.
- **Stockage** : liste des disques (psutil + PowerShell/`lsblk`) et
  **explorateur hiérarchique** (`QTreeView` + `QFileSystemModel`) qui
  déplie les dossiers à la demande sans jamais bloquer l'UI ; un
  delegate personnalisé (`QStyle.drawControl(CE_ProgressBar)`) peint une
  barre colorée directement dans la colonne "Taille" pour visualiser
  l'espace relatif occupé par chaque élément.
- **Réseau** :
  - Interfaces (MAC, IPv4/IPv6, débit **Upload/Download temps réel en
    Mo/s**, MTU) avec **badges visuels arrondis** ("Connecté" / "ZTNA
    Actif" / "Down") et détection des interfaces virtuelles/VPN/ZTNA/
    hyperviseur (`wg`, `tun`, `tap`, `vEthernet`, Tailscale, ZeroTier,
    Twingate, WireGuard...). Pour les tunnels WireGuard, affichage de
    l'endpoint distant, de l'ancienneté du dernier handshake et des
    plages IP routées.
  - **Contrôle ZTNA** (nouveau) : détecte les clients WireGuard /
    Tailscale / Twingate installés et permet de basculer le tunnel,
    compte ou réseau actif directement depuis l'UI (`wg-quick`,
    `tailscale switch`, `twingate auth`), en tâche de fond.
  - **Analyseur de Stabilité UDP** (nouveau) : mesure la gigue (jitter),
    la perte de paquets et le RTT sur un vrai aller-retour UDP (requête
    DNS légère), avec un verdict de stabilité (Excellent/Bon/Instable...)
    pertinent pour les usages temps réel exigeants (jeux, VoIP).
  - **Latence** : suivi multi-cibles (ping), graphique temps réel,
    pause/reprise par cible, persistance des cibles.
  - **Routage** : table de routage système avec résolution des noms
    d'interfaces, et **Traceroute visuel asynchrone** — chaque saut
    s'affiche dès qu'il est résolu (sans attendre la fin de la trace).
  - **Inspecteur réseau** : connexions actives (`psutil.net_connections`),
    résolution DNS inverse en arrière-plan avec cache, filtres (loopback,
    ESTABLISHED, recherche libre), menu contextuel (tuer le processus,
    copier l'IP, ping rapide, **exporter la sélection en CSV**), export
    CSV complet, et scanner de ports TCP asynchrone (Top 100 / Top 1000 /
    plage personnalisée).
- **Infrastructure** :
  - **Services locaux critiques** : détection des serveurs web (nginx,
    Apache, IIS), bases de données (MySQL, PostgreSQL, MongoDB, Redis,
    SQL Server), clients d'accès distant (SSH, RDP, VNC, TeamViewer,
    AnyDesk), moteurs de conteneurs (Docker, containerd) et hyperviseurs
    locaux (VMware, VirtualBox, Hyper-V, Proxmox VE).
  - **Scan LAN hyperviseurs/VM** : analyse la table ARP locale, identifie
    les fournisseurs de virtualisation via les préfixes OUI des adresses
    MAC (VMware, VirtualBox, Xen, QEMU/KVM, Hyper-V) et sonde les ports de
    management usuels (Proxmox 8006, ESXi 902...).
- **Sécurité** : ports en écoute avec **panneau de filtres zéro-latence**
  (`QSortFilterProxyModel` — Web / Bases de données / Tunnels-Accès
  distant / Inconnus, filtré instantanément sans jamais relancer le scan
  backend), partages locaux SMB/NFS (détection des partages publics),
  règles de pare-feu (Windows Firewall / ufw / iptables), **comptage des
  paquets rejetés** (Windows Filtering Platform / journal UFW) et
  **Score de Sécurité** consultable également en détail.
- **Performances** : CPU global + par cœur, RAM, débit disque (graphes
  temps réel), top processus.
- **Historique des Incidents** : chaque alerte déclenchée (CPU, latence,
  nouveau partage public) est persistée dans une base **SQLite** locale
  embarquée (`core/database.py`) et consultable a posteriori, avec filtre
  par niveau, **export CSV** et purge des entrées de plus de 30 jours.
- **Alerting & barre des tâches** : icône dans la zone de notification,
  l'application continue de tourner en arrière-plan à la fermeture ;
  notifications natives (toasts) si le CPU dépasse 90 % pendant plus de
  10 s, si la latence d'une cible dépasse 150 ms ou 5 % de perte, ou si un
  partage réseau devient public.
- **Thèmes** : mode sombre "Deep Space" (par défaut) et mode clair,
  basculables depuis le menu *Affichage*, préférence persistée.
  Transition en fondu douce entre les vues, et **liseré animé**
  (`QPropertyAnimation`) qui glisse pour suivre l'élément sélectionné
  dans la barre latérale.
- **Export** : rapport CSV consolidé (latences, top 10 processus, espace
  disque, ports en écoute) depuis le Dashboard ou le menu *Fichier*.

## Architecture

```
system-manager/
├── main.py                    # Point d'entrée: QApplication, thème, tray
├── core/                      # Config, logging, chemins partagés, exceptions
│   ├── constants.py
│   ├── paths.py                # ~/.system_manager (config utilisateur)
│   ├── database.py             # SQLite embarqué (historique des incidents)
│   ├── logging_config.py       # get_logger(__name__) namespacé, rotation fichier
│   └── app_core.py
├── modules/                   # Logique métier, sans dépendance Qt
│   ├── filesystem/            # Résolution de chemins, profil utilisateur
│   ├── network/               # Interfaces (+bandwidth/VPN), routage, traceroute, latence, inspecteur,
│   │                          # public_ip.py (IP/FAI), ztna_control.py (bascule WireGuard/Tailscale/Twingate),
│   │                          # stability_analyzer.py (jitter/perte UDP)
│   ├── performance/           # Métriques CPU/RAM/disque/processus
│   ├── reporting/             # Génération du rapport CSV consolidé
│   ├── security/              # Ports, pare-feu, partages, threat_detector (score de sécurité),
│   │                          # classification.py (signatures web/db/tunnel partagées)
│   ├── storage/                # Disques, scanner d'espace
│   └── system/                 # alert_engine (règles pures) + hypervisor (services/scan LAN)
├── ui/
│   ├── main_window.py          # Fenêtre principale, navigation lazy, transitions, closeEvent
│   ├── workers.py               # FuncWorker/WorkerSignals partagés (QThreadPool, shutdown-safe)
│   ├── services/                # Intégrations Qt transverses
│   │   ├── tray_manager.py     # QSystemTrayIcon (minimiser / toasts)
│   │   └── alert_service.py    # QTimer reliant AlertEngine au tray + persistance SQLite
│   ├── styles/                  # theme_manager.py + dark.qss (Deep Space) / light.qss
│   ├── views/                   # Une vue par section (Dashboard, Réseau, Infrastructure, Historique...)
│   └── widgets/                  # Widgets réutilisables (sidebar animée, badges, cartes...)
├── resources/                    # Icônes, images, données, traductions
├── scripts/                       # Utilitaires (build, génération installeur)
├── tests/                          # Suite pytest
├── build.py                        # Wrapper de build PyInstaller (onedir)
├── system_manager.spec             # Recette PyInstaller canonique (windowed)
└── RELEASE_NOTES.md                # Notes de release GitHub (v2.0 God Mode)
```

Principes de conception :

- **Séparation stricte UI / logique métier** : tout ce qui vit sous
  `modules/` n'importe jamais Qt, ce qui le rend testable indépendamment
  (voir `modules/system/alert_engine.py`).
- **Aucune opération bloquante sur le thread UI** : `QThreadPool` +
  `QRunnable` (via le helper partagé `ui/workers.py`) pour les tâches
  ponctuelles, `QTimer` pour le polling, ou des threads Python dédiés pour
  les workers longue durée (ping monitor, traceroute).
- **Mise à jour incrémentale des tableaux** (`QTableWidget`) : les cellules
  existantes sont réécrites en place au lieu de vider/reconstruire la
  table, pour éliminer le clignotement lors des rafraîchissements
  périodiques.
- **Navigation paresseuse (lazy)** : chaque vue de la barre latérale n'est
  construite qu'à la première visite (`MainWindow._get_or_create_view`),
  ce qui différe le coût d'import de dépendances lourdes (`pyqtgraph`,
  probes `psutil`) et accélère le démarrage. Une transition en fondu
  (`QPropertyAnimation` sur `QGraphicsOpacityEffect`) accompagne chaque
  changement d'onglet.
- **Résilience multiplateforme** : tous les imports spécifiques à un OS
  (`ctypes.windll`, `pwd`/`grp`, `wg`, PowerShell...) sont protégés par des
  `try/except` ciblés (exceptions précises plutôt que `Exception` nue) et
  journalisés via `core/logging_config.get_logger`, avec repli gracieux —
  aucun crash au démarrage sur un OS où une capacité est indisponible.
- **Arrêt propre** : `MainWindow.closeEvent` arrête tous les `QTimer`,
  annule les workers en cours, stoppe le moniteur de latence, ferme la
  base SQLite et attend que `QThreadPool` se vide avant de quitter
  réellement le processus. Chaque `FuncWorker` protège son `emit()` final
  contre un `RuntimeError` si le widget cible a déjà été détruit pendant
  un arrêt en cours, pour éviter toute fuite/erreur de thread résiduelle.

## Installation (développement)

Prérequis : Python 3.9+.

```bash
python -m venv venv
# Windows
venv\Scripts\activate
# Linux / macOS
source venv/bin/activate

pip install -r requirements.txt -r requirements-dev.txt
```

## Lancer l'application

```bash
python main.py
```

## Tests

```bash
pytest
```

## Build — exécutable autonome (PyInstaller)

Le build produit un bundle **onedir** windowed (pas de console) :
`dist/SystemManager/SystemManager.exe` + dossier `_internal/` (Qt, deps,
QSS, polices qtawesome…). Zippez **tout** le dossier `SystemManager/` pour
une release GitHub — ne distribuez pas l’`.exe` seul.

**Pourquoi onedir plutôt que onefile ?** Une app PySide6 SOC avec
pyqtgraph, Scapy, Paramiko, ReportLab, etc. démarre plus vite et diagnostique
mieux les DLL manquantes en onedir ; onefile extrait tout dans un temp à
chaque lancement (froid lent, antivirus parfois agressif).

```powershell
pip install -r requirements.txt -r requirements-dev.txt
python build.py --dry-run    # vérifie PyInstaller sans bundler
python build.py              # nettoie build/dist puis lance PyInstaller
```

Ce script :

1. Vérifie que PyInstaller est installé.
2. Convertit `resources/icons/app_icon.png` en `.ico` (via Pillow) si
   nécessaire — le build continue sans icône personnalisée si aucune image
   n'est disponible.
3. Nettoie `build/` et `dist/` (sauf avec `--no-clean`).
4. Exécute `python -m PyInstaller --noconfirm system_manager.spec`.

Équivalent manuel :

```powershell
pyinstaller --noconfirm system_manager.spec
```

`system_manager.spec` embarque explicitement :

- Les données runtime de `qtawesome`, `pyqtgraph` et `reportlab`.
- Les feuilles de style `ui/styles/*.qss` (lues depuis le disque par
  `ui/styles/theme_manager.py`).
- Les icônes de `resources/icons/` (chemins résolus aussi en mode frozen).
- Hidden imports : keyring (+ backends Windows), paramiko, scapy,
  proxmoxer, reportlab, pydantic, psutil, requests, …
- `console=False` (GUI windowed).
- **Pas** de SQLite embarquée : `telemetry.sqlite3` est créé au premier
  lancement sous `~/.system_manager/` (`core/database.py` / `core/paths.py`).

Prérequis OS hors bundle : **Npcap** (Scapy), **smartctl**, droits
admin selon les fonctions, clients ZTNA optionnels. Voir `RELEASE_NOTES.md`.

## Configuration utilisateur

Toutes les données persistées par l'utilisateur (cibles de latence,
préférence de thème, base d'historique des incidents...) vivent dans un
unique dossier, créé de façon non-fatale via `os.makedirs(..., exist_ok=True)`
(voir `core/paths.py`) :

- Windows : `C:\Users\<utilisateur>\.system_manager\`
- Linux/macOS : `~/.system_manager/`

La base SQLite `telemetry.sqlite3` (mode WAL) y stocke l'historique des
incidents/alertes ; elle est consultable depuis l'onglet **Historique**
et peut être purgée (entrées > 30 jours) directement depuis l'UI.

Les logs applicatifs sont écrits dans `logs/system_manager.log` (rotation
5 Mo × 3, voir `core/logging_config.py`).

## Compatibilité multiplateforme

- Les appels Windows (`ctypes.windll`, PowerShell) et Unix (`pwd`, `grp`,
  `ufw`/`iptables`, `lsblk`) sont systématiquement encapsulés dans des
  `try/except ImportError`/`Exception` avec repli gracieux : une capacité
  indisponible sur la plateforme courante désactive simplement la
  fonctionnalité concernée sans jamais faire planter l'application.
- La détection d'interfaces VPN/tunnel (`wg`, `tun`, `tap`, `vEthernet`,
  WireGuard, Tailscale, ZeroTier, Twingate...) fonctionne même sans les
  utilitaires spécifiques (`wg show`, PowerShell `Get-NetAdapter`) grâce à
  une heuristique de repli basée sur le nom de l'interface.
