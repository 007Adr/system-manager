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

- **Dashboard** temps réel : CPU, RAM, latence réseau, partages publics,
  espace disque, export d'un rapport CSV consolidé.
- **Stockage** : liste des disques (psutil + PowerShell/`lsblk`), analyseur
  d'espace disque avec scan asynchrone et navigation par dossier.
- **Réseau** :
  - Interfaces (MAC, IPv4/IPv6, débit, MTU) avec détection des interfaces
    virtuelles/VPN/ZTNA/hyperviseur (`wg`, `tun`, `tap`, `vEthernet`,
    Tailscale, ZeroTier, Twingate, WireGuard...), mises en évidence dans le
    tableau.
  - **Latence** : suivi multi-cibles (ping), graphique temps réel,
    pause/reprise par cible, persistance des cibles.
  - **Inspecteur réseau** : connexions actives (`psutil.net_connections`),
    résolution DNS inverse en arrière-plan avec cache, filtres (loopback,
    ESTABLISHED, recherche libre), menu contextuel (tuer le processus,
    copier l'IP, ping rapide), export CSV, et scanner de ports TCP
    asynchrone (Top 100 / Top 1000 / plage personnalisée).
- **Routage** : table de routage système avec résolution des noms
  d'interfaces.
- **Sécurité** : ports en écoute, partages locaux SMB/NFS (détection des
  partages publics), règles de pare-feu (Windows Firewall / ufw / iptables).
- **Performances** : CPU global + par cœur, RAM, débit disque (graphes
  temps réel), top processus.
- **Alerting & barre des tâches** : icône dans la zone de notification,
  l'application continue de tourner en arrière-plan à la fermeture ;
  notifications natives (toasts) si le CPU dépasse 90 % pendant plus de
  10 s, si la latence d'une cible dépasse 150 ms ou 5 % de perte, ou si un
  partage réseau devient public.
- **Thèmes** : mode sombre (par défaut) et mode clair, basculables depuis
  le menu *Affichage*, préférence persistée.
- **Export** : rapport CSV consolidé (latences, top 10 processus, espace
  disque, ports en écoute) depuis le Dashboard ou le menu *Fichier*.

## Architecture

```
system-manager/
├── main.py                    # Point d'entrée: QApplication, thème, tray
├── core/                      # Config, logging, chemins partagés, exceptions
│   ├── constants.py
│   ├── paths.py                # ~/.system_manager (config utilisateur)
│   ├── logging_config.py
│   └── app_core.py
├── modules/                   # Logique métier, sans dépendance Qt
│   ├── filesystem/            # Résolution de chemins, profil utilisateur
│   ├── network/               # Interfaces, routage, latence, inspecteur
│   ├── performance/           # Métriques CPU/RAM/disque/processus
│   ├── reporting/             # Génération du rapport CSV consolidé
│   ├── security/              # Ports, pare-feu, partages
│   ├── storage/                # Disques, scanner d'espace
│   └── system/                 # Moteur de règles d'alerte (pur, testable)
├── ui/
│   ├── main_window.py          # Fenêtre principale, menus, closeEvent
│   ├── services/                # Intégrations Qt transverses
│   │   ├── tray_manager.py     # QSystemTrayIcon (minimiser / toasts)
│   │   └── alert_service.py    # QTimer reliant AlertEngine au tray
│   ├── styles/                  # theme_manager.py + dark.qss / light.qss
│   ├── views/                   # Une vue par section (Dashboard, Réseau...)
│   └── widgets/                  # Widgets réutilisables (sidebar, cartes...)
├── resources/                    # Icônes, images, données, traductions
├── scripts/                       # Utilitaires (build, génération installeur)
├── tests/                          # Suite pytest
├── build.py                        # Wrapper de build PyInstaller
└── system_manager.spec             # Recette PyInstaller canonique
```

Principes de conception :

- **Séparation stricte UI / logique métier** : tout ce qui vit sous
  `modules/` n'importe jamais Qt, ce qui le rend testable indépendamment
  (voir `modules/system/alert_engine.py`).
- **Aucune opération bloquante sur le thread UI** : `QThreadPool` +
  `QRunnable` pour les tâches ponctuelles, `QTimer` pour le polling, ou des
  threads Python dédiés pour les workers longue durée (ping monitor).
- **Mise à jour incrémentale des tableaux** (`QTableWidget`) : les cellules
  existantes sont réécrites en place au lieu de vider/reconstruire la
  table, pour éliminer le clignotement lors des rafraîchissements
  périodiques.
- **Résilience multiplateforme** : tous les imports spécifiques à un OS
  (`ctypes.windll`, `pwd`/`grp`, `wg`, PowerShell...) sont protégés par des
  `try/except` avec repli silencieux — aucun crash au démarrage sur un OS
  où une capacité est indisponible.
- **Arrêt propre** : `MainWindow.closeEvent` arrête tous les `QTimer`,
  annule les workers en cours, stoppe le moniteur de latence et attend que
  `QThreadPool` se vide avant de quitter réellement le processus.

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

Le build produit un exécutable unique, sans fenêtre console, avec l'icône
de l'application intégrée.

```bash
pip install -r requirements-dev.txt
python build.py
```

Ce script :

1. Vérifie que PyInstaller est installé.
2. Convertit `resources/icons/app_icon.png` en `.ico` (via Pillow) si
   nécessaire — le build continue sans icône personnalisée si aucune image
   n'est disponible.
3. Nettoie `build/` et `dist/`.
4. Exécute `pyinstaller system_manager.spec`.

L'exécutable final se trouve dans `dist/SystemManager.exe` (Windows) ou
`dist/SystemManager` (Linux).

Vous pouvez aussi invoquer PyInstaller directement :

```bash
pyinstaller system_manager.spec
```

`system_manager.spec` embarque explicitement :

- Les données runtime de `qtawesome` et `pyqtgraph` (fichiers non-Python
  que PyInstaller ne détecte pas automatiquement).
- Les feuilles de style `ui/styles/*.qss` (lues depuis le disque par
  `ui/styles/theme_manager.py`).
- Les icônes de `resources/icons/`.
- `console=False` pour masquer la fenêtre console sous Windows.

## Configuration utilisateur

Toutes les données persistées par l'utilisateur (cibles de latence,
préférence de thème...) vivent dans un unique dossier, créé de façon
non-fatale via `os.makedirs(..., exist_ok=True)` (voir `core/paths.py`) :

- Windows : `C:\Users\<utilisateur>\.system_manager\`
- Linux/macOS : `~/.system_manager/`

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
