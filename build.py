"""Build a standalone Windows (or Linux) package for System Manager.

Usage (PowerShell / cmd)::

    pip install -r requirements.txt -r requirements-dev.txt
    python build.py
    python build.py --no-clean          # keep previous build/dist
    python build.py --dry-run           # verify PyInstaller only

This wrapper around the canonical ``system_manager.spec`` recipe:

  1. Verifies PyInstaller is importable.
  2. Converts ``resources/icons/app_icon.png`` → ``.ico`` via Pillow when
     needed (Windows shell icon).
  3. Optionally cleans ``build/`` and ``dist/``.
  4. Invokes ``python -m PyInstaller --noconfirm system_manager.spec``.

**onedir** output (preferred for this PySide6 SOC stack)::

    dist/SystemManager/SystemManager.exe
    dist/SystemManager/_internal/   # Qt, deps, QSS, fonts, …

Zip the whole ``dist/SystemManager/`` folder for a GitHub Release asset.
Do not ship only the ``.exe`` — the ``_internal`` tree is required.

SQLite DB is created at runtime under ``~/.system_manager/`` — nothing to
bundle. OS tools (Npcap for Scapy, smartctl for S.M.A.R.T., admin rights
for firewall / rogue capture) remain host prerequisites.
"""
from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))
SPEC_FILE = os.path.join(ROOT, 'system_manager.spec')
DIST_DIR = os.path.join(ROOT, 'dist')
BUILD_DIR = os.path.join(ROOT, 'build')
ICON_DIR = os.path.join(ROOT, 'resources', 'icons')
# onedir layout produced by system_manager.spec
APP_DIR_NAME = 'SystemManager'
EXE_NAME = 'SystemManager.exe' if sys.platform.startswith('win') else 'SystemManager'


def _ensure_pyinstaller() -> str:
    try:
        import PyInstaller  # noqa: F401
        return PyInstaller.__version__
    except ImportError:
        print("PyInstaller n'est pas installe. Installez les dependances de build :")
        print('    pip install -r requirements-dev.txt')
        sys.exit(1)


def _ensure_ico_icon() -> None:
    """Best-effort PNG → ICO so Windows builds get a real shell icon."""
    ico_path = os.path.join(ICON_DIR, 'app_icon.ico')
    if os.path.exists(ico_path):
        return

    png_path = os.path.join(ICON_DIR, 'app_icon.png')
    if not os.path.exists(png_path):
        print('Info: resources/icons/app_icon.(ico|png) introuvable, '
              'build sans icone personnalisee.')
        return

    try:
        from PIL import Image
    except ImportError:
        print('Info: Pillow non installe (pip install -r requirements-dev.txt), '
              'impossible de convertir app_icon.png en .ico. Build sans icone.')
        return

    try:
        os.makedirs(ICON_DIR, exist_ok=True)
        img = Image.open(png_path)
        img.save(
            ico_path,
            format='ICO',
            sizes=[(256, 256), (128, 128), (64, 64), (48, 48), (32, 32), (16, 16)],
        )
        print(f'Icone generee: {ico_path}')
    except Exception as e:
        print(f'Avertissement: conversion de l\'icone impossible ({e}); build sans icone.')


def _clean() -> None:
    for path in (DIST_DIR, BUILD_DIR):
        if os.path.exists(path):
            print(f'Nettoyage: {path}')
            shutil.rmtree(path, ignore_errors=True)


def _success_path() -> str:
    return os.path.join(DIST_DIR, APP_DIR_NAME, EXE_NAME)


def build(clean: bool = True, dry_run: bool = False) -> int:
    version = _ensure_pyinstaller()
    print(f'PyInstaller {version}')

    if not os.path.isfile(SPEC_FILE):
        print(f'Erreur: spec introuvable: {SPEC_FILE}')
        return 1

    if dry_run:
        print('Dry-run OK — PyInstaller est disponible.')
        print(f'Spec: {SPEC_FILE}')
        print(f'Cible attendue: {_success_path()}')
        print('Lancez sans --dry-run pour produire le bundle onedir.')
        return 0

    _ensure_ico_icon()
    if clean:
        _clean()

    cmd = [sys.executable, '-m', 'PyInstaller', '--noconfirm', SPEC_FILE]
    print('Commande:', ' '.join(cmd))
    subprocess.run(cmd, check=True, cwd=ROOT)

    exe_path = _success_path()
    if os.path.isfile(exe_path):
        print(f'\nBuild termine avec succes.')
        print(f'  Executable : {exe_path}')
        print(f'  Dossier    : {os.path.join(DIST_DIR, APP_DIR_NAME)}')
        print('  (zippez tout le dossier SystemManager/ pour la release GitHub)')
        return 0

    print('\nBuild termine, mais l\'executable attendu est introuvable.')
    print(f'  Attendu : {exe_path}')
    print('  Verifiez le contenu de dist/.')
    return 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description='Build System Manager (PyInstaller onedir, windowed).',
    )
    parser.add_argument(
        '--no-clean',
        action='store_true',
        help='Ne pas supprimer build/ et dist/ avant le build.',
    )
    parser.add_argument(
        '--dry-run',
        action='store_true',
        help='Verifier PyInstaller + chemins sans lancer le bundle.',
    )
    args = parser.parse_args(argv)
    try:
        return build(clean=not args.no_clean, dry_run=args.dry_run)
    except subprocess.CalledProcessError as e:
        print(f'Echec PyInstaller (code {e.returncode}).')
        return e.returncode or 1


if __name__ == '__main__':
    sys.exit(main())
