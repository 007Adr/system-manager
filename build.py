"""Build a standalone executable for System Manager with PyInstaller.

Usage:
    python build.py

This is a thin, cross-platform wrapper around the canonical
`system_manager.spec` recipe. It also does two convenience steps before
invoking PyInstaller:
  1. Verifies PyInstaller is installed (with a helpful error otherwise).
  2. Converts resources/icons/app_icon.png -> app_icon.ico (Windows icons
     must be .ico) using Pillow, if a .ico isn't already present.

The result is written to dist/SystemManager(.exe).

Equivalent manual command:
    pyinstaller system_manager.spec
"""
import os
import shutil
import subprocess
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))
SPEC_FILE = os.path.join(ROOT, 'system_manager.spec')
DIST_DIR = os.path.join(ROOT, 'dist')
BUILD_DIR = os.path.join(ROOT, 'build')
ICON_DIR = os.path.join(ROOT, 'resources', 'icons')


def _ensure_pyinstaller():
    try:
        import PyInstaller  # noqa: F401
    except ImportError:
        print('PyInstaller n\'est pas installe. Installez les dependances de build :')
        print('    pip install -r requirements-dev.txt')
        sys.exit(1)


def _ensure_ico_icon():
    """Best-effort PNG -> ICO conversion so Windows builds get a real icon.
    Never fails the build: falls back to building without a custom icon."""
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
        img = Image.open(png_path)
        img.save(ico_path, format='ICO', sizes=[(256, 256), (128, 128), (64, 64), (48, 48), (32, 32), (16, 16)])
        print(f'Icone generee: {ico_path}')
    except Exception as e:
        print(f'Avertissement: conversion de l\'icone impossible ({e}); build sans icone.')


def _clean():
    for path in (DIST_DIR, BUILD_DIR):
        if os.path.exists(path):
            shutil.rmtree(path, ignore_errors=True)


def build():
    _ensure_pyinstaller()
    _ensure_ico_icon()
    _clean()

    cmd = [sys.executable, '-m', 'PyInstaller', '--noconfirm', SPEC_FILE]
    print('Commande:', ' '.join(cmd))
    subprocess.run(cmd, check=True, cwd=ROOT)

    exe_name = 'SystemManager.exe' if sys.platform.startswith('win') else 'SystemManager'
    exe_path = os.path.join(DIST_DIR, exe_name)
    if os.path.exists(exe_path):
        print(f'\nBuild termine avec succes : {exe_path}')
    else:
        print('\nBuild termine. Verifiez le contenu du dossier dist/.')


if __name__ == '__main__':
    build()
