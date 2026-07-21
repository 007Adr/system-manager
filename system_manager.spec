# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller build recipe for System Manager.

Build with:
    pyinstaller system_manager.spec
or (equivalent, with extra sanity checks and automatic icon conversion):
    python build.py

Produces a single-file, windowed (no console window) executable that
bundles:
  - The Qt runtime (PySide6) and pyqtgraph.
  - qtawesome's font/data files (icon glyphs), which PyInstaller does not
    pick up automatically since they are non-Python package data.
  - ui/styles/*.qss stylesheets, loaded from disk at runtime by
    ui/styles/theme_manager.py (also non-Python data).
  - resources/icons/* (application / tray icon).
"""
import os

from PyInstaller.utils.hooks import collect_data_files

block_cipher = None

ROOT = os.path.dirname(os.path.abspath(SPEC))


def _collect_dir(src_dir: str, dest_dir: str):
    """Return (src_file, dest_dir) tuples for every file directly inside
    src_dir, skipping placeholder files. Used for resources/ folders that
    aren't Python packages (collect_data_files only works on packages)."""
    entries = []
    abs_src = os.path.join(ROOT, src_dir)
    if os.path.isdir(abs_src):
        for fname in os.listdir(abs_src):
            if fname == '.gitkeep':
                continue
            fpath = os.path.join(abs_src, fname)
            if os.path.isfile(fpath):
                entries.append((fpath, dest_dir))
    return entries


datas = []
datas += _collect_dir(os.path.join('ui', 'styles'), os.path.join('ui', 'styles'))
datas += _collect_dir(os.path.join('resources', 'icons'), os.path.join('resources', 'icons'))
datas += _collect_dir(os.path.join('resources', 'images'), os.path.join('resources', 'images'))
datas += collect_data_files('qtawesome')
datas += collect_data_files('pyqtgraph')

hidden_imports = [
    'pyqtgraph',
    'pyqtgraph.graphicsItems',
    'pyqtgraph.widgets',
    'qtawesome',
    'PySide6.QtSvg',
    'PySide6.QtXml',
    'PySide6.QtPrintSupport',
]

_icon_ico = os.path.join(ROOT, 'resources', 'icons', 'app_icon.ico')
_icon_png = os.path.join(ROOT, 'resources', 'icons', 'app_icon.png')
if os.path.exists(_icon_ico):
    icon_path = _icon_ico
elif os.path.exists(_icon_png):
    icon_path = _icon_png
else:
    icon_path = None

a = Analysis(
    ['main.py'],
    pathex=[ROOT],
    binaries=[],
    datas=datas,
    hiddenimports=hidden_imports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
    cipher=block_cipher,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.zipfiles,
    a.datas,
    [],
    name='SystemManager',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,                    # hide the console window on Windows
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=icon_path,
)
