# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller build recipe for System Manager (Windows release).

Build with:
    python build.py
or:
    pyinstaller --noconfirm system_manager.spec

Also build the privileged daemon (separate artefact):
    pyinstaller --noconfirm daemon.spec
→ ``dist/SystemManagerDaemon/``

Mode: **onedir** (folder ``dist/SystemManager/`` containing
``SystemManager.exe`` + ``_internal/``). Chosen over onefile because a
PySide6 SOC app pulls Qt plugins, pyqtgraph, qtawesome fonts, scapy,
paramiko, reportlab, etc. — onedir starts faster, fails more clearly when
a DLL is missing, and avoids multi-minute cold extract to a temp dir.

Windowed: ``console=False`` (no black console window).

SQLite: NOT bundled. ``core/database.py`` creates ``telemetry.sqlite3``
on first run under ``~/.system_manager/`` via ``core/paths.py``.
"""
import os

from PyInstaller.utils.hooks import (
    collect_data_files,
    collect_submodules,
    copy_metadata,
)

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
# Stylesheets loaded from disk by ui/styles/theme_manager.py
datas += _collect_dir(os.path.join('ui', 'styles'), os.path.join('ui', 'styles'))
# Application / tray icons (optional; tray falls back to a drawn badge)
datas += _collect_dir(os.path.join('resources', 'icons'), os.path.join('resources', 'icons'))
datas += _collect_dir(os.path.join('resources', 'images'), os.path.join('resources', 'images'))
# Non-Python package data that PyInstaller does not always auto-detect
datas += collect_data_files('qtawesome')
datas += collect_data_files('pyqtgraph')
# reportlab needs its fonts / AFM metrics at runtime
try:
    datas += collect_data_files('reportlab')
except Exception:
    pass
# Package metadata helps importlib.metadata / version probes
for _pkg in ('qtawesome', 'keyring', 'pydantic', 'psutil', 'reportlab'):
    try:
        datas += copy_metadata(_pkg)
    except Exception:
        pass

hidden_imports = [
    # Qt / UI
    'PySide6.QtSvg',
    'PySide6.QtXml',
    'PySide6.QtPrintSupport',
    'PySide6.QtNetwork',
    'pyqtgraph',
    'pyqtgraph.graphicsItems',
    'pyqtgraph.widgets',
    'qtawesome',
    # Core runtime deps (requirements.txt)
    'psutil',
    'pydantic',
    'pydantic_core',
    'keyring',
    'proxmoxer',
    'requests',
    'paramiko',
    'scapy',
    'reportlab',
    'reportlab.pdfgen',
    'reportlab.lib',
    # Common transitive / lazy imports
    'cryptography',
    'nacl',
    'bcrypt',
    'cffi',
    'urllib3',
    'certifi',
    'charset_normalizer',
    'idna',
]

# keyring selects an OS backend at runtime — force Windows backends in
try:
    hidden_imports += collect_submodules('keyring.backends')
except Exception:
    hidden_imports += [
        'keyring.backends.Windows',
        'keyring.backends.chainer',
        'keyring.backends.fail',
        'keyring.backends.null',
    ]

# proxmoxer / requests: ProxmoxAPI lazy-loads backends; top-level
# 'proxmoxer' alone is not enough in a frozen build (ImportError →
# "Le paquet 'proxmoxer' n'est pas installé" even when listed).
try:
    hidden_imports += collect_submodules('proxmoxer')
except Exception:
    hidden_imports += [
        'proxmoxer.core',
        'proxmoxer.backends',
        'proxmoxer.backends.https',
        'proxmoxer.backends.base_ssh',
        'proxmoxer.tools',
    ]
try:
    hidden_imports += collect_submodules('requests')
except Exception:
    pass

# scapy layers are imported dynamically
try:
    hidden_imports += collect_submodules('scapy.layers')
except Exception:
    pass

# V3 Command Center: DuckDB + playbooks + graph + terminal emulator
hidden_imports += [
    'duckdb',
    'yaml',
    'jinja2',
    'networkx',
    'pyte',
]
try:
    hidden_imports += collect_submodules('duckdb')
except Exception:
    pass
try:
    hidden_imports += collect_submodules('jinja2')
except Exception:
    pass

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
    [],
    exclude_binaries=True,
    name='SystemManager',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,  # windowed GUI — no console
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=icon_path,
)

coll = COLLECT(
    exe,
    a.binaries,
    a.zipfiles,
    a.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name='SystemManager',
)
