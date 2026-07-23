# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller build recipe for SystemManagerDaemon (console service).

Build with:
    pyinstaller --noconfirm daemon.spec

Output: ``dist/SystemManagerDaemon/SystemManagerDaemon.exe`` (+ ``_internal/``).

Shares the same ``modules/`` / ``core/`` code as the GUI build but excludes
PySide6 to keep the service binary smaller.
"""
import os

from PyInstaller.utils.hooks import collect_submodules, copy_metadata

block_cipher = None
ROOT = os.path.dirname(os.path.abspath(SPEC))

datas = []
for _pkg in ('keyring', 'pydantic', 'psutil'):
    try:
        datas += copy_metadata(_pkg)
    except Exception:
        pass

hidden_imports = [
    'psutil',
    'pydantic',
    'pydantic_core',
    'keyring',
    'proxmoxer',
    'requests',
    'paramiko',
    'scapy',
    'duckdb',
    'yaml',
    'jinja2',
    'daemon',
    'daemon.server',
    'daemon.dispatcher',
    'daemon.auth',
    'daemon.protocol',
    'daemon.handlers',
    'daemon.handlers.security',
    'daemon.handlers.system',
    'daemon.handlers.read_only',
]

try:
    hidden_imports += collect_submodules('keyring.backends')
except Exception:
    pass
try:
    hidden_imports += collect_submodules('proxmoxer')
except Exception:
    pass
try:
    hidden_imports += collect_submodules('scapy.layers')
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
    [os.path.join('daemon', '__main__.py')],
    pathex=[ROOT],
    binaries=[],
    datas=datas,
    hiddenimports=hidden_imports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=['PySide6', 'PyQt5', 'PyQt6', 'pyqtgraph', 'qtawesome', 'matplotlib'],
    noarchive=False,
    cipher=block_cipher,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name='SystemManagerDaemon',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=True,  # service / admin console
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
    name='SystemManagerDaemon',
)
