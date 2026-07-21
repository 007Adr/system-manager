"""Helper to trigger the PyInstaller build from the scripts/ folder.

The canonical build recipe lives at the repository root: see build.py and
system_manager.spec. This wrapper is kept for developers who expect a
scripts/build_executable.py entry point; it simply delegates to the root
build script so there is a single source of truth.
"""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)


def build():
    import build as root_build  # root-level build.py
    root_build.build()


if __name__ == '__main__':
    build()
