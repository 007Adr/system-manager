"""Platform detection helpers"""
import platform
import sys


def is_windows() -> bool:
    return sys.platform.startswith('win')


def is_linux() -> bool:
    return sys.platform.startswith('linux')


def get_platform() -> str:
    return platform.system()
