"""Safe command execution helpers"""
import subprocess
from typing import Tuple


def run_command(cmd: list[str], timeout: int = 30) -> Tuple[int, str, str]:
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        out, err = proc.communicate(timeout=timeout)
        return proc.returncode, out, err
    except subprocess.TimeoutExpired:
        proc.kill()
        return -1, '', 'timeout'
