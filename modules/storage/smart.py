r"""S.M.A.R.T. disk health via the `smartctl` CLI (smartmontools).

Rather than adding a heavier PyPI dependency (`pysmart`/`PySMART` is itself
just a thin Python wrapper that shells out to `smartctl` under the hood),
this module calls the `smartctl` binary directly through
`core.safe_subprocess.run` — list-args, `shell=False`, enforced timeout.

OS-level prerequisite: the user must have `smartmontools` installed
(https://www.smartmontools.org/), same spirit as scapy needing Npcap.
Reading SMART data also typically requires administrator/root privileges
on both Windows and Linux; when `smartctl` is missing or access is denied,
every function here degrades gracefully (empty list / `error` field) —
it never raises and never lets a raw traceback surface, since this is
meant to run inside a `FuncWorker` on a background thread.

Windows devices look like `\\.\PhysicalDrive0`; Linux devices look like
`/dev/sda` or `/dev/nvme0n1`. Both classic HDD attributes
(Reallocated_Sector_Ct, Power_On_Hours, Temperature_Celsius,
Reallocated_Event_Count, Current_Pending_Sector) and SSD/NVMe attribute
sets (Wear_Leveling_Count, Media_Wearout_Indicator, or the NVMe
key/value health log) are handled.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

from core.logging_config import get_logger
from core.safe_subprocess import SubprocessError, run as safe_run

logger = get_logger(__name__)

_NOT_AVAILABLE_MESSAGE = "smartctl introuvable ou droits administrateur requis."

# Attributes we always want surfaced when present, spinning-disk and
# SSD/NVMe alike; anything else parsed from the ATA table is still kept
# in `attributes`, just not specifically highlighted.
_KEY_ATTRIBUTE_NAMES = (
    'Reallocated_Sector_Ct',
    'Power_On_Hours',
    'Temperature_Celsius',
    'Airflow_Temperature_Cel',
    'Reallocated_Event_Count',
    'Current_Pending_Sector',
    'Wear_Leveling_Count',
    'Media_Wearout_Indicator',
)

# Classic ATA "-A" attribute table row, e.g.:
#   9 Power_On_Hours          0x0032   095   095   000    Old_age   Always       -       12345
_ATA_ATTR_RE = re.compile(
    r'^\s*(?P<id>\d+)\s+(?P<name>\S+)\s+0x[0-9a-fA-F]{4}\s+'
    r'(?P<value>\d+)\s+(?P<worst>\d+)\s+(?P<thresh>\d+)\s+'
    r'(?P<type>\S+)\s+(?P<updated>\S+)\s+(?P<when_failed>\S+)\s+(?P<raw>.+?)\s*$'
)

# NVMe "SMART/Health Information" key/value lines, e.g.:
#   Temperature:                       35 Celsius
#   Power On Hours:                    1,234
_NVME_KV_RE = re.compile(r'^\s*([A-Za-z][A-Za-z0-9 /_.]*?):\s+(.+?)\s*$')

_HEALTH_RE = re.compile(
    r'overall-health self-assessment test result:\s*(\w+)', re.IGNORECASE
)


def list_smart_capable_devices() -> List[str]:
    """Enumerate physical disk device identifiers via `smartctl --scan`.

    Returns device paths as reported by smartctl itself (e.g.
    `\\\\.\\PhysicalDrive0` on Windows, `/dev/sda`/`/dev/nvme0n1` on
    Linux). Returns an empty list — never raises — when `smartctl` is
    missing, unusable, or finds nothing.
    """
    try:
        result = safe_run(['smartctl', '--scan'], timeout=10.0)
    except SubprocessError as e:
        logger.info('smartctl --scan unavailable: %s', e)
        return []

    devices: List[str] = []
    for line in result.stdout.splitlines():
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        # Format: "<device> -d <type> # <comment>"
        token = line.split()[0]
        if token:
            devices.append(token)

    if not devices and result.stderr.strip():
        logger.debug('smartctl --scan produced no devices: %s', result.stderr.strip())
    return devices


def _parse_attributes(stdout: str) -> List[Dict[str, Any]]:
    attributes: List[Dict[str, Any]] = []
    seen_names = set()
    for line in stdout.splitlines():
        m = _ATA_ATTR_RE.match(line)
        if m:
            name = m.group('name')
            seen_names.add(name)
            attributes.append({
                'id': int(m.group('id')),
                'name': name,
                'value': int(m.group('value')),
                'worst': int(m.group('worst')),
                'thresh': int(m.group('thresh')),
                'raw_value': m.group('raw').strip(),
            })
            continue
        m = _NVME_KV_RE.match(line)
        if m:
            name = m.group(1).strip().replace(' ', '_')
            if name in _KEY_ATTRIBUTE_NAMES or name in (
                'Temperature', 'Power_On_Hours', 'Percentage_Used',
                'Available_Spare', 'Media_and_Data_Integrity_Errors',
                'Critical_Warning',
            ):
                if name in seen_names:
                    continue
                seen_names.add(name)
                attributes.append({
                    'id': None,
                    'name': name,
                    'value': None,
                    'worst': None,
                    'thresh': None,
                    'raw_value': m.group(2).strip(),
                })
    return attributes


def _extract_int(raw_value: str) -> Optional[int]:
    if not raw_value:
        return None
    m = re.search(r'-?\d[\d,]*', raw_value)
    if not m:
        return None
    try:
        return int(m.group(0).replace(',', ''))
    except ValueError:
        return None


def _find_attribute(attributes: List[Dict[str, Any]], *names: str) -> Optional[Dict[str, Any]]:
    for name in names:
        for attr in attributes:
            if attr['name'] == name:
                return attr
    return None


def get_smart_health(device: str) -> Dict[str, Any]:
    """Run `smartctl -a <device>` and return a clean health summary.

    Returns a dict shaped like:
    ``{"device", "health", "temperature_c", "power_on_hours",
    "attributes", "error"}``. `health` is one of `"PASSED"`, `"FAILED"`,
    or `"UNKNOWN"`. Never raises: missing binary, permission errors, and
    unparsable output all end up as a populated `error` field with
    `health="UNKNOWN"` instead of an exception.
    """
    base: Dict[str, Any] = {
        'device': device,
        'health': 'UNKNOWN',
        'temperature_c': None,
        'power_on_hours': None,
        'attributes': [],
        'error': None,
    }

    try:
        result = safe_run(['smartctl', '-a', device], timeout=15.0)
    except SubprocessError as e:
        logger.info('smartctl unavailable for %s: %s', device, e)
        base['error'] = _NOT_AVAILABLE_MESSAGE
        return base

    stdout = result.stdout or ''

    # smartctl's exit code is a bitmask (bit0: command-line parse error,
    # bit1: device open failed, ...); a non-zero code with no usable
    # output at all almost always means "no permission" or "no such
    # device" rather than a real disk health problem.
    if not stdout.strip():
        stderr = (result.stderr or '').strip()
        logger.info('smartctl -a %s produced no output (exit %s): %s', device, result.returncode, stderr)
        base['error'] = _NOT_AVAILABLE_MESSAGE
        return base

    health_match = _HEALTH_RE.search(stdout)
    if health_match:
        verdict = health_match.group(1).upper()
        base['health'] = verdict if verdict in ('PASSED', 'FAILED') else 'UNKNOWN'

    attributes = _parse_attributes(stdout)
    base['attributes'] = attributes

    temp_attr = _find_attribute(attributes, 'Temperature_Celsius', 'Airflow_Temperature_Cel', 'Temperature')
    if temp_attr:
        base['temperature_c'] = _extract_int(temp_attr['raw_value'])

    hours_attr = _find_attribute(attributes, 'Power_On_Hours')
    if hours_attr:
        base['power_on_hours'] = _extract_int(hours_attr['raw_value'])

    if base['health'] == 'UNKNOWN' and not attributes and result.returncode not in (0, 4):
        # Nothing parsed at all and a non-trivial exit code: most likely
        # "permission denied"/"unsupported device" rather than a clean read.
        base['error'] = _NOT_AVAILABLE_MESSAGE

    return base


def get_all_smart_health() -> List[Dict[str, Any]]:
    """Convenience wrapper: discover every SMART-capable device and fetch
    its health in one call. Returns an empty list (not an error) when no
    devices are discoverable, e.g. `smartctl` isn't installed."""
    devices = list_smart_capable_devices()
    return [get_smart_health(device) for device in devices]
