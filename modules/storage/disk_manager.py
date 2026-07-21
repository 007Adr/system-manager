"""
Disk detection and representation with platform enrichments and caching.
- Uses psutil as base.
- On Windows: tries PowerShell (Get-CimInstance / Win32_LogicalDisk and Win32_DiskDrive) for richer info.
- On Linux: tries `lsblk --json -b` to retrieve removable flag, model and serial.
- Falls back silently to psutil-only behavior on any failure.
- Maps results to Disk dataclass and handles permission errors.
"""
from dataclasses import dataclass
from typing import List, Optional, Dict, Any
import psutil
import os
import logging
import subprocess
import json
import sys
import ctypes

from utils.cache_manager import default_cache

logger = logging.getLogger("system_manager")


@dataclass
class Disk:
    device_name: str
    mount_point: str
    filesystem: str
    total_gb: float
    used_gb: float
    free_gb: float
    is_removable: bool = False
    is_system: bool = False
    model: Optional[str] = None
    serial: Optional[str] = None
    physical_device: Optional[str] = None


# --- Platform helpers ---


def _is_removable_windows_by_drive_type(device: str) -> bool:
    try:
        GetDriveTypeW = ctypes.windll.kernel32.GetDriveTypeW
        DRIVE_REMOVABLE = 2
        path = device if device.endswith("\\") else device + "\\"
        dtype = GetDriveTypeW(path)
        return dtype == DRIVE_REMOVABLE
    except Exception:
        return False


def _is_removable_linux_by_sysfs(device: str) -> bool:
    try:
        if device.startswith("/dev/"):
            base = os.path.basename(device)
            block = base.rstrip('0123456789')
            path = f"/sys/block/{block}/removable"
            if os.path.exists(path):
                with open(path, "r", encoding="utf-8") as f:
                    return f.read().strip() == "1"
    except Exception:
        pass
    return device.startswith("/media") or device.startswith("/run/media")


# --- Enrichment probes ---


def _probe_windows_via_powershell(timeout: int = 6) -> Optional[Dict[str, Dict[str, Any]]]:
    """Return mapping of logical device (C:) -> enrichment info including model/serial/physicaldevice
    Uses a PowerShell snippet that associates logical disks to disk drives.
    """
    try:
        ps_script = r"""
$results = @()
$logical = Get-CimInstance -ClassName Win32_LogicalDisk -ErrorAction SilentlyContinue
foreach ($ld in $logical) {
  $parts = Get-CimAssociatedInstance -InputObject $ld -ResultClassName Win32_DiskPartition -ErrorAction SilentlyContinue
  foreach ($part in $parts) {
    $drives = Get-CimAssociatedInstance -InputObject $part -ResultClassName Win32_DiskDrive -ErrorAction SilentlyContinue
    foreach ($d in $drives) {
      $obj = [PSCustomObject]@{
        DeviceID = $ld.DeviceID
        MountPoint = $ld.DeviceID
        FileSystem = $ld.FileSystem
        Size = $ld.Size
        FreeSpace = $ld.FreeSpace
        DriveModel = $d.Model
        Serial = $d.SerialNumber
        PhysicalDevice = $d.DeviceID
      }
      $results += $obj
    }
  }
}
$results | ConvertTo-Json
"""
        cmd = [
            "powershell",
            "-NoProfile",
            "-Command",
            ps_script
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, encoding='utf-8', errors='ignore', timeout=timeout)
        out = proc.stdout.strip()
        if not out:
            return None
        parsed = json.loads(out)
        mapping: Dict[str, Dict[str, Any]] = {}
        items = parsed if isinstance(parsed, list) else [parsed]
        for item in items:
            key = str(item.get("DeviceID") or item.get("MountPoint") or "").upper()
            if not key:
                continue
            mapping[key] = item
        return mapping
    except Exception as e:
        logger.debug("PowerShell enrichment failed: %s", e)
        return None


def _probe_linux_lsblk(timeout: int = 4) -> Optional[Dict[str, Dict[str, Any]]]:
    """Return mapping mountpoint -> info (including rm, size, model, serial)
    Uses lsblk JSON output and walks children to attach info to mountpoints.
    """
    try:
        cmd = ["lsblk", "-J", "-b", "-o", "NAME,KNAME,MOUNTPOINT,FSTYPE,SIZE,RM,TYPE,MODEL,SERIAL"]
        proc = subprocess.run(cmd, capture_output=True, text=True, encoding='utf-8', errors='ignore', timeout=timeout)
        out = proc.stdout.strip()
        if not out:
            return None
        parsed = json.loads(out)
        mapping: Dict[str, Dict[str, Any]] = {}

        def walk(node):
            mount = node.get("mountpoint")
            if mount:
                mapping[str(mount)] = {
                    "name": node.get("name"),
                    "kname": node.get("kname"),
                    "fstype": node.get("fstype"),
                    "size": int(node.get("size") or 0),
                    "rm": int(node.get("rm") or 0),
                    "type": node.get("type"),
                    "model": node.get("model"),
                    "serial": node.get("serial")
                }
            for child in node.get("children", []) or []:
                walk(child)

        for dev in parsed.get("blockdevices", []) or []:
            walk(dev)

        return mapping
    except Exception as e:
        logger.debug("lsblk enrichment failed: %s", e)
        return None


# --- Main function with caching ---


def _normalize_windows_key(mount: str, device: str) -> str:
    try:
        # mount like 'C:\' -> key 'C:'
        if mount and len(mount) >= 2 and mount[1] == ':':
            return mount[0:2].upper()
        return str(device).upper()
    except Exception:
        return str(device).upper()


def _round_gb(bytes_val: int) -> float:
    try:
        return round(bytes_val / (1024**3), 2)
    except Exception:
        return 0.0


def list_disks(refresh: bool = False) -> List[Disk]:
    """List disks/partitions mapped to Disk dataclass with optional TTL caching.

    If refresh=True, bypass cache.
    """
    cache_key = "system_manager.disks"
    if not refresh:
        cached = default_cache.get(cache_key)
        if cached is not None:
            return cached

    disks: List[Disk] = []

    windows_map = None
    linux_map = None
    if sys.platform.startswith("win"):
        windows_map = _probe_windows_via_powershell()
    elif sys.platform.startswith("linux"):
        linux_map = _probe_linux_lsblk()

    try:
        parts = psutil.disk_partitions(all=False)
    except Exception as e:
        logger.exception("Failed to enumerate disk partitions via psutil: %s", e)
        default_cache.set(cache_key, disks)
        return disks

    for p in parts:
        device = p.device or p.mountpoint
        mount = p.mountpoint
        fstype = p.fstype or ""
        total_gb = used_gb = free_gb = 0.0

        try:
            usage = psutil.disk_usage(mount)
            total_gb = round(usage.total / (1024**3), 2)
            used_gb = round(usage.used / (1024**3), 2)
            free_gb = round(usage.free / (1024**3), 2)
        except PermissionError:
            logger.warning("Permission denied reading usage for mountpoint %s", mount)
        except Exception:
            logger.exception("Error while getting usage for %s", mount)

        is_removable = False
        is_system = False
        model = None
        serial = None
        physical_device = None

        try:
            if windows_map is not None:
                key = _normalize_windows_key(mount, device)
                info = windows_map.get(key)
                if info:
                    drive_type = int(info.get("DriveType") or 0) if info.get("DriveType") is not None else 0
                    is_removable = (drive_type == 2)
                    size = info.get("Size")
                    free = info.get("FreeSpace")
                    try:
                        if size and total_gb == 0.0:
                            total_gb = _round_gb(int(size))
                        if free and free_gb == 0.0:
                            free_gb = _round_gb(int(free))
                            used_gb = round(total_gb - free_gb, 2) if total_gb else used_gb
                    except Exception:
                        pass
                    model = info.get("DriveModel")
                    serial = info.get("Serial")
                    physical_device = info.get("PhysicalDevice")
                    try:
                        system_drive = os.environ.get("SystemDrive", "C:").rstrip("\\/")
                        is_system = str(key).upper().startswith(system_drive.upper())
                    except Exception:
                        is_system = False
                else:
                    is_removable = _is_removable_windows_by_drive_type(device)
                    try:
                        system_drive = os.environ.get("SystemDrive", "C:").rstrip("\\/")
                        is_system = device.upper().startswith(system_drive.upper())
                    except Exception:
                        is_system = False

            elif linux_map is not None:
                info = linux_map.get(mount)
                if info:
                    is_removable = bool(info.get("rm"))
                    try:
                        if total_gb == 0.0 and info.get("size"):
                            total_gb = _round_gb(int(info.get("size")))
                    except Exception:
                        pass
                    model = info.get("model")
                    serial = info.get("serial")
                    # attempt to infer physical device path
                    kname = info.get("kname")
                    if kname:
                        physical_device = f"/dev/{kname}"
                    is_system = (mount == "/")
                else:
                    is_removable = _is_removable_linux_by_sysfs(device)
                    is_system = (mount == "/")
            else:
                if sys.platform.startswith("win"):
                    is_removable = _is_removable_windows_by_drive_type(device)
                    try:
                        system_drive = os.environ.get("SystemDrive", "C:").rstrip("\\/")
                        is_system = device.upper().startswith(system_drive.upper())
                    except Exception:
                        is_system = False
                else:
                    is_removable = _is_removable_linux_by_sysfs(device)
                    is_system = (mount == "/")

        except Exception:
            logger.debug("Exception during platform enrichment for %s", device, exc_info=True)

        disks.append(Disk(
            device_name=device,
            mount_point=mount,
            filesystem=fstype,
            total_gb=total_gb,
            used_gb=used_gb,
            free_gb=free_gb,
            is_removable=is_removable,
            is_system=is_system,
            model=model,
            serial=serial,
            physical_device=physical_device
        ))

    try:
        default_cache.set(cache_key, disks)
    except Exception:
        logger.debug("Failed to cache disk list", exc_info=True)

    return disks
