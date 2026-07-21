#!/usr/bin/env python3
"""CLI helper to inspect disks using the project's disk_manager.list_disks()."""
import argparse
import json
import dataclasses
import logging
import sys

from modules.storage.disk_manager import list_disks

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("inspect_disks")


def main():
    parser = argparse.ArgumentParser(description="Inspect disks using system-manager disk detection")
    parser.add_argument("--refresh", action="store_true", help="Bypass cache and refresh probes")
    parser.add_argument("--json", action="store_true", help="Output JSON")
    args = parser.parse_args()

    try:
        disks = list_disks(refresh=args.refresh)
    except Exception as e:
        logger.exception("Failed to list disks: %s", e)
        sys.exit(2)

    if args.json:
        print(json.dumps([dataclasses.asdict(d) for d in disks], indent=2, ensure_ascii=False))
        return

    # human readable
    for d in disks:
        print(f"Device: {d.device_name}  Mount: {d.mount_point}  FS: {d.filesystem}")
        print(f"  Size: {d.total_gb} GB  Used: {d.used_gb} GB  Free: {d.free_gb} GB")
        print(f"  Removable: {d.is_removable}  System: {d.is_system}")
        if getattr(d, 'model', None) or getattr(d, 'serial', None) or getattr(d, 'physical_device', None):
            print(f"  Model: {d.model}  Serial: {d.serial}  Physical: {d.physical_device}")
        print()


if __name__ == '__main__':
    main()
