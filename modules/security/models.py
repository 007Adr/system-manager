from dataclasses import dataclass


@dataclass
class PermissionReport:
    path: str
    readable: bool
    writable: bool
    executable: bool
