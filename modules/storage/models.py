from dataclasses import dataclass


@dataclass
class PartitionModel:
    name: str
    mount_point: str
    fstype: str
    total: int
    used: int
    free: int
