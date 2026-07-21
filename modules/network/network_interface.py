"""Abstract network interface (stubs)"""
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import List


@dataclass
class NetworkDevice:
    name: str
    addresses: List[str]


class NetworkInterface(ABC):

    @abstractmethod
    def get_interfaces(self) -> List[NetworkDevice]:
        raise NotImplementedError

    @abstractmethod
    def ping(self, host: str, timeout: int = 4):
        raise NotImplementedError

    @abstractmethod
    def scan_ports(self, host: str, ports: List[int]):
        raise NotImplementedError
