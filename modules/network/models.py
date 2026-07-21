from dataclasses import dataclass


@dataclass
class PingResult:
    host: str
    avg_ms: float
    loss_percent: float
