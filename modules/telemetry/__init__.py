"""Telemetry collection package (host / latency / net / security samples)."""

from modules.telemetry.collector import TelemetryCollector, get_collector

__all__ = ['TelemetryCollector', 'get_collector']
