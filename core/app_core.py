"""Core application orchestration and state singleton"""
from typing import Optional
from config.schema import AppConfig


class AppCore:
    _instance: Optional['AppCore'] = None

    def __init__(self, config: AppConfig):
        self.config = config
        # runtime state placeholders
        self.cache = {}

    @classmethod
    def create(cls, config: AppConfig) -> 'AppCore':
        if cls._instance is None:
            cls._instance = AppCore(config)
        return cls._instance


def get_core() -> AppCore:
    return AppCore._instance
