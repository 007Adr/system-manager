from pydantic import BaseModel, Field


class AppConfig(BaseModel):
    name: str = Field('System Manager', description='Application name')
    theme: str = Field('light', description='UI theme: light or dark')
    log_level: str = Field('INFO', description='Logging level')
    cache_ttl_seconds: int = Field(60, description='Cache TTL in seconds')


# Helper to load YAML and validate will be added in runtime code
