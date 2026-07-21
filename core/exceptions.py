class SystemManagerError(Exception):
    """Base exception for the application"""
    pass


class PermissionError(SystemManagerError):
    pass


class DeviceNotFoundError(SystemManagerError):
    pass
