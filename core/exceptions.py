class SystemManagerError(Exception):
    """Base exception for the application"""
    pass


class PermissionError(SystemManagerError):
    pass


class DeviceNotFoundError(SystemManagerError):
    pass


class CredentialVaultError(SystemManagerError):
    """Raised when the OS-native credential store (keyring backend) is
    unavailable or a genuine backend error occurs. Never raised for a
    simple "credential not found" lookup."""
    pass
