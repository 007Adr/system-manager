"""Common validators"""


def is_valid_path(path: str) -> bool:
    import os
    return os.path.exists(path)
