from utils.platform_utils import is_windows, is_linux


def test_platform_detection():
    assert is_windows() or is_linux()
