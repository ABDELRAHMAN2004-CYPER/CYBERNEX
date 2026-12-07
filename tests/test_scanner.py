import pytest
from core.nmap_scanner import validate_target, ScanError, _find_nmap, is_authorized_target


def test_validate_localhost():
    assert validate_target("127.0.0.1") == "127.0.0.1"
    assert validate_target("localhost") == "localhost"


def test_reject_public_by_default():
    with pytest.raises(ScanError):
        validate_target("8.8.8.8")


def test_reject_bad_input():
    with pytest.raises(ScanError):
        validate_target("")
    with pytest.raises(ScanError):
        validate_target("-sV 127.0.0.1")


def test_private_ip_allowed():
    assert is_authorized_target("192.168.1.10") is True
    assert is_authorized_target("10.0.0.5") is True


def test_nmap_found():
    # environment should have nmap installed (per project spec)
    path = _find_nmap()
    assert path.lower().endswith("nmap.exe") or path.endswith("nmap")
