import os
import pytest

from core.nmap_scanner import _parse_xml, ScanResult, _build_args, ScanError, run_scan
from core.encryption_engine import decrypt_bytes_aes, encrypt_bytes_aes, CryptoError
from core.risk_analyzer import analyze_scan


def test_parse_malformed_xml_sets_error():
    r = ScanResult(target="127.0.0.1", scan_type="basic", started_at="now")
    _parse_xml("<nmaprun><broken>", r)
    assert r.error and "Failed to parse" in r.error


def test_parse_empty_xml_sets_error():
    r = ScanResult(target="127.0.0.1", scan_type="basic", started_at="now")
    _parse_xml("", r)
    assert r.error and "no XML" in r.error


def test_invalid_scan_profile():
    with pytest.raises(ScanError):
        _build_args("nmap", "127.0.0.1", "bad")


def test_analyze_empty_scan():
    assert analyze_scan({"hosts": []}) == []


def test_aes_invalid_input_too_short():
    with pytest.raises(CryptoError):
        decrypt_bytes_aes(b"short", "pw")


def test_public_ip_rejected_by_run_scan():
    with pytest.raises(ScanError):
        run_scan("8.8.8.8", "basic")
