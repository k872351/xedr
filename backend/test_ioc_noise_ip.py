"""OID-looking IPs must not produce IOC hits (e.g. 1.3.6.1)."""

from backend.ioc_candidate_parser import _extract_ioc_candidates
from backend.ioc_db import is_noise_ip_ioc, lookup


def test_is_noise_ip_ioc_oid_root():
    assert is_noise_ip_ioc("1.3.6.1") is True
    assert is_noise_ip_ioc("2.5.4.3") is True
    assert is_noise_ip_ioc("8.8.8.8") is False
    assert is_noise_ip_ioc("1.2.3.4") is False


def test_is_noise_ip_ioc_network_form():
    assert is_noise_ip_ioc("2.0.0.0") is True
    assert is_noise_ip_ioc("4.0.0.0") is True
    assert is_noise_ip_ioc("192.0.0.0") is True
    assert is_noise_ip_ioc("224.0.0.0") is True
    assert is_noise_ip_ioc("8.8.8.8") is False
    assert is_noise_ip_ioc("1.2.3.4") is False


def test_lookup_skips_oid_and_network_ip():
    assert lookup("1.3.6.1", "ip") == []
    assert lookup("1.3.6.1", None) == []
    assert lookup("2.0.0.0", "ip") == []


def test_candidate_parser_skips_oid_ip():
    rows = _extract_ioc_candidates(
        [{"etype": "network", "detail": {"remote_ip": "1.3.6.1"}, "summary": "x"}],
        blob="OID 1.3.6.1.4.1 appears",
    )
    ips = [r["value"] for r in rows if r["ioc_type"] == "ip"]
    assert "1.3.6.1" not in ips
    rows2 = _extract_ioc_candidates(
        [{"etype": "network", "detail": {"remote_ip": "2.0.0.0"}, "summary": "x"}],
        "",
    )
    assert "2.0.0.0" not in [r["value"] for r in rows2 if r["ioc_type"] == "ip"]
