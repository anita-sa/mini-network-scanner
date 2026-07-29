import pytest

from network_scanner.scanner import parse_ports, validate_network


def test_validate_network_normalizes_host_bits():
    assert validate_network("192.168.1.42/24") == "192.168.1.0/24"


def test_validate_network_rejects_ipv6():
    with pytest.raises(ValueError):
        validate_network("2001:db8::/64")


def test_validate_network_rejects_large_network():
    with pytest.raises(ValueError):
        validate_network("10.0.0.0/12")


def test_parse_ports():
    result = parse_ports("22,80,443")
    assert list(result) == [22, 80, 443]


def test_parse_ports_rejects_invalid_port():
    with pytest.raises(ValueError):
        parse_ports("70000")
