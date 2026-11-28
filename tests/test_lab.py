import pytest

from netsentinel.tools import lab


def test_lab_refuses_public_addresses():
    for ip in ("8.8.8.8", "93.184.216.34", "1.1.1.1"):
        with pytest.raises(SystemExit):
            lab.resolve_lab_target(ip)


def test_lab_accepts_private_and_loopback():
    for ip in ("127.0.0.1", "192.168.1.20", "10.0.0.5", "172.16.4.4"):
        assert lab.resolve_lab_target(ip) == ip


def test_port_parsing():
    assert lab.parse_ports("22,80,100-102") == [22, 80, 100, 101, 102]
    with pytest.raises(SystemExit):
        lab.parse_ports("0-5")
