"""Unit tests for sandbox SSRF blocking across IPv4, IPv6, mapped, obfuscated, and schemes."""

from __future__ import annotations

import socket

import pytest

from sandbox.ssrf import (
    SSRFBlockedError,
    is_public_ip,
    resolve_and_validate_host,
    validate_redirect_target,
)


@pytest.mark.parametrize(
    "blocked_ip",
    [
        "127.0.0.1",
        "127.255.255.254",
        "0.0.0.0",
        "10.0.0.1",
        "172.16.0.1",
        "172.31.255.255",
        "192.168.1.10",
        "169.254.169.254",
        "100.64.0.1",
        "224.0.0.1",
        "198.51.100.1",
        "::1",
        "::",
        "fc00::1",
        "fd12:3456::1",
        "fe80::1",
        "fe80::1%eth0",
        "fec0::1",
        "ff02::1",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
        "::ffff:10.0.0.5",
        "2002:7f00:0001::1",   # 6to4 encoding 127.0.0.1
        "2002:a9fe:a9fe::1",   # 6to4 encoding 169.254.169.254
        "2001:0000:4136:e378:8000:63bf:3fff:fdd2",  # Teredo
    ],
)
def test_blocks_non_public_ips(blocked_ip: str) -> None:
    assert is_public_ip(blocked_ip) is False


@pytest.mark.parametrize("public_ip", ["93.184.216.34", "1.1.1.1", "8.8.8.8", "2606:2800:220:1:248:1893:25c8:1946"])
def test_allows_public_unicast_ips(public_ip: str) -> None:
    assert is_public_ip(public_ip) is True


@pytest.mark.parametrize(
    "bad_url",
    [
        "file:///etc/passwd",
        "ftp://example.com/a",
        "gopher://127.0.0.1:6379/_INFO",
        "http://localhost/admin",
        "http://127.0.0.1/",
        "http://127.1/",
        "http://0x7f000001/",
        "http://2130706433/",
        "http://0177.0.0.1/",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.1/",
        "http://192.168.1.1/",
        "http://[::1]/",
        "http://[::ffff:169.254.169.254]/",
        "http://metadata.google.internal/",
        "https://93.184.216.34:22/",
        "https://93.184.216.34:6379/",
        "https://trusted.com\\@127.0.0.1/",
    ],
)
def test_validate_redirect_target_blocks_ssrf_urls(bad_url: str) -> None:
    with pytest.raises(SSRFBlockedError):
        validate_redirect_target(bad_url)


def test_dns_resolution_blocks_mixed_public_and_private_records(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_getaddrinfo(_host, _port, type=0):  # noqa: A002
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 443)),
        ]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    with pytest.raises(SSRFBlockedError, match="169.254.169.254"):
        resolve_and_validate_host("rebind.attacker.example", 443)
