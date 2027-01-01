"""Strict SSRF validation for URL schemes, ports, IP literals, and DNS resolution.

Blocks loopback, RFC1918, CGNAT (100.64.0.0/10), link-local & cloud metadata
(169.254.0.0/16 incl. 169.254.169.254), multicast, unspecified, reserved,
benchmarking, IPv6 unique-local (fc00::/7), site-local (fec0::/10),
IPv4-mapped IPv6 (::ffff:0:0/96), 6to4 (2002::/16), and Teredo (2001::/32).
"""

from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlsplit

ALLOWED_SCHEMES = frozenset({"http", "https"})
ALLOWED_PORTS = frozenset({80, 443})

_BLOCKED_V4_NETWORKS = (
    ipaddress.IPv4Network("0.0.0.0/8"),
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("100.64.0.0/10"),      # CGNAT (RFC 6598)
    ipaddress.IPv4Network("127.0.0.0/8"),        # Loopback
    ipaddress.IPv4Network("169.254.0.0/16"),     # Link-local / cloud metadata
    ipaddress.IPv4Network("172.16.0.0/12"),      # RFC1918
    ipaddress.IPv4Network("192.0.0.0/24"),       # IETF protocol assignments
    ipaddress.IPv4Network("192.0.2.0/24"),       # TEST-NET-1
    ipaddress.IPv4Network("192.168.0.0/16"),     # RFC1918
    ipaddress.IPv4Network("198.18.0.0/15"),      # Benchmarking
    ipaddress.IPv4Network("198.51.100.0/24"),    # TEST-NET-2
    ipaddress.IPv4Network("203.0.113.0/24"),     # TEST-NET-3
    ipaddress.IPv4Network("224.0.0.0/4"),        # Multicast
    ipaddress.IPv4Network("240.0.0.0/4"),        # Reserved
    ipaddress.IPv4Network("255.255.255.255/32"), # Broadcast
)

_BLOCKED_V6_NETWORKS = (
    ipaddress.IPv6Network("::/128"),        # Unspecified
    ipaddress.IPv6Network("::1/128"),       # Loopback
    ipaddress.IPv6Network("fc00::/7"),      # Unique local (ULA)
    ipaddress.IPv6Network("fe80::/10"),     # Link-local
    ipaddress.IPv6Network("fec0::/10"),     # Deprecated site-local
    ipaddress.IPv6Network("ff00::/8"),      # Multicast
    ipaddress.IPv6Network("2001:db8::/32"), # Documentation
    ipaddress.IPv6Network("100::/64"),      # Discard-only
)

_BLOCKED_HOSTNAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "metadata.google.internal",
        "metadata",
        "instance-data",
    }
)


class SSRFBlockedError(ValueError):
    """Raised whenever a URL, hostname, port, or resolved IP violates SSRF policy."""


def _parse_obfuscated_ipv4(host: str) -> ipaddress.IPv4Address | None:
    try:
        return ipaddress.IPv4Address(host)
    except ValueError:
        pass
    parts = host.split(".")
    if len(parts) > 4 or not all(parts):
        return None
    nums: list[int] = []
    for part in parts:
        try:
            if part.lower().startswith("0x"):
                nums.append(int(part, 16))
            elif len(part) > 1 and part.startswith("0"):
                nums.append(int(part, 8))
            elif part.isdigit():
                nums.append(int(part, 10))
            else:
                return None
        except ValueError:
            return None
    head, tail = nums[:-1], nums[-1]
    if any(n < 0 or n > 255 for n in head):
        return None
    rem_bytes = 4 - len(head)
    if tail < 0 or tail >= (1 << (8 * rem_bytes)):
        return None
    value = tail
    for idx, octet in enumerate(head):
        value |= octet << (8 * (3 - idx))
    return ipaddress.IPv4Address(value)


def is_public_ip(ip_str: str) -> bool:
    """Return True only if ``ip_str`` is a globally routable unicast IP."""
    cleaned = ip_str.split("%", 1)[0].strip()  # strip IPv6 zone IDs (e.g. fe80::1%eth0)
    try:
        ip_obj = ipaddress.ip_address(cleaned)
    except ValueError:
        return False

    if isinstance(ip_obj, ipaddress.IPv6Address):
        # Unwrap IPv4-mapped (::ffff:a.b.c.d)
        if ip_obj.ipv4_mapped is not None:
            return is_public_ip(str(ip_obj.ipv4_mapped))
        # Unwrap 6to4 (2002::/16) and check embedded IPv4
        if ip_obj.sixtofour is not None:
            return is_public_ip(str(ip_obj.sixtofour))
        # Block Teredo tunneling addresses outright (embedded server/client IPv4)
        if ip_obj.teredo is not None:
            return False
        if any(ip_obj in net for net in _BLOCKED_V6_NETWORKS):
            return False
        return ip_obj.is_global and not ip_obj.is_multicast

    if any(ip_obj in net for net in _BLOCKED_V4_NETWORKS):
        return False
    return ip_obj.is_global and not ip_obj.is_multicast


def validate_url_syntax(url: str) -> tuple[str, str, int]:
    """Validate URL scheme, hostname, and port. Returns ``(scheme, host, port)``."""
    if not url or any(ord(c) < 0x20 or ord(c) == 0x7F for c in url):
        raise SSRFBlockedError("Invalid or empty URL.")
    parsed = urlsplit(url.strip())
    scheme = parsed.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise SSRFBlockedError(f"Blocked URL scheme: {scheme!r}. Only http and https are allowed.")
    host = (parsed.hostname or "").strip().rstrip(".").lower()
    if not host:
        raise SSRFBlockedError("URL is missing a hostname.")
    if host in _BLOCKED_HOSTNAMES or host.endswith(".localhost") or host.endswith(".local") or host.endswith(".internal"):
        raise SSRFBlockedError(f"Blocked internal hostname: {host!r}.")
    if "\\" in parsed.netloc:
        raise SSRFBlockedError("Blocked backslash in URL authority.")
    try:
        port = parsed.port if parsed.port is not None else (443 if scheme == "https" else 80)
    except ValueError as exc:
        raise SSRFBlockedError("Invalid port in URL.") from exc
    if port not in ALLOWED_PORTS:
        raise SSRFBlockedError(f"Blocked non-web port: {port}.")
    return scheme, host, port


def resolve_and_validate_host(host: str, port: int) -> list[str]:
    """Resolve ``host`` once and verify EVERY returned IP is globally routable.

    Returns the list of validated IP literal strings suitable for pinning.
    """
    host_clean = host.strip().strip("[]").rstrip(".").lower()
    if host_clean in _BLOCKED_HOSTNAMES or host_clean.endswith(".localhost") or host_clean.endswith(".internal"):
        raise SSRFBlockedError(f"Blocked internal hostname: {host_clean!r}.")

    # Fast-path IP literals (including obfuscated decimal/hex/octal/shortened IPv4).
    try:
        ip_obj = ipaddress.ip_address(host_clean.split("%", 1)[0])
        if not is_public_ip(str(ip_obj)):
            raise SSRFBlockedError(f"Blocked non-public IP literal: {host_clean}.")
        return [str(ip_obj)]
    except ValueError:
        pass

    obf_v4 = _parse_obfuscated_ipv4(host_clean)
    if obf_v4 is not None:
        if not is_public_ip(str(obf_v4)):
            raise SSRFBlockedError(f"Blocked obfuscated non-public IP: {host_clean} -> {obf_v4}.")
        return [str(obf_v4)]

    if port not in ALLOWED_PORTS:
        raise SSRFBlockedError(f"Blocked non-web port: {port}.")

    try:
        infos = socket.getaddrinfo(host_clean, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise SSRFBlockedError(f"DNS resolution failed for {host_clean!r}: {exc}") from exc

    if not infos:
        raise SSRFBlockedError(f"DNS returned no records for {host_clean!r}.")

    validated: list[str] = []
    seen: set[str] = set()
    for info in infos:
        ip_str = str(info[4][0])
        if not is_public_ip(ip_str):
            raise SSRFBlockedError(f"DNS resolved {host_clean!r} to blocked IP {ip_str}.")
        if ip_str not in seen:
            seen.add(ip_str)
            validated.append(ip_str)
    return validated


def validate_redirect_target(url: str) -> list[str]:
    """Full syntax + DNS + IP check for an initial URL or redirect hop."""
    _scheme, host, port = validate_url_syntax(url)
    return resolve_and_validate_host(host, port)
