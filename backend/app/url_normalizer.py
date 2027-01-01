"""Deterministic, offline URL normalizer and validator.

Enforces strict scheme, length, control-character, backslash, port, and IDNA
rules before any cache lookup, rule matching, or ML feature extraction.
Zero network calls are made here.
"""

from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
import hashlib
import ipaddress
from pathlib import Path
import posixpath
import re
from urllib.parse import urlsplit

MAX_URL_LENGTH = 2048
MAX_HOST_LENGTH = 253
MAX_LABEL_LENGTH = 63
ALLOWED_SCHEMES = frozenset({"http", "https"})
DEFAULT_PORTS = {"http": 80, "https": 443}

_DATA_DIR = Path(__file__).resolve().parent / "data"
_PERCENT_HEX_RE = re.compile(r"%([0-9a-fA-F]{2})")
_INVALID_HOST_CHARS_RE = re.compile(r"[\s\\<>\"'{}|^`\[\]]")
_OBFUSCATED_INT_RE = re.compile(r"^(?:0x[0-9a-f]+|[0-9]+)$", re.IGNORECASE)
_OBFUSCATED_PART_RE = re.compile(r"^(?:0x[0-9a-f]+|0[0-7]*|[1-9][0-9]*)$", re.IGNORECASE)


class URLValidationError(ValueError):
    """Raised when a URL fails strict safety or syntax validation."""


@dataclass(frozen=True)
class NormalizedURL:
    """Canonical representation of a validated HTTP/HTTPS URL."""

    raw_url: str
    normalized_url: str
    display_url: str
    rule_target_url: str
    scheme: str
    userinfo: str
    has_userinfo: bool
    has_at_symbol: bool
    host: str
    unicode_host: str
    registrable_domain: str
    subdomain: str
    tld: str
    port: int | None
    explicit_port: int | None
    path: str
    raw_path: str
    query: str
    url_sha256: str
    is_ip_literal: bool
    ip_version: int | None
    is_obfuscated_ip: bool
    host_span: tuple[int, int]
    userinfo_span: tuple[int, int] | None
    tld_span: tuple[int, int] | None
    path_span: tuple[int, int]
    query_span: tuple[int, int] | None


@lru_cache(maxsize=1)
def _load_public_suffixes() -> frozenset[str]:
    psl_path = _DATA_DIR / "public_suffix_list.dat"
    suffixes: set[str] = set()
    if psl_path.exists():
        for raw_line in psl_path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip().lower()
            if line and not line.startswith("//"):
                suffixes.add(line)
    return frozenset(suffixes)


def _uppercase_percent_escapes(value: str) -> str:
    return _PERCENT_HEX_RE.sub(lambda m: f"%{m.group(1).upper()}", value)


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


def _parse_single_ipv4_part(part: str) -> int | None:
    if not _OBFUSCATED_PART_RE.match(part):
        return None
    try:
        if part.lower().startswith("0x"):
            return int(part, 16)
        if len(part) > 1 and part.startswith("0"):
            return int(part, 8)
        return int(part, 10)
    except ValueError:
        return None


def parse_obfuscated_ipv4(host: str) -> tuple[ipaddress.IPv4Address | None, bool]:
    """Detect decimal, hex, octal, or shortened IPv4 forms (e.g. 2130706433, 127.1).

    Returns ``(parsed_address, is_obfuscated)``. A canonical dotted-quad like
    ``93.184.216.34`` returns ``(IPv4Address('93.184.216.34'), False)``.
    """
    if not host or ":" in host:
        return None, False

    try:
        canonical = ipaddress.IPv4Address(host)
        return canonical, False
    except ValueError:
        pass

    parts = host.split(".")
    if len(parts) == 1 and _OBFUSCATED_INT_RE.match(parts[0]):
        val = _parse_single_ipv4_part(parts[0])
        if val is not None and 0 <= val <= 0xFFFFFFFF:
            return ipaddress.IPv4Address(val), True
        return None, False

    if 2 <= len(parts) <= 4:
        parsed_parts: list[int] = []
        has_obfuscation = len(parts) < 4
        for part in parts:
            val = _parse_single_ipv4_part(part)
            if val is None or val < 0:
                return None, False
            if part.lower().startswith("0x") or (len(part) > 1 and part.startswith("0")):
                has_obfuscation = True
            parsed_parts.append(val)

        # POSIX inet_aton packing rules for 2-, 3-, and 4-part addresses.
        head, tail = parsed_parts[:-1], parsed_parts[-1]
        if any(v > 255 for v in head):
            return None, False
        remaining_bytes = 4 - len(head)
        if tail >= (1 << (8 * remaining_bytes)):
            return None, False
        value = tail
        for idx, octet in enumerate(head):
            value |= octet << (8 * (3 - idx))
        if has_obfuscation:
            return ipaddress.IPv4Address(value), True

    return None, False


def _split_authority(netloc: str) -> tuple[str, str, int | None, bool]:
    """Split authority into ``(userinfo, host_raw, explicit_port, is_bracketed_v6)``."""
    if not netloc:
        raise URLValidationError("URL is missing a host.")
    if "\\" in netloc or _has_control_chars(netloc):
        raise URLValidationError("URL host contains forbidden characters.")

    if "@" in netloc:
        userinfo, hostport = netloc.rsplit("@", 1)
    else:
        userinfo, hostport = "", netloc

    if not hostport:
        raise URLValidationError("URL is missing a host after '@'.")

    if hostport.startswith("["):
        closing = hostport.find("]")
        if closing == -1:
            raise URLValidationError("Malformed IPv6 host brackets.")
        host_raw = hostport[1:closing]
        rest = hostport[closing + 1 :]
        if rest:
            if not rest.startswith(":"):
                raise URLValidationError("Malformed text after IPv6 host.")
            explicit_port = _parse_port(rest[1:])
        else:
            explicit_port = None
        return userinfo, host_raw, explicit_port, True

    if ":" in hostport:
        host_raw, port_str = hostport.rsplit(":", 1)
        if ":" in host_raw:
            raise URLValidationError("IPv6 addresses must be enclosed in brackets.")
        explicit_port = _parse_port(port_str) if port_str else None
    else:
        host_raw = hostport
        explicit_port = None

    return userinfo, host_raw, explicit_port, False


def _parse_port(port_str: str) -> int:
    if not port_str.isdigit():
        raise URLValidationError("URL port must be numeric.")
    port = int(port_str)
    if port < 1 or port > 65535:
        raise URLValidationError("URL port is out of range (1-65535).")
    return port


def _normalize_host(host_raw: str, is_bracketed_v6: bool) -> tuple[str, str, int | None, bool]:
    """Return ``(ascii_host, unicode_host, ip_version, is_obfuscated_ip)``."""
    stripped = host_raw.strip().rstrip(".")
    if not stripped:
        raise URLValidationError("URL host cannot be empty.")

    if is_bracketed_v6:
        try:
            v6 = ipaddress.IPv6Address(stripped)
        except ValueError as exc:
            raise URLValidationError("Invalid IPv6 address literal.") from exc
        norm_v6 = str(v6)
        return norm_v6, norm_v6, 6, False

    if _INVALID_HOST_CHARS_RE.search(stripped):
        raise URLValidationError("URL host contains invalid characters.")

    ipv4, is_obfuscated = parse_obfuscated_ipv4(stripped)
    if ipv4 is not None:
        # Preserve raw obfuscated string? Canonical form uses standard dotted-quad
        # for consistent cache/rule keys while retaining is_obfuscated=True for ML.
        norm_v4 = str(ipv4)
        return norm_v4, norm_v4, 4, is_obfuscated

    labels = stripped.split(".")
    ascii_labels: list[str] = []
    unicode_labels: list[str] = []

    for label in labels:
        if not label:
            raise URLValidationError("URL host contains an empty label.")
        try:
            ascii_label = label.encode("idna").decode("ascii").lower()
            unicode_label = ascii_label.encode("ascii").decode("idna").lower()
        except UnicodeError as exc:
            raise URLValidationError(f"Invalid IDN/punycode label in host: {label!r}") from exc

        if len(ascii_label) > MAX_LABEL_LENGTH:
            raise URLValidationError("URL host label exceeds 63 characters.")
        if ascii_label.startswith("-") or ascii_label.endswith("-"):
            raise URLValidationError("URL host label cannot start or end with a hyphen.")
        ascii_labels.append(ascii_label)
        unicode_labels.append(unicode_label)

    ascii_host = ".".join(ascii_labels)
    unicode_host = ".".join(unicode_labels)
    if len(ascii_host) > MAX_HOST_LENGTH:
        raise URLValidationError("URL host exceeds 253 characters.")

    return ascii_host, unicode_host, None, False


def _normalize_path(raw_path: str) -> str:
    if not raw_path:
        return "/"
    path = _uppercase_percent_escapes(raw_path)
    collapsed = posixpath.normpath(path)
    if not collapsed.startswith("/"):
        collapsed = f"/{collapsed}"
    if path.endswith("/") and not collapsed.endswith("/"):
        collapsed = f"{collapsed}/"
    # posixpath.normpath preserves leading "//"; collapse to single "/" for rule/cache canonicalization.
    while collapsed.startswith("//"):
        collapsed = collapsed[1:]
    return collapsed


def split_domain(host: str, is_ip_literal: bool) -> tuple[str, str, str]:
    """Return ``(subdomain, registrable_domain, tld)`` using the offline PSL snapshot."""
    if is_ip_literal or "." not in host:
        return "", host, ""

    labels = host.split(".")
    suffixes = _load_public_suffixes()

    # Check longest matching multi-part suffix first (up to 3 labels).
    matched_suffix_len = 1
    for length in range(min(3, len(labels) - 1), 1, -1):
        candidate = ".".join(labels[-length:])
        if candidate in suffixes:
            matched_suffix_len = length
            break

    tld = ".".join(labels[-matched_suffix_len:])
    if len(labels) <= matched_suffix_len:
        return "", host, tld

    registrable = ".".join(labels[-(matched_suffix_len + 1) :])
    sub_labels = labels[: -(matched_suffix_len + 1)]
    subdomain = ".".join(sub_labels)
    return subdomain, registrable, tld


def normalize_url(raw_url: str) -> NormalizedURL:
    """Validate and strictly normalize an HTTP/HTTPS URL without network access."""
    if not isinstance(raw_url, str):
        raise URLValidationError("URL must be a string.")
    if not raw_url or not raw_url.strip():
        raise URLValidationError("URL cannot be empty.")
    if _has_control_chars(raw_url):
        raise URLValidationError("URL contains control characters.")

    cleaned = raw_url.strip()
    if len(cleaned) > MAX_URL_LENGTH:
        raise URLValidationError(f"URL exceeds maximum length of {MAX_URL_LENGTH} characters.")

    parsed = urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise URLValidationError(f"Unsupported URL scheme: {scheme or '(missing)'}. Only http and https are allowed.")

    has_at_symbol = "@" in parsed.netloc
    userinfo, host_raw, explicit_port, is_bracketed_v6 = _split_authority(parsed.netloc)
    ascii_host, unicode_host, ip_version, is_obfuscated_ip = _normalize_host(host_raw, is_bracketed_v6)
    is_ip_literal = ip_version is not None

    default_port = DEFAULT_PORTS[scheme]
    effective_port = None if explicit_port in (None, default_port) else explicit_port

    raw_path = parsed.path or "/"
    norm_path = _normalize_path(raw_path)
    norm_query = _uppercase_percent_escapes(parsed.query)

    formatted_host = f"[{ascii_host}]" if ip_version == 6 else ascii_host
    port_suffix = f":{effective_port}" if effective_port is not None else ""
    query_suffix = f"?{norm_query}" if norm_query else ""

    rule_target_url = f"{scheme}://{formatted_host}{port_suffix}{norm_path}{query_suffix}"
    normalized_url = rule_target_url

    if has_at_symbol:
        display_url = f"{scheme}://{userinfo}@{formatted_host}{port_suffix}{norm_path}{query_suffix}"
        userinfo_start = len(f"{scheme}://")
        userinfo_span: tuple[int, int] | None = (userinfo_start, userinfo_start + len(userinfo) + 1)
        host_start = userinfo_span[1]
    else:
        display_url = rule_target_url
        userinfo_span = None
        host_start = len(f"{scheme}://")

    host_span = (host_start, host_start + len(formatted_host))
    path_start = host_span[1] + len(port_suffix)
    path_span = (path_start, path_start + len(norm_path))
    query_span: tuple[int, int] | None = (
        (path_span[1] + 1, path_span[1] + 1 + len(norm_query)) if norm_query else None
    )

    subdomain, registrable_domain, tld = split_domain(ascii_host, is_ip_literal)
    if tld and not is_ip_literal:
        tld_start = host_span[1] - len(tld)
        tld_span: tuple[int, int] | None = (tld_start, host_span[1])
    else:
        tld_span = None

    url_sha256 = hashlib.sha256(normalized_url.encode("utf-8")).hexdigest()

    return NormalizedURL(
        raw_url=cleaned,
        normalized_url=normalized_url,
        display_url=display_url,
        rule_target_url=rule_target_url,
        scheme=scheme,
        userinfo=userinfo,
        has_userinfo=bool(userinfo),
        has_at_symbol=has_at_symbol,
        host=ascii_host,
        unicode_host=unicode_host,
        registrable_domain=registrable_domain,
        subdomain=subdomain,
        tld=tld,
        port=effective_port,
        explicit_port=explicit_port,
        path=norm_path,
        raw_path=raw_path,
        query=norm_query,
        url_sha256=url_sha256,
        is_ip_literal=is_ip_literal,
        ip_version=ip_version,
        is_obfuscated_ip=is_obfuscated_ip,
        host_span=host_span,
        userinfo_span=userinfo_span,
        tld_span=tld_span,
        path_span=path_span,
        query_span=query_span,
    )


def defang_url(url: str) -> str:
    """Defang a URL for safe logs and documentation (hxxps://example[.]com)."""
    defanged = re.sub(r"^https://", "hxxps://", url, flags=re.IGNORECASE)
    defanged = re.sub(r"^http://", "hxxp://", defanged, flags=re.IGNORECASE)
    parts = defanged.split("/", 3)
    if len(parts) >= 3:
        parts[2] = parts[2].replace(".", "[.]")
        return "/".join(parts)
    return defanged.replace(".", "[.]")
