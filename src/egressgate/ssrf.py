"""DNS-pinning SSRF guard and IP-literal / private-network bypass protection."""

from __future__ import annotations

import ipaddress
import re
import socket
from collections.abc import Callable
from dataclasses import dataclass

_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_IMDS_V4 = ipaddress.ip_network("169.254.0.0/16")
_IMDS_V6 = ipaddress.ip_network("fd00:ec2::/64")

_NUMERIC_HOST_RE = re.compile(r"^(?:0x[0-9a-f]+|0[0-7]+|\d+)$", re.IGNORECASE)
_OCTAL_OR_HEX_DOTTED_RE = re.compile(
    r"^(?:(?:0x[0-9a-f]+|0[0-7]+|\d+)\.){1,3}(?:0x[0-9a-f]+|0[0-7]+|\d+)$",
    re.IGNORECASE,
)


class SSRFBlockedError(Exception):
    """Raised when an outbound target violates SSRF, DNS-rebinding, or IP-literal rules."""


@dataclass(frozen=True, slots=True)
class ValidatedTarget:
    host: str
    port: int
    pinned_ip: str
    all_ips: list[str]


def is_ip_literal(host: str) -> bool:
    """Detect standard IPv4/IPv6 literals as well as integer, hex, and octal IP encodings."""
    cleaned = host.strip().strip("[]").rstrip(".")
    if not cleaned:
        return True
    try:
        ipaddress.ip_address(cleaned)
        return True
    except ValueError:
        pass
    return bool(_NUMERIC_HOST_RE.match(cleaned) or _OCTAL_OR_HEX_DOTTED_RE.match(cleaned))


def is_blocked_ip(raw_ip: str) -> tuple[bool, str | None]:
    """Check whether an IP address belongs to private, loopback, link-local/IMDS, or reserved space."""
    addr = ipaddress.ip_address(raw_ip.split("%", 1)[0])
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped

    if addr.is_loopback:
        return True, f"loopback address {addr}"
    if addr.is_link_local or addr in _IMDS_V4 or addr in _IMDS_V6:
        return True, f"link-local / cloud metadata address {addr}"
    if addr.is_private:
        return True, f"private RFC1918/ULA address {addr}"
    if addr in _CGNAT_NET:
        return True, f"CGNAT address {addr}"
    if addr.is_multicast:
        return True, f"multicast address {addr}"
    if addr.is_reserved or addr.is_unspecified:
        return True, f"reserved/unspecified address {addr}"
    if not addr.is_global:
        return True, f"non-global address {addr}"
    return False, None


def default_resolver(host: str, port: int) -> list[str]:
    """Resolve host to a deduplicated list of IPv4/IPv6 strings via host DNS."""
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    ips: list[str] = []
    for info in infos:
        ip = str(info[4][0])
        if ip not in ips:
            ips.append(ip)
    return ips


def validate_and_pin_target(
    host: str,
    port: int,
    *,
    block_ip_literals: bool = True,
    block_private_networks: bool = True,
    allowed_ports: list[int] | None = None,
    resolver: Callable[[str, int], list[str]] = default_resolver,
) -> ValidatedTarget:
    """Resolve host on the proxy side, reject dangerous IPs, and return a DNS-pinned target."""
    normalized_host = host.strip().lower().rstrip(".")
    if not normalized_host or any(ch in normalized_host for ch in (" ", "\t", "\r", "\n", "@", "/")):
        raise SSRFBlockedError(f"Malformed target host: {host!r}")

    if allowed_ports is not None and port not in allowed_ports:
        raise SSRFBlockedError(f"Port {port} is blocked (allowed: {allowed_ports})")

    if normalized_host in {"localhost", "localhost.localdomain", "metadata.google.internal"}:
        raise SSRFBlockedError(f"Blocked internal hostname: {normalized_host}")

    literal = is_ip_literal(normalized_host)
    if block_ip_literals and literal:
        raise SSRFBlockedError(f"Direct IP literals are blocked: {normalized_host}")

    if literal:
        ips = [normalized_host.strip("[]")]
    else:
        try:
            ips = resolver(normalized_host, port)
        except OSError as exc:
            raise SSRFBlockedError(f"DNS resolution failed for {normalized_host}: {exc}") from exc

    if not ips:
        raise SSRFBlockedError(f"DNS returned no addresses for {normalized_host}")

    if block_private_networks:
        for ip in ips:
            blocked, reason = is_blocked_ip(ip)
            if blocked:
                raise SSRFBlockedError(
                    f"SSRF / private network blocked for {normalized_host} -> {reason}"
                )

    return ValidatedTarget(
        host=normalized_host,
        port=port,
        pinned_ip=ips[0],
        all_ips=ips,
    )
