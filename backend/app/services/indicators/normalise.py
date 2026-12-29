"""Turn provider values into canonical indicators, or say why they are not one.

Everything here is pure: no network, no database. ``normalise`` either returns the
canonical (type, value) or raises ``Invalid`` with a short reason used in run statistics.
"""
import re
from ipaddress import IPv4Address, IPv6Address, ip_address, ip_network
from urllib.parse import urlsplit, urlunsplit

import tldextract

from app.services.ioc_types import normalize_ioc_type

# The bundled public suffix snapshot. Never fetched at run time.
_SUFFIXES = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)
_LABEL = re.compile(r"^(?!-)[a-z0-9_-]{1,63}(?<!-)$")
_HEX = re.compile(r"^[0-9a-f]+$")
HASH_LENGTHS = {"hash-md5": 32, "hash-sha1": 40, "hash-sha256": 64}
# SHA-1 fingerprint of an X.509 certificate (abuse.ch SSLBL, MISP x509-fingerprint-sha1).
CERT_SHA1 = "cert-sha1"
# Shorter prefixes than these would match a large share of the internet.
_MIN_PREFIX = {4: 8, 6: 16}
TYPES = ("ip", "ip:port", "cidr", "domain", "url", *HASH_LENGTHS, CERT_SHA1)


class Invalid(ValueError):
    """``reason`` is a short machine-readable label, e.g. ``not_public`` or ``invalid_domain``."""
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def public_ip(text: str) -> IPv4Address | IPv6Address:
    try:
        address = ip_address(text.strip())
    except ValueError:
        raise Invalid("invalid_ip") from None
    if isinstance(address, IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    if not address.is_global or address.is_multicast or address.is_reserved:
        raise Invalid("not_public")
    return address


def split_host_port(text: str) -> tuple[str, int]:
    text = text.strip()
    if text.startswith("["):
        host, sep, port = text[1:].partition("]:")
    else:
        host, sep, port = text.rpartition(":")
    if not sep or not port.isdigit() or not 0 < int(port) < 65536:
        raise Invalid("invalid_ip:port")
    return host, int(port)


def ip_port(text: str) -> str:
    host, port = split_host_port(text)
    address = public_ip(host)
    return f"[{address}]:{port}" if address.version == 6 else f"{address}:{port}"


def cidr(text: str) -> str:
    try:
        network = ip_network(text.strip(), strict=False)
    except ValueError:
        raise Invalid("invalid_cidr") from None
    if network.prefixlen < _MIN_PREFIX[network.version]:
        raise Invalid("cidr_too_broad")
    if not network.is_global or network.is_multicast or network.is_reserved:
        raise Invalid("not_public")
    return str(network)


def domain(text: str) -> str:
    name = text.strip().rstrip(".").lower()
    try:
        name = name.encode("idna").decode("ascii")
    except UnicodeError:
        raise Invalid("invalid_domain") from None
    labels = name.split(".")
    if len(name) > 253 or len(labels) < 2 or not all(_LABEL.match(label) for label in labels):
        raise Invalid("invalid_domain")
    parts = _SUFFIXES(name)
    if not parts.suffix or not parts.domain:
        raise Invalid("invalid_domain")
    return name


def host(text: str) -> str:
    """A URL host: a public IP or a valid domain."""
    try:
        return str(public_ip(text.strip("[]")))
    except Invalid as exc:
        if exc.reason == "not_public":
            raise
    return domain(text)


def url(text: str) -> str:
    try:
        parts = urlsplit(text.strip())
        port = parts.port
    except ValueError:
        raise Invalid("invalid_url") from None
    if parts.scheme.lower() not in ("http", "https") or not parts.hostname or parts.username is not None:
        raise Invalid("invalid_url")
    name = host(parts.hostname)
    netloc = f"[{name}]" if ":" in name else name
    if port is not None and port != {"http": 80, "https": 443}[parts.scheme.lower()]:
        netloc += f":{port}"
    return urlunsplit((parts.scheme.lower(), netloc, parts.path or "/", parts.query, parts.fragment))


def file_hash(kind: str, text: str) -> str:
    value = text.strip().lower().replace(":", "") if kind == CERT_SHA1 else text.strip().lower()
    if len(value) != HASH_LENGTHS.get(kind, 40) or not _HEX.match(value):
        raise Invalid(f"invalid_{kind}")
    return value


def normalise(kind: str, value: str) -> tuple[str, str]:
    """Return the canonical (type, value). Raise Invalid otherwise."""
    kind = normalize_ioc_type(kind or "")
    if not isinstance(value, str) or not value.strip() or len(value) > 4096:
        raise Invalid("empty_or_oversized")
    if kind == "ip":
        return kind, str(public_ip(value))
    if kind == "ip:port":
        return kind, ip_port(value)
    if kind == "cidr":
        return kind, cidr(value)
    if kind == "domain":
        return kind, domain(value)
    if kind == "url":
        return kind, url(value)
    if kind in HASH_LENGTHS or kind == CERT_SHA1:
        return kind, file_hash(kind, value)
    raise Invalid("unsupported_type")


def registrable(name: str) -> str | None:
    """The registrable part of a domain (example.co.uk for a.b.example.co.uk)."""
    parts = _SUFFIXES(name)
    return f"{parts.domain}.{parts.suffix}" if parts.domain and parts.suffix else None
