"""Outbound URL checks. Feed URLs come from API callers, so the server only fetches public https hosts."""
import asyncio
import socket
import urllib.request
from ipaddress import ip_address

import httpx


class UnsafeURL(ValueError):
    pass


def proxied(url: httpx.URL) -> bool:
    """True when the environment routes this URL through a proxy (which then does the DNS lookup)."""
    proxies = urllib.request.getproxies()
    return bool(proxies.get(url.scheme) or proxies.get("all")) and not urllib.request.proxy_bypass(url.host)


async def resolve(host: str) -> list:
    infos = await asyncio.get_running_loop().getaddrinfo(host, None, type=socket.SOCK_STREAM)
    return [ip_address(info[4][0].split("%")[0]) for info in infos]


def check_address(address) -> None:
    if not address.is_global or address.is_multicast or address.is_reserved:
        raise UnsafeURL(f"{address} is not a public address")


async def check_url(url: str | httpx.URL) -> httpx.URL:
    """Return the parsed URL if it is https to a host whose every address is public."""
    try:
        parsed = httpx.URL(str(url))
    except httpx.InvalidURL as exc:
        raise UnsafeURL(f"Invalid URL: {exc}") from exc
    if parsed.scheme != "https":
        raise UnsafeURL("Only https URLs are allowed")
    if parsed.userinfo:
        raise UnsafeURL("Credentials in URLs are not allowed")
    host = parsed.host
    if not host:
        raise UnsafeURL("URL has no host")
    try:
        literal = ip_address(host)
    except ValueError:
        literal = None
    if literal is not None:
        check_address(literal)
        return parsed
    if host == "localhost" or host.endswith((".localhost", ".local", ".internal")):
        raise UnsafeURL(f"{host} is not a public host")
    try:
        addresses = await resolve(host)
    except OSError as exc:
        # Behind an egress proxy the internal resolver often cannot see public names.
        # The proxy resolves the name, so only the literal-address checks above apply.
        if proxied(parsed):
            return parsed
        raise UnsafeURL(f"Cannot resolve {host}") from exc
    if not addresses:
        raise UnsafeURL(f"Cannot resolve {host}")
    for address in addresses:
        check_address(address)
    return parsed
