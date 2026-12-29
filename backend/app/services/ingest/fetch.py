"""The one way feeds reach the network.

- Every URL, including each redirect hop, must pass ``net.check_url`` (https, public addresses).
- Redirects are followed here, not by httpx, so each hop is checked. Headers and query
  parameters (which carry API keys) are not sent on to a different host.
- Responses are read up to a size limit.
- 429 and 5xx responses are retried with backoff.
- ``expect`` says what the body should be. An HTML page where data was expected (a proxy
  block page served with status 200) or an incomplete body raises instead of being parsed.
"""
import asyncio
import csv
import io
import json
import logging
import ssl

import httpx

from app.services.net import check_url

logger = logging.getLogger(__name__)
# httpx logs every request URL at INFO. Some providers take the API key in the URL.
logging.getLogger("httpx").setLevel(logging.WARNING)

MAX_BYTES = 100 * 1024 * 1024
MAX_REDIRECTS = 5
# Headers that carry provider credentials. Never sent to a host other than the one asked for.
CREDENTIAL_HEADERS = ("authorization", "key", "apikey", "auth-key", "x-otx-api-key", "x-api-key")


class ResponseTooLarge(ValueError):
    pass


class BadResponse(ValueError):
    pass


class BlockPage(BadResponse):
    pass


class Truncated(BadResponse):
    pass


def check_body(resp: httpx.Response, expect: str) -> None:
    """Raise if the body is not the kind of document the feed publishes."""
    body = resp.content
    host = resp.url.host
    if not body.strip():
        raise Truncated(f"{host} returned an empty body")
    head = body[:1024].lstrip().lower()
    html = head.startswith((b"<!doctype html", b"<html")) or b"<html" in head[:256]
    declared_html = resp.headers.get("content-type", "").startswith("text/html") and head.startswith(b"<")
    if expect != "html" and (html or declared_html):
        raise BlockPage(f"{host} returned an HTML page where {expect} was expected "
                        "(often a proxy block or login page)")
    if expect == "json":
        try:
            json.loads(body)
        except ValueError as exc:
            raise Truncated(f"{host} returned JSON that does not parse (truncated?): {exc}") from None
    elif expect == "xml":
        if not head.startswith((b"<?xml", b"<rss", b"<feed", b"<rdf")):
            raise BadResponse(f"{host} did not return an XML feed")
    elif expect == "csv":
        text = resp.text
        if not text.endswith("\n"):
            # The last record must be as complete as the others.
            rows = [r for r in csv.reader(io.StringIO(text)) if r and not r[0].startswith("#")]
            if len(rows) > 1 and len(rows[-1]) < len(rows[-2]):
                raise Truncated(f"{host} returned a CSV whose last record is incomplete")
    elif expect == "gzip":
        if not body.startswith(b"\x1f\x8b"):
            raise BadResponse(f"{host} did not return a gzip file")


def _ssl_context():
    # Use the operating system's trust store, so a TLS-inspecting proxy's CA is accepted
    # wherever the platform already trusts it (Windows, macOS). Falls back to certifi.
    try:
        import truststore
        return truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    except ImportError:
        return True


def fetch_client(timeout: float = 30, headers: dict | None = None) -> httpx.AsyncClient:
    return httpx.AsyncClient(timeout=timeout, headers=headers, follow_redirects=False,
                             trust_env=True, verify=_ssl_context())


async def _read(resp: httpx.Response, max_bytes: int) -> httpx.Response:
    declared = resp.headers.get("content-length", "")
    if declared.isdigit() and int(declared) > max_bytes:
        await resp.aclose()
        raise ResponseTooLarge(f"{resp.url.host} sent {declared} bytes, limit is {max_bytes}")
    chunks, size = [], 0
    async for chunk in resp.aiter_bytes():
        size += len(chunk)
        if size > max_bytes:
            await resp.aclose()
            raise ResponseTooLarge(f"{resp.url.host} sent more than {max_bytes} bytes")
        chunks.append(chunk)
    await resp.aclose()
    headers = [(k, v) for k, v in resp.headers.multi_items()
               if k.lower() not in ("content-encoding", "content-length", "transfer-encoding")]
    return httpx.Response(resp.status_code, headers=headers, content=b"".join(chunks),
                          request=resp.request, extensions=resp.extensions)


async def fetch(client: httpx.AsyncClient, url: str, *, method: str = "GET", params=None, headers=None,
                json=None, attempts: int = 4, max_bytes: int = MAX_BYTES,
                raise_for_status: bool = True, expect: str | None = None) -> httpx.Response:
    """Request a URL and return the fully read response.

    ``expect`` is one of json, csv, xml, gzip, text or html. Checked on 2xx responses only.
    """
    for attempt in range(1, attempts + 1):
        target, verb, extra_params, extra_headers, body = httpx.URL(url), method, params, headers, json
        for _ in range(MAX_REDIRECTS + 1):
            await check_url(target)
            request = client.build_request(verb, target, params=extra_params, headers=extra_headers, json=body)
            if target.host != httpx.URL(url).host:
                for name in CREDENTIAL_HEADERS:
                    request.headers.pop(name, None)
            resp = await client.send(request, stream=True)
            if not resp.is_redirect:
                break
            location = resp.headers.get("location", "")
            await resp.aclose()
            following = target.join(location)
            if following.host != target.host:
                extra_headers = None
            # The Location already carries its own query. Our parameters may hold a key.
            extra_params = None
            if resp.status_code == 303 or (resp.status_code in (301, 302) and verb == "POST"):
                verb, body = "GET", None
            target = following
        else:
            raise httpx.TooManyRedirects(f"More than {MAX_REDIRECTS} redirects from {url}", request=request)
        resp = await _read(resp, max_bytes)
        if attempt == attempts or (resp.status_code != 429 and resp.status_code < 500):
            break
        after = resp.headers.get("Retry-After", "")
        delay = min(int(after) if after.isdigit() else 10 * 2 ** (attempt - 1), 120)
        logger.warning("%s returned %d, retrying in %ds (attempt %d/%d)",
                       resp.url.host, resp.status_code, delay, attempt, attempts)
        await asyncio.sleep(delay)
    if raise_for_status:
        resp.raise_for_status()
    if expect and resp.is_success:
        check_body(resp, expect)
    return resp
