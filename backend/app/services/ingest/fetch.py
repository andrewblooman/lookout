"""HTTP fetch shared by feeds that rate limit."""
import asyncio
import logging

logger = logging.getLogger(__name__)


async def fetch(client, url, attempts=4):
    """GET a URL, waiting and retrying when the provider is rate limiting or unavailable."""
    for attempt in range(1, attempts + 1):
        resp = await client.get(url)
        if attempt == attempts or (resp.status_code != 429 and resp.status_code < 500):
            break
        after = resp.headers.get("Retry-After", "")
        delay = min(int(after) if after.isdigit() else 10 * 2 ** (attempt - 1), 120)
        logger.warning("%s returned %d, retrying in %ds (attempt %d/%d)",
                       resp.url.host, resp.status_code, delay, attempt, attempts)
        await asyncio.sleep(delay)
    resp.raise_for_status()
    return resp
