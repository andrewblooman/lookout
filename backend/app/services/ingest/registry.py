"""Every feed type the server knows how to fetch, in one reviewed place.

``urls`` pins a feed type to exact endpoints and ``hosts`` to a set of hosts. A type that
carries a provider token must be pinned, so editing a feed's URL can never send the token
somewhere else.
"""
from dataclasses import dataclass
from typing import Awaitable, Callable

import httpx

from app.services.ingest.abuseipdb import URL as ABUSEIPDB
from app.services.ingest.context import EPSS, OSV
from app.services.ingest.shodan_feed import API_URL as SHODAN
from app.services.ingest.urlhaus_csv import EXPORT as URLHAUS_EXPORT
from app.services.ingest.urlhaus_api import PAYLOADS as URLHAUS_PAYLOADS, THREATFOX, URLS as URLHAUS_URLS
from app.services.indicators.warninglists import BASE as WARNINGLISTS
from app.services.net import UnsafeURL


@dataclass(frozen=True)
class FeedType:
    label: str
    run: Callable[..., Awaitable]  # async (feed, token) -> dict
    urls: tuple[str, ...] = ()
    hosts: tuple[str, ...] = ()
    token: str | None = None  # None, "optional" or "required"


async def _warninglists(feed, token):
    from app.services.indicators.warninglists import refresh
    return await refresh(feed.url)


async def _cisa(feed, token):
    from app.services.ingest.cisa import run_cisa_ingest
    return await run_cisa_ingest(feed.url)


async def _epss(feed, token):
    from app.services.ingest.context import run_epss
    return await run_epss(feed.url)


async def _osv(feed, token):
    from app.services.ingest.context import run_osv
    return await run_osv(feed.url)


async def _rss(feed, token):
    from app.services.ingest.news_rss import run_rss_ingest
    return await run_rss_ingest(feed.url, feed.name)


async def _urlhaus_csv(feed, token):
    from app.services.ingest.urlhaus_csv import run_urlhaus_csv_ingest
    return await run_urlhaus_csv_ingest(feed.url, token=token)


async def _threatfox(feed, token):
    from app.services.ingest.urlhaus_api import run_threatfox_ingest
    return await run_threatfox_ingest(feed.url, token=token)


async def _urlhaus_api(feed, token):
    from app.services.ingest.urlhaus_api import run_urlhaus_api_ingest
    return await run_urlhaus_api_ingest(feed.url, token=token)


async def _mitre(feed, token):
    from app.services.ingest.mitre_attack import run_mitre_attack_ingest
    return await run_mitre_attack_ingest(feed.url)


async def _nvd(feed, token):
    from app.services.ingest.nvd_cve import run_nvd_cve_ingest
    return await run_nvd_cve_ingest(feed.url, token=token)


async def _abuseipdb(feed, token):
    from app.services.ingest.abuseipdb import run_abuseipdb_ingest
    return await run_abuseipdb_ingest(feed.url, token=token)


async def _otx(feed, token):
    from app.services.ingest.alienvault import run_alienvault_ingest
    return await run_alienvault_ingest(feed.url, token=token, since=feed.last_ingested_at)


async def _shodan(feed, token):
    from app.services.ingest.shodan_feed import run_shodan_ingest
    return await run_shodan_ingest(feed.url, token=token)


async def _malpedia(feed, token):
    from app.services.ingest.malpedia import run_malpedia_ingest
    return await run_malpedia_ingest(feed.url, token=token)


async def _crowdstrike(feed, token):
    from app.services.ingest.crowdstrike import run_crowdstrike_ingest
    return await run_crowdstrike_ingest(feed.url)


async def _wiz(feed, token):
    from app.services.ingest.stix_generic import run_stix_generic_ingest
    return await run_stix_generic_ingest(feed.url, source_name="wiz", token=token)


async def _apt_campaigns(feed, token):
    from app.services.ingest.apt_campaigns import run_apt_campaigns_ingest
    return await run_apt_campaigns_ingest(feed.url, token=token)


NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
MALPEDIA_HOST = "malpedia.caad.fkie.fraunhofer.de"
OTX_HOST = "otx.alienvault.com"
WIZ_HOST = "www.wiz.io"

FEED_TYPES: dict[str, FeedType] = {
    "misp_warninglists": FeedType("MISP warninglists", _warninglists, urls=(WARNINGLISTS,)),
    "cisa_kev": FeedType("CISA KEV", _cisa),
    "first_epss": FeedType("FIRST EPSS", _epss, urls=(EPSS,)),
    "osv": FeedType("OSV", _osv, urls=(OSV,)),
    "rss": FeedType("RSS", _rss),
    "urlhaus_iocs": FeedType("URLhaus IOCs", _urlhaus_csv, urls=(URLHAUS_EXPORT,), token="required"),
    "threatfox": FeedType("ThreatFox", _threatfox, urls=(THREATFOX,), token="required"),
    "urlhaus_api": FeedType("URLhaus API", _urlhaus_api, urls=(URLHAUS_URLS, URLHAUS_PAYLOADS), token="required"),
    "mitre_attack": FeedType("MITRE ATT&CK", _mitre),
    "nvd_cve": FeedType("NVD CVE", _nvd, urls=(NVD,), token="optional"),
    "abuseipdb": FeedType("AbuseIPDB", _abuseipdb, urls=(ABUSEIPDB,), token="required"),
    "alienvault_otx": FeedType("AlienVault OTX", _otx, hosts=(OTX_HOST,), token="required"),
    "shodan": FeedType("Shodan", _shodan, urls=(SHODAN,), token="required"),
    "malpedia": FeedType("Malpedia", _malpedia, hosts=(MALPEDIA_HOST,), token="optional"),
    "crowdstrike": FeedType("CrowdStrike", _crowdstrike, hosts=("www.crowdstrike.com",)),
    "wiz_stix": FeedType("Wiz STIX", _wiz, hosts=(WIZ_HOST,), token="optional"),
    "apt_campaigns": FeedType("APT Campaigns", _apt_campaigns, hosts=("github.com", "api.github.com"),
                              token="optional"),
}


def check_pinned(feed_type: str, url: str, *, has_token: bool = False) -> None:
    """Raise UnsafeURL if this feed type may not use this URL (or a token)."""
    kind = FEED_TYPES.get(feed_type)
    if kind is None:
        raise UnsafeURL(f"Unknown feed type: {feed_type}")
    if has_token and kind.token is None:
        raise UnsafeURL(f"{kind.label} feeds do not take an API token")
    if kind.token:
        assert kind.urls or kind.hosts, f"{feed_type} carries a token and must be pinned"
    if kind.urls and url not in kind.urls:
        raise UnsafeURL(f"{kind.label} feeds must use {' or '.join(kind.urls)}")
    if kind.hosts:
        parsed = httpx.URL(url)
        if parsed.scheme != "https" or parsed.host not in kind.hosts:
            raise UnsafeURL(f"{kind.label} feeds must use https://{' or https://'.join(kind.hosts)}")
