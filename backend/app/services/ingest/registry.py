"""Every feed type the server knows how to fetch, in one reviewed place.

``urls`` pins a feed type to exact endpoints and ``hosts`` to a set of hosts. A type that
carries a provider token must be pinned, so editing a feed's URL can never send the token
somewhere else.

``licence`` records whether the provider's terms allow internal commercial use, checked by
reading them on the date given:

- ``cleared``: the terms allow it. The feed may be enabled by default.
- ``assumed``: no terms forbid it, but none clearly allow it either. The feed is off by default,
  an admin may enable it, and its indicators are tagged ``licence:assumed``.
- ``denied``: the terms forbid it without a paid agreement. The feed is never fetched, whatever
  its enabled switch says, and anything already stored from it is purged.

Change a status here, in a reviewed change, when the organisation's position changes (for
example after buying a commercial subscription). The UI's enable switch is operational only.
"""
from dataclasses import dataclass
from typing import Awaitable, Callable

import httpx

from app.services.ingest import blocklists as lists
from app.services.ingest.abuseipdb import URL as ABUSEIPDB
from app.services.ingest.context import EPSS, OSV
from app.services.ingest.shodan_feed import API_URL as SHODAN
from app.services.ingest.urlhaus_csv import EXPORT as URLHAUS_EXPORT
from app.services.ingest.urlhaus_api import PAYLOADS as URLHAUS_PAYLOADS, THREATFOX, URLS as URLHAUS_URLS
from app.services.indicators.warninglists import BASE as WARNINGLISTS
from app.services.net import UnsafeURL

CHECKED = "2026-12-29"


@dataclass(frozen=True)
class Licence:
    status: str  # "cleared", "assumed" or "denied"
    terms: str  # where the terms were read
    note: str  # what they say about internal commercial use
    checked: str = CHECKED


@dataclass(frozen=True)
class FeedType:
    label: str
    run: Callable[..., Awaitable]  # async (feed, token) -> dict
    licence: Licence
    urls: tuple[str, ...] = ()
    hosts: tuple[str, ...] = ()
    token: str | None = None  # None, "optional" or "required"
    # What the feed supplies, for store health: "indicators", "vulnerabilities" or "context".
    produces: str = "context"
    # Indicator source names this feed stores under (IOC.source), for purging and licence tags.
    sources: tuple[str, ...] = ()
    # The provider's own limit on how often to fetch. Feeds cannot poll faster.
    min_interval_hours: int = 1
    # Removes non-indicator data when the licence is denied: async (db) -> dict
    purge: Callable[..., Awaitable] | None = None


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


def _list(run, *args):
    async def handler(feed, token):
        return await run(feed.url, *args)
    return handler


async def _purge_crowdstrike(db):
    from app.services.ingest.crowdstrike import purge
    return await purge(db)


NVD = "https://services.nvd.nist.gov/rest/json/cves/2.0"
MALPEDIA_HOST = "malpedia.caad.fkie.fraunhofer.de"
OTX_HOST = "otx.alienvault.com"
WIZ_HOST = "www.wiz.io"

ABUSE_CH_COMMERCIAL = ("abuse.ch terms 4.1: use of URLhaus, ThreatFox and MalwareBazaar by companies with commercial "
                       "needs may require a paid Spamhaus subscription. Set to cleared once the organisation holds one.")
NEWS = ("Publisher RSS feed read for internal awareness; only headlines, links and short summaries are stored. "
        "The terms page could not be read without JavaScript.")

FEED_TYPES: dict[str, FeedType] = {
    "misp_warninglists": FeedType(
        "MISP warninglists", _warninglists, urls=(WARNINGLISTS,), produces="indicators", min_interval_hours=12,
        licence=Licence("cleared", "https://github.com/MISP/misp-warninglists#license",
                        "CC0 1.0 (public domain dedication).")),
    "cisa_kev": FeedType(
        "CISA KEV", _cisa, produces="vulnerabilities",
        licence=Licence("cleared", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
                        "US federal government work, public domain in the US (17 U.S.C. 105). Not re-read.")),
    "first_epss": FeedType(
        "FIRST EPSS", _epss, urls=(EPSS,), produces="vulnerabilities", min_interval_hours=24,
        licence=Licence("cleared", "https://www.first.org/epss/faq",
                        "'Is EPSS free to use? Yes.' Attribution requested in publications or products.")),
    "osv": FeedType(
        "OSV", _osv, urls=(OSV,), produces="vulnerabilities",
        licence=Licence("assumed", "https://google.github.io/osv.dev/faq/",
                        "Aggregates advisories under each source's own licence. No restriction on internal use found.")),
    "nvd_cve": FeedType(
        "NVD CVE", _nvd, urls=(NVD,), token="optional", produces="vulnerabilities",
        licence=Licence("cleared", "https://nvd.nist.gov/general/faq",
                        "US federal government work (NIST), public domain in the US. Not re-read.")),
    "mitre_attack": FeedType(
        "MITRE ATT&CK", _mitre, min_interval_hours=24,
        licence=Licence("cleared", "https://attack.mitre.org/resources/legal-and-branding/terms-of-use/",
                        "Royalty-free licence for research, development and commercial purposes; keep MITRE's notice.")),
    "rss": FeedType("RSS", _rss, licence=Licence("assumed", "(per publisher)", NEWS)),
    "malpedia": FeedType(
        "Malpedia", _malpedia, hosts=(MALPEDIA_HOST,), token="optional", min_interval_hours=24,
        licence=Licence("assumed", "https://malpedia.caad.fkie.fraunhofer.de/usage/tos",
                        "CC BY-NC-SA 3.0. Informal policy: 'do pretty much what you want' while keeping credit and "
                        "not profiting from it. Get written confirmation for internal commercial use.")),
    "crowdstrike": FeedType(
        "CrowdStrike", _crowdstrike, hosts=("www.crowdstrike.com",), purge=_purge_crowdstrike,
        licence=Licence("denied", "https://www.crowdstrike.com/en-us/legal/website-terms-of-use/",
                        "Website terms forbid downloading, storing or transmitting site content without "
                        "CrowdStrike's prior written consent. This connector scraped marketing pages.")),
    "wiz_stix": FeedType(
        "Wiz STIX", _wiz, hosts=(WIZ_HOST,), token="optional", produces="indicators", sources=("wiz",),
        licence=Licence("assumed", "https://legal.wiz.io/legal#terms-of-use",
                        "Published openly as a STIX feed. The terms page could not be read without JavaScript. "
                        "The bundle currently holds campaigns, actors and malware but no indicators.")),
    "apt_campaigns": FeedType(
        "APT Campaigns", _apt_campaigns, hosts=("github.com", "api.github.com"), token="optional",
        licence=Licence("assumed", "https://github.com/CyberMonitor/APT_CyberCriminal_Campagin_Collections",
                        "The repository states no licence. Only folder names (campaign name and date) are read.")),
    "alienvault_otx": FeedType(
        "AlienVault OTX", _otx, hosts=(OTX_HOST,), token="required", produces="indicators",
        sources=("alienvault_otx",),
        licence=Licence("assumed", "https://otx.alienvault.com/legal",
                        "Free community service. The terms page could not be read without JavaScript. "
                        "Only TLP:CLEAR/WHITE/GREEN pulses are read.")),
    "urlhaus_iocs": FeedType(
        "URLhaus IOCs", _urlhaus_csv, urls=(URLHAUS_EXPORT,), token="required", produces="indicators",
        sources=("urlhaus",), min_interval_hours=1,
        licence=Licence("denied", "https://abuse.ch/terms-of-use/", ABUSE_CH_COMMERCIAL)),
    "urlhaus_api": FeedType(
        "URLhaus API", _urlhaus_api, urls=(URLHAUS_URLS, URLHAUS_PAYLOADS), token="required", produces="indicators",
        sources=("urlhaus_api", "urlhaus_urls"),
        licence=Licence("denied", "https://abuse.ch/terms-of-use/", ABUSE_CH_COMMERCIAL)),
    "threatfox": FeedType(
        "ThreatFox", _threatfox, urls=(THREATFOX,), token="required", produces="indicators", sources=("threatfox",),
        licence=Licence("denied", "https://abuse.ch/terms-of-use/", ABUSE_CH_COMMERCIAL)),
    "abuseipdb": FeedType(
        "AbuseIPDB", _abuseipdb, urls=(ABUSEIPDB,), token="required", produces="indicators", sources=("AbuseIPDB",),
        min_interval_hours=24,
        licence=Licence("denied", "https://www.abuseipdb.com/legal",
                        "'You may not use Free plans for commercial purposes.' Commercial use needs a Basic or "
                        "higher paid plan.")),
    "shodan": FeedType(
        "Shodan", _shodan, urls=(SHODAN,), token="required", produces="indicators", sources=("shodan",),
        min_interval_hours=24,
        licence=Licence("denied", "https://account.shodan.io/billing",
                        "Commercial use is a feature of the paid API subscriptions (Freelancer and up), not of "
                        "the membership tier.")),
    # Freely usable lists.
    "spamhaus_drop": FeedType(
        "Spamhaus DROP", _list(lists.run_spamhaus_drop), urls=lists.SPAMHAUS_DROP, produces="indicators",
        sources=("spamhaus_drop",), min_interval_hours=24,
        licence=Licence("cleared", "https://www.spamhaus.org/drop/terms/",
                        "'Available at no cost, regardless of size or business type.' Credit Spamhaus in products; "
                        "do not use the Spamhaus name in marketing. Spamhaus asks for at most one fetch an hour; "
                        "Lookout fetches once a day.")),
    "feodo_tracker": FeedType(
        "Feodo Tracker", _list(lists.run_list, "feodo_tracker", lists.parse_feodo, "json", (lists.FEODO,)),
        urls=(lists.FEODO,), produces="indicators", sources=("feodo_tracker",),
        licence=Licence("cleared", "https://abuse.ch/terms-of-use/",
                        "abuse.ch terms 3.4: Feodo Tracker is CC0 for commercial and non-commercial use.")),
    "ssl_blacklist": FeedType(
        "abuse.ch SSLBL", _list(lists.run_list, "sslbl", lists.parse_sslbl, "csv", (lists.SSLBL,)),
        urls=(lists.SSLBL,), produces="indicators", sources=("sslbl",),
        licence=Licence("cleared", "https://abuse.ch/terms-of-use/",
                        "abuse.ch terms 3.4: SSL Blacklist is CC0 for commercial and non-commercial use.")),
    "circl_osint": FeedType(
        "CIRCL OSINT (MISP)", _list(lists.run_circl_osint), urls=(lists.CIRCL_OSINT,), produces="indicators",
        sources=("circl_osint",), min_interval_hours=6,
        licence=Licence("assumed", "https://www.circl.lu/doc/misp/feed-osint/",
                        "Public OSINT events marked TLP:WHITE. No licence statement published for the feed.")),
    "botvrij": FeedType(
        "botvrij.eu", _list(lists.run_botvrij), urls=(lists.BOTVRIJ,), produces="indicators", sources=("botvrij",),
        min_interval_hours=12,
        licence=Licence("assumed", "https://www.botvrij.eu/",
                        "'Freely available network IOCs' drawn from public reports. No licence stated.")),
    "et_compromised": FeedType(
        "ET compromised hosts", _list(lists.run_list, "et_compromised", lists.parse_plain("ip", "compromised_host"),
                                      "text", (lists.ET_COMPROMISED,)),
        urls=(lists.ET_COMPROMISED,), produces="indicators", sources=("et_compromised",), min_interval_hours=24,
        licence=Licence("assumed", "https://rules.emergingthreats.net/blockrules/",
                        "The list carries no licence. The ET Open rules built from it are BSD-licensed.")),
    "dshield": FeedType(
        "DShield block list", _list(lists.run_list, "dshield", lists.parse_dshield, "text", (lists.DSHIELD,)),
        urls=(lists.DSHIELD,), produces="indicators", sources=("dshield",), min_interval_hours=1,
        licence=Licence("assumed", "https://isc.sans.edu/api/",
                        "'It is ok to use this data for commercial purposes, for example to protect your own "
                        "company's network', but do not resell. The formal licence is CC BY-NC-SA 4.0.")),
    "cins_army": FeedType(
        "CINS Army", _list(lists.run_list, "cins_army", lists.parse_plain("ip", "attacker"), "text", (lists.CINS,)),
        urls=(lists.CINS,), produces="indicators", sources=("cins_army",), min_interval_hours=6,
        licence=Licence("assumed", "https://cinsscore.com/",
                        "Published for the InfoSec community. No terms of use found.")),
    "blocklist_de": FeedType(
        "blocklist.de", _list(lists.run_list, "blocklist_de", lists.parse_plain("ip", "attacker"), "text",
                              (lists.BLOCKLIST_DE,)),
        urls=(lists.BLOCKLIST_DE,), produces="indicators", sources=("blocklist_de",), min_interval_hours=1,
        licence=Licence("assumed", "https://www.blocklist.de/en/index.html",
                        "'A free and voluntary service.' No licence or terms of use stated.")),
    "phishing_database": FeedType(
        "Phishing.Database", _list(lists.run_list, "phishing_database", lists.parse_plain("domain", "phishing"),
                                   "text", (lists.PHISHING_DATABASE,)),
        urls=(lists.PHISHING_DATABASE,), produces="indicators", sources=("phishing_database",),
        min_interval_hours=24,
        licence=Licence("cleared", "https://github.com/Phishing-Database/Phishing.Database/blob/master/LICENSE",
                        "MIT licence. Downloads are rate limited to about 6 a minute.")),
}

# Indicator source name -> licence status, for tagging and lookup results.
SOURCE_LICENCE = {source: kind.licence.status for kind in FEED_TYPES.values() for source in kind.sources}


def licence_of(feed_type: str) -> str:
    kind = FEED_TYPES.get(feed_type)
    return kind.licence.status if kind else "denied"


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
