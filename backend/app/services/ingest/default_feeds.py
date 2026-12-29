"""Default feed configuration. All intelligence comes from the feeds.

A new install enables only the feeds whose licence is ``cleared`` in the registry. Feeds whose
licence is ``assumed`` are added switched off: an admin enables them after their own review.
Denied feed types are not offered at all. Existing installs get any new defaults added switched
off, so nothing starts fetching without someone deciding it should.
"""
import logging

from sqlalchemy import func, select, update

from app.db.session import AsyncSessionLocal
from app.models import Feed
from app.services.ingest import blocklists as lists
from app.services.ingest.context import EPSS, OSV
from app.services.ingest.registry import FEED_TYPES
from app.services.indicators.warninglists import BASE as WARNINGLISTS

logger = logging.getLogger(__name__)

# Defaults whose address changed.
_UPGRADED = {
    "http://cybercrime-tracker.net/rss.xml": "https://cybercrime-tracker.net/rss.xml",
    # URLhaus exports moved behind an Auth-Key on 21 October 2026.
    "https://urlhaus.abuse.ch/downloads/csv_recent/": "https://urlhaus-api.abuse.ch/v2/files/exports/recent.csv",
    # The SSLBL IP list is deprecated. The certificate list is current.
    "https://sslbl.abuse.ch/blacklist/sslipblacklist.csv": lists.SSLBL,
}

# (name, feed type, url, poll interval hours)
DEFAULTS = [
    ("MISP Warninglists", "misp_warninglists", WARNINGLISTS, 24),
    # Vulnerabilities
    ("CISA Known Exploited Vulnerabilities", "cisa_kev",
     "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", 24),
    ("NVD CVE (Recent)", "nvd_cve", "https://services.nvd.nist.gov/rest/json/cves/2.0", 24),
    ("FIRST EPSS", "first_epss", EPSS, 24),
    ("OSV", "osv", OSV, 6),
    # Indicators
    ("Spamhaus DROP (IPv4)", "spamhaus_drop", lists.SPAMHAUS_DROP[0], 24),
    ("Spamhaus DROP (IPv6)", "spamhaus_drop", lists.SPAMHAUS_DROP[1], 24),
    ("Feodo Tracker", "feodo_tracker", lists.FEODO, 6),
    ("Abuse.ch SSL Blacklist", "ssl_blacklist", lists.SSLBL, 6),
    ("Phishing.Database (active domains)", "phishing_database", lists.PHISHING_DATABASE, 24),
    ("CIRCL OSINT (MISP)", "circl_osint", lists.CIRCL_OSINT, 12),
    ("botvrij.eu", "botvrij", lists.BOTVRIJ, 24),
    ("ET compromised hosts", "et_compromised", lists.ET_COMPROMISED, 24),
    ("DShield block list", "dshield", lists.DSHIELD, 6),
    ("CINS Army", "cins_army", lists.CINS, 12),
    ("blocklist.de", "blocklist_de", lists.BLOCKLIST_DE, 12),
    ("AlienVault OTX", "alienvault_otx", "https://otx.alienvault.com/api/v1/pulses/subscribed", 6),
    ("Wiz Cloud Threat Landscape (STIX)", "wiz_stix", "https://www.wiz.io/api/feed/cloud-threat-landscape/stix.json", 24),
    # Actors and campaigns
    ("MITRE ATT&CK Enterprise", "mitre_attack",
     "https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json", 168),
    ("Malpedia", "malpedia", "https://malpedia.caad.fkie.fraunhofer.de/api/get/actors", 168),
    ("APT Campaign Collection", "apt_campaigns", "https://github.com/CyberMonitor/APT_CyberCriminal_Campagin_Collections", 168),
    # News
    ("Krebs on Security", "rss", "https://krebsonsecurity.com/feed/", 6),
    ("The Hacker News", "rss", "https://feeds.feedburner.com/TheHackersNews", 6),
    ("Bleeping Computer", "rss", "https://www.bleepingcomputer.com/feed/", 6),
    ("Cybercrime Tracker", "rss", "https://cybercrime-tracker.net/rss.xml", 6),
    ("Wiz Cloud Threat Landscape", "rss", "https://www.wiz.io/api/feed/cloud-threat-landscape/rss.xml", 6),
]
assert all(FEED_TYPES[kind].licence.status != "denied" for _, kind, _, _ in DEFAULTS)


async def ensure_default_feeds() -> None:
    async with AsyncSessionLocal() as db:
        new_install = not await db.scalar(select(func.count()).select_from(Feed))
        for old, new in _UPGRADED.items():
            await db.execute(update(Feed).where(Feed.url == old).values(url=new))
        existing = {(f.feed_type, f.url) for f in await db.scalars(select(Feed))}
        added = []
        for name, kind, url, hours in DEFAULTS:
            if (kind, url) in existing:
                continue
            cleared = FEED_TYPES[kind].licence.status == "cleared"
            # Indicator feeds store nothing without the warninglists, so that feed is always on.
            enabled = kind == "misp_warninglists" or (new_install and cleared)
            db.add(Feed(name=name, feed_type=kind, url=url, enabled=enabled, poll_interval_hours=hours))
            added.append(f"{name} ({'on' if enabled else 'off'})")
        await db.commit()
    if added:
        logger.info("Added %d default feeds: %s", len(added), ", ".join(added))
