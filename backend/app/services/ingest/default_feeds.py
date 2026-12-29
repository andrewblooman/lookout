"""Default feed configuration for new installs. All intelligence comes from the feeds."""
import logging

from sqlalchemy import func, select, update

from app.db.session import AsyncSessionLocal
from app.models import Feed
from app.services.ingest.context import EPSS, OSV
from app.services.indicators.warninglists import BASE as WARNINGLISTS

logger = logging.getLogger(__name__)


# Defaults that used to be fetched over plain http. Feeds are https only now.
# Defaults whose address changed. URLhaus exports moved behind an Auth-Key on 21 October 2026.
_UPGRADED = {
    "http://cybercrime-tracker.net/rss.xml": "https://cybercrime-tracker.net/rss.xml",
    "https://urlhaus.abuse.ch/downloads/csv_recent/": "https://urlhaus-api.abuse.ch/v2/files/exports/recent.csv",
}


def _warninglists_feed() -> Feed:
    # Indicator feeds store nothing until these lists are loaded, so the feed always exists.
    return Feed(name="MISP Warninglists", feed_type="misp_warninglists", url=WARNINGLISTS,
                enabled=True, poll_interval_hours=24)


async def ensure_default_feeds() -> None:
    async with AsyncSessionLocal() as db:
        if not await db.scalar(select(func.count()).select_from(Feed).where(Feed.feed_type == "misp_warninglists")):
            db.add(_warninglists_feed())
            await db.flush()
        if await db.scalar(select(func.count()).select_from(Feed).where(Feed.feed_type != "misp_warninglists")):
            for old, new in _UPGRADED.items():
                await db.execute(update(Feed).where(Feed.url == old).values(url=new))
            await db.commit()
            return
        feeds = [
            Feed(name="FIRST EPSS", feed_type="first_epss", url=EPSS),
            Feed(name="OSV", feed_type="osv", url=OSV),
            # --- Already-implemented types ---
            Feed(
                name="CISA Known Exploited Vulnerabilities",
                feed_type="cisa_kev",
                url="https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
                enabled=True,
                poll_interval_hours=24,
            ),
            Feed(
                name="Krebs on Security",
                feed_type="rss",
                url="https://krebsonsecurity.com/feed/",
                enabled=True,
                poll_interval_hours=6,
            ),
            Feed(
                name="The Hacker News",
                feed_type="rss",
                url="https://feeds.feedburner.com/TheHackersNews",
                enabled=True,
                poll_interval_hours=6,
            ),
            Feed(
                name="Bleeping Computer",
                feed_type="rss",
                url="https://www.bleepingcomputer.com/feed/",
                enabled=True,
                poll_interval_hours=6,
            ),
            # --- New RSS feeds ---
            Feed(
                name="Cybercrime Tracker",
                feed_type="rss",
                url="https://cybercrime-tracker.net/rss.xml",
                enabled=True,
                poll_interval_hours=6,
            ),
            Feed(
                name="Wiz Cloud Threat Landscape",
                feed_type="rss",
                url="https://www.wiz.io/api/feed/cloud-threat-landscape/rss.xml",
                enabled=True,
                poll_interval_hours=6,
            ),
            Feed(
                name="Wiz Cloud Threat Landscape (STIX)",
                feed_type="wiz_stix",
                url="https://www.wiz.io/api/feed/cloud-threat-landscape/stix.json",
                enabled=True,
                poll_interval_hours=24,
            ),
            # --- IOC feeds ---
            Feed(
                # Needs a free abuse.ch Auth-Key (https://auth.abuse.ch/).
                name="Abuse.ch URLhaus IOCs",
                feed_type="urlhaus_iocs",
                url="https://urlhaus-api.abuse.ch/v2/files/exports/recent.csv",
                enabled=False,
                poll_interval_hours=6,
            ),
            Feed(
                name="URLHaus Recent Payloads",
                feed_type="urlhaus_api",
                url="https://urlhaus-api.abuse.ch/v1/payloads/recent/",
                enabled=True,
                poll_interval_hours=6,
            ),
            # --- Actor/CVE enrichment ---
            Feed(
                name="MITRE ATT&CK Enterprise",
                feed_type="mitre_attack",
                url="https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json",
                enabled=True,
                poll_interval_hours=168,
            ),
            Feed(
                name="NVD CVE (Recent)",
                feed_type="nvd_cve",
                url="https://services.nvd.nist.gov/rest/json/cves/2.0",
                enabled=True,
                poll_interval_hours=24,
            ),
            # --- Key-required feeds (disabled until key is added via UI) ---
            Feed(
                name="AlienVault OTX",
                feed_type="alienvault_otx",
                url="https://otx.alienvault.com/api/v1/pulses/subscribed",
                enabled=False,
                poll_interval_hours=6,
            ),
            Feed(
                name="Shodan",
                feed_type="shodan",
                url="https://api.shodan.io/shodan/host/search",
                enabled=False,
                poll_interval_hours=24,
            ),
            Feed(
                name="Malpedia",
                feed_type="malpedia",
                url="https://malpedia.caad.fkie.fraunhofer.de/api/get/actors",
                enabled=True,
                poll_interval_hours=168,
            ),
            Feed(
                name="CrowdStrike Adversaries",
                feed_type="crowdstrike",
                url="https://www.crowdstrike.com/en-us/adversaries/",
                enabled=True,
                poll_interval_hours=168,
            ),
            # --- Deprecated / future feeds (disabled) ---
            Feed(
                name="Abuse.ch SSL Blacklist",
                feed_type="ssl_blacklist",
                url="https://sslbl.abuse.ch/blacklist/sslipblacklist.csv",
                enabled=False,
                poll_interval_hours=24,
            ),
            Feed(
                name="DISARM Framework",
                feed_type="disarm",
                url="https://raw.githubusercontent.com/DISARMFoundation/DISARMframeworks/main/generated_files/DISARM_STIX/DISARM.json",
                enabled=False,
                poll_interval_hours=168,
            ),
            Feed(
                name="APT Campaign Collection",
                feed_type="apt_campaigns",
                url="https://github.com/CyberMonitor/APT_CyberCriminal_Campagin_Collections",
                enabled=False,
                poll_interval_hours=168,
            ),
        ]
        db.add_all(feeds)
        await db.commit()
        logger.info("Added %d default feeds", len(feeds))
