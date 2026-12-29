"""Public vulnerability context, kept independent of NVD and KEV updates."""
import asyncio
import csv
import gzip
import io
import logging
import re
from datetime import date, datetime, timedelta, timezone
from urllib.parse import quote

import httpx

from app.services.ingest.fetch import fetch, fetch_client
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert

from app.db.session import AsyncSessionLocal
from app.models.cve import CVE, CVEContext

logger = logging.getLogger(__name__)

EPSS = "https://epss.cyentia.com/epss_scores-current.csv.gz"
OSV = "https://api.osv.dev/v1/vulns"


def parse_scores(content, ids):
    with gzip.open(io.BytesIO(content), "rt") as stream:
        published = date.fromisoformat(stream.readline().split("score_date:")[1][:10])
        rows = []
        for row in csv.DictReader(stream):
            if row["cve"] not in ids:
                continue
            score, rank = float(row["epss"]), float(row["percentile"])
            if not (0 <= score <= 1 and 0 <= rank <= 1):
                raise ValueError("Invalid EPSS score")
            rows.append(dict(cve_id=row["cve"], epss=score, percentile=rank, score_date=published))
        if ids and not rows:
            raise ValueError("EPSS file contained no matching CVEs")
        return rows


async def run_epss(url):
    if url != EPSS:
        raise ValueError("Expected the FIRST EPSS bulk feed")
    async with fetch_client(timeout=90) as client:
        response = await fetch(client, EPSS, expect="gzip")
    async with AsyncSessionLocal() as db:
        ids = set(await db.scalars(select(CVE.cve_id)))
        rows = await asyncio.to_thread(parse_scores, response.content, ids)
        for offset in range(0, len(rows), 2000):
            stmt = insert(CVEContext).values(rows[offset:offset + 2000])
            await db.execute(stmt.on_conflict_do_update(
                index_elements=["cve_id"],
                set_={k: stmt.excluded[k] for k in ("epss", "percentile", "score_date")},
                where=CVEContext.score_date.is_(None) | (CVEContext.score_date < stmt.excluded.score_date),
            ))
        await db.commit()
    return len(rows)


def package_info(record):
    packages, terms = set(), set()
    for entry in record.get("affected", []):
        pkg = entry.get("package") or {}
        if name := pkg.get("name"):
            label = f"{pkg.get('ecosystem', 'Unknown')}:{name}"
            packages.add(label)
            terms.update([name.casefold(), label.casefold()])
    return sorted(packages), sorted(terms)


async def run_osv(url):
    if url != OSV:
        raise ValueError("Expected the public OSV vulnerability API")
    cutoff = datetime.now(timezone.utc) - timedelta(days=7)
    async with AsyncSessionLocal() as db:
        ids = list(await db.scalars(
            select(CVE.cve_id).outerjoin(CVEContext)
            .where(CVEContext.osv_checked.is_(None) | (CVEContext.osv_checked < cutoff))
            .order_by(CVEContext.osv_checked.asc().nullsfirst(), CVE.kev_status.desc(),
                      CVEContext.epss.desc().nullslast(), CVE.cve_id.desc()).limit(100)
        ))
    async with fetch_client(timeout=20) as client:
        failed = []
        for cve in ids:
            try:
                await lookup_osv(client, cve)
            except (httpx.HTTPError, ValueError) as exc:
                logger.warning("OSV lookup failed for %s: %r", cve, exc)
                failed.append(cve)
            await asyncio.sleep(0.1)
    if failed:
        # The other results are already committed. Surface the failures on the feed;
        # these CVEs stay unchecked and are retried on the next run.
        raise ValueError(f"OSV: {len(failed)} of {len(ids)} lookups failed: {', '.join(failed)}")
    return len(ids)


async def lookup_osv(client, cve):
    if not re.fullmatch(r"CVE-\d{4}-\d{4,}", cve):
        raise ValueError("Invalid CVE identifier")
    response = await fetch(client, f"{OSV}/{quote(cve)}", raise_for_status=False)
    record = {}
    if response.status_code != 404:
        response.raise_for_status()
        record = response.json()
        if record.get("id") != cve and cve not in record.get("aliases", []):
            raise ValueError("Unexpected OSV vulnerability ID")
    found = bool(record) and not record.get("withdrawn")
    if found:
        aliases = [a for a in record.get("aliases", []) if re.fullmatch(r"GHSA-\w{4}-\w{4}-\w{4}", a)]
        for alias in aliases[:3]:
            linked = await fetch(client, f"{OSV}/{alias}", raise_for_status=False)
            if linked.status_code == 404:
                continue
            linked.raise_for_status()
            advisory = linked.json()
            if (advisory.get("id") == alias and not advisory.get("withdrawn")
                    and cve in advisory.get("aliases", [])):
                record.setdefault("affected", []).extend(advisory.get("affected", []))
    packages, terms = package_info(record if found else {})
    fields = dict(osv_found=found, packages=packages, terms=terms,
                  osv_checked=datetime.now(timezone.utc))
    async with AsyncSessionLocal() as db:
        stmt = insert(CVEContext).values(cve_id=cve, **fields)
        await db.execute(stmt.on_conflict_do_update(index_elements=["cve_id"], set_=fields))
        await db.commit()
