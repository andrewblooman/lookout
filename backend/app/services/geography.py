"""Country-level intelligence. No indicator leaves the local database or host."""
from collections import defaultdict
from datetime import datetime, timezone, timedelta
from functools import lru_cache
from ipaddress import ip_address
from pathlib import Path

import maxminddb
import pycountry
from sqlalchemy import select, func, or_, case

from app.models import Actor, Campaign, IOC
from app.services.lifecycle import observed, status

DATABASE = Path("/geoip/country.mmdb")
COUNTRIES = {"north korea": "KP", "south korea": "KR", "russia": "RU", "iran": "IR",
             "syria": "SY", "vietnam": "VN", "uk": "GB", "usa": "US", "taiwan": "TW"}


@lru_cache(maxsize=1024)
def country(value):
    key = (value or "").strip().lower()
    try:
        return pycountry.countries.lookup(COUNTRIES.get(key, key))
    except LookupError:
        return None


def address(value, kind):
    host = value.rsplit(":", 1)[0].strip("[]") if kind == "ip:port" else value
    try:
        ip = ip_address(host)
        return str(ip) if ip.is_global and not ip.is_multicast else None
    except ValueError:
        return None


async def heatmap(db, layer, days):
    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(days=days) if days else None
    groups = defaultdict(dict)
    missing = 0
    release = None
    if layer == "infrastructure":
        if not DATABASE.is_file():
            return {"points": [], "unmapped": 0, "error": "Install the local DB-IP country database"}
        query = select(IOC.id, IOC.value, IOC.type, observed, IOC.source).where(
            IOC.type.in_(["ip", "ip:port"]), status.in_(["active", "aging"]))
        if cutoff:
            query = query.where(observed.between(cutoff, now))
        with maxminddb.open_database(str(DATABASE)) as reader:
            release = datetime.fromtimestamp(reader.metadata().build_epoch, timezone.utc).date()
            seen = set()
            for uid, value, kind, stamp, source in await db.execute(query.order_by(observed.desc())):
                ip = address(value, kind)
                if ip and ip in seen:
                    continue
                seen.add(ip)
                code = ((reader.get(ip) or {}).get("country") or {}).get("iso_code") if ip else None
                location = country(code)
                if location:
                    groups[location.alpha_2][uid] = (ip, stamp, source)
                else:
                    missing += 1
    elif layer == "actors":
        # ATT&CK dates record edits to the page, not sightings of the actor.
        stamp = case((Actor.source.is_distinct_from("mitre_attack"),
                      func.coalesce(Actor.last_seen, Actor.first_seen)))
        query = select(Actor.id, Actor.name, Actor.origin_country, stamp, Actor.source)
        if cutoff:
            query = query.where(stamp.between(cutoff, now))
        for uid, name, origin, seen_at, source in await db.execute(query.order_by(stamp.desc().nullslast())):
            location = country(origin)
            if location:
                groups[location.alpha_2][uid] = (name, seen_at, source)
            else:
                missing += 1
    else:
        query = select(Campaign)
        if layer == "active":
            query = query.where(Campaign.status == "active")
        if cutoff:
            query = query.where(Campaign.start_date <= now, or_(
                Campaign.end_date >= cutoff,
                (Campaign.end_date.is_(None) & ((Campaign.status == "active") | (Campaign.start_date >= cutoff)))))
        for campaign in await db.scalars(query.order_by(Campaign.start_date.desc().nullslast())):
            codes = {c.alpha_2 for value in campaign.target_regions or [] if (c := country(value))}
            if not codes:
                missing += 1
            for code in codes:
                groups[code][campaign.id] = (campaign.name, campaign.start_date, campaign.source)
    points = []
    for code, records in groups.items():
        c = country(code)
        examples = [{"id": uid, "name": name, "date": stamp, "source": source}
                    for uid, (name, stamp, source) in list(records.items())[:20]]
        points.append(dict(country=code, numeric=int(c.numeric), label=c.name,
                           count=len(records), examples=examples))
    return {"points": sorted(points, key=lambda x: -x["count"]), "unmapped": missing,
            "as_of": now, "release": release}
