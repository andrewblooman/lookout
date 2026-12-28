"""Shared persistence for campaigns published with explicit STIX relationships."""
import re
import uuid

from sqlalchemy import select

from app.models import Campaign, EntityEvidence


class EntityIndex:
    """Resolve published names to local records, ignoring case and punctuation."""

    def __init__(self, db, model, records):
        self.db, self.model = db, model
        self.names, self.aliases = {}, {}
        # Prefer the MITRE record when several share a name.
        for record in sorted(records, key=lambda r: (r.source != "mitre_attack", str(r.id))):
            self.names.setdefault(self.key(record.name), record)
            for alias in record.aliases or []:
                self.aliases.setdefault(self.key(alias), set()).add(record)

    @staticmethod
    def key(name):
        return re.sub(r"[\W_]+", "", name).casefold()

    def resolve(self, name, source):
        key = self.key(name)
        if not key or key == "unknown":
            return None
        if key in self.names:
            return self.names[key]
        candidates = self.aliases.get(key, set())
        if len(candidates) == 1:
            return next(iter(candidates))
        record = self.model(id=uuid.uuid4(), name=name, aliases=[], source=source)
        self.db.add(record)
        self.names[key] = record
        return record


def merge_rows(primary, extra, key):
    """Append rows whose key is not already present."""
    seen = {row[key] for row in primary}
    return primary + [row for row in extra if row[key] not in seen]


def entity_link(entity, kind, stamp):
    return dict(id=str(entity.id), name=entity.name, kind=kind, date=stamp.isoformat() if stamp else None)


async def store_campaigns(db, source, records):
    """Upsert by the publisher's identifier so renamed campaigns keep their page."""
    existing = {
        evidence.external_id: (campaign, evidence)
        for campaign, evidence in await db.execute(
            select(Campaign, EntityEvidence)
            .join(EntityEvidence, EntityEvidence.entity_id == Campaign.id)
            .where(Campaign.source == source)
        )
    }
    await db.flush()
    for external_id, fields, details in records:
        campaign, evidence = existing.get(external_id, (None, None))
        if campaign is None:
            campaign = Campaign(id=uuid.uuid4(), source=source, status="unknown", target_sectors=[],
                                target_regions=[], affected_organizations=[])
            evidence = EntityEvidence(entity_id=campaign.id, kind="campaign", external_id=external_id)
            db.add_all([campaign, evidence])
        for name, value in fields.items():
            setattr(campaign, name, value)
        evidence.details = details
    await db.flush()
    return len(records)
