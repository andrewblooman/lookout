"""The gate every indicator passes before it is stored."""
from collections import Counter
from contextvars import ContextVar
from dataclasses import dataclass, field

from app.services.indicators import policy
from app.services.indicators.normalise import Invalid, normalise
from app.services.indicators.warninglists import SHARED_INFRA_CAP, Lists

CONTEXT_FIELDS = ("threat_type", "families", "actors", "campaigns")


@dataclass
class RunStats:
    received: int = 0
    accepted: int = 0
    shared_infra: int = 0
    dropped: Counter = field(default_factory=Counter)

    def as_dict(self) -> dict:
        return {"received": self.received, "accepted": self.accepted, "shared_infra": self.shared_infra,
                "dropped": dict(sorted(self.dropped.items()))}


# Set for the duration of a feed run so every store in that run adds to one record.
current_stats: ContextVar[RunStats | None] = ContextVar("current_stats", default=None)


def _strings(values) -> list[str]:
    if isinstance(values, str):
        values = [values]
    return list(dict.fromkeys(v.strip() for v in values or [] if isinstance(v, str) and v.strip()))[:20]


def qualify(rows: list[dict], lists: Lists, stats: RunStats | None = None) -> list[dict]:
    """Canonicalise, filter and score provider rows. Returns the rows to store."""
    from app.services.ingest.registry import SOURCE_LICENCE as licences

    stats = stats if stats is not None else RunStats()
    kept = []
    for row in rows:
        stats.received += 1
        try:
            kind, value = normalise(row.get("type"), row.get("value"))
        except Invalid as exc:
            stats.dropped[exc.reason] += 1
            continue
        suppressed, shared = lists.check(kind, value)
        if suppressed:
            stats.dropped[f"warninglist:{suppressed}"] += 1
            continue
        tags = _strings(row.get("tags"))[:10]
        if licences.get(row["source"]) == "assumed":
            tags.append("licence:assumed")
        confidence = policy.score(row["source"], row.get("confidence"))
        if shared:
            tags.append(f"shared-infra:{shared}")
            confidence = min(confidence, SHARED_INFRA_CAP)
            stats.shared_infra += 1
        out = dict(row, type=kind, value=value, tags=tags, confidence=confidence)
        out["threat_type"] = (_strings(row.get("threat_type")) or [None])[0]
        for name in ("families", "actors", "campaigns"):
            out[name] = _strings(row.get(name))
        kept.append(out)
        stats.accepted += 1
    return kept
