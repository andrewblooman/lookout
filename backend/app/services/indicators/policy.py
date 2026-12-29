"""How far each provider's indicators are trusted, in one reviewed place.

``default`` applies when the provider gives no score of its own. ``cap`` bounds any
score the provider does give. Rationale is recorded beside each entry.
"""
from dataclasses import dataclass


@dataclass(frozen=True)
class SourcePolicy:
    default: int
    cap: int


SOURCES: dict[str, SourcePolicy] = {
    # abuse.ch: curated, every entry reviewed or sandbox-confirmed.
    "urlhaus": SourcePolicy(default=70, cap=80),
    "urlhaus_urls": SourcePolicy(default=75, cap=85),
    "urlhaus_api": SourcePolicy(default=75, cap=85),
    # ThreatFox gives a per-indicator confidence_level. Community submissions, so capped below URLhaus.
    "threatfox": SourcePolicy(default=50, cap=80),
    # OTX pulses are written by anyone with an account. Context, not a verdict.
    "alienvault_otx": SourcePolicy(default=30, cap=40),
    # AbuseIPDB scores count reports. Many listed hosts are scanners or brute-forcers, not C2.
    "AbuseIPDB": SourcePolicy(default=60, cap=70),
    # Shodan tags are fingerprints of exposed services.
    "shodan": SourcePolicy(default=50, cap=60),
    # Vendor-published STIX indicators.
    "wiz": SourcePolicy(default=75, cap=75),
}
UNKNOWN = SourcePolicy(default=30, cap=50)


def score(source: str, provided: int | None) -> int:
    policy = SOURCES.get(source, UNKNOWN)
    value = policy.default if provided is None else int(provided)
    return max(0, min(value, policy.cap))
