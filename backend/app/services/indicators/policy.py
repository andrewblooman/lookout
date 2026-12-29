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
    # Investigated netblocks run by criminals or bulletproof hosters.
    "spamhaus_drop": SourcePolicy(default=85, cap=85),
    # Confirmed botnet controllers.
    "feodo_tracker": SourcePolicy(default=85, cap=85),
    "sslbl": SourcePolicy(default=80, cap=80),
    # Indicators lifted from published reports, often months old by the time they are listed.
    "circl_osint": SourcePolicy(default=50, cap=60),
    "botvrij": SourcePolicy(default=50, cap=60),
    # Phishing domains, checked active by the project.
    "phishing_database": SourcePolicy(default=60, cap=60),
    # Hosts seen attacking honeypots or sensors: scanners, brute-forcers, compromised machines.
    # Useful context for an alert, weak evidence of targeted activity.
    "et_compromised": SourcePolicy(default=45, cap=45),
    "dshield": SourcePolicy(default=40, cap=40),
    "cins_army": SourcePolicy(default=40, cap=40),
    "blocklist_de": SourcePolicy(default=40, cap=40),
}
UNKNOWN = SourcePolicy(default=30, cap=50)


def score(source: str, provided: int | None) -> int:
    policy = SOURCES.get(source, UNKNOWN)
    value = policy.default if provided is None else int(provided)
    return max(0, min(value, policy.cap))
