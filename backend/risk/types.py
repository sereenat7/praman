"""Shared enums for the risk engine."""

from __future__ import annotations

from enum import StrEnum


class Exploitation(StrEnum):
    NONE = "None"
    PUBLIC_POC = "Public PoC"
    ACTIVE = "Active"


class Automatable(StrEnum):
    NO = "No"
    YES = "Yes"


class TechnicalImpact(StrEnum):
    PARTIAL = "Partial"
    TOTAL = "Total"


class MissionWellBeing(StrEnum):
    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"


class Tier(StrEnum):
    """CISA SSVC outcomes, most urgent first."""

    ACT = "Act"
    ATTEND = "Attend"
    TRACK_STAR = "Track*"
    TRACK = "Track"


TIER_RANK: dict[Tier, int] = {
    Tier.ACT: 0,
    Tier.ATTEND: 1,
    Tier.TRACK_STAR: 2,
    Tier.TRACK: 3,
}


class Status(StrEnum):
    """What the UI shows instead of a tier once a human has closed a finding."""

    OPEN = "Open"
    SUPPRESSED = "Suppressed"
    RESOLVED = "Resolved"
