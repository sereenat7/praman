"""CVSS-BE (Base + Environmental) and the SSVC decision points derived from a vector.

``cvss`` (the open-source reference implementation of the FIRST formulas) does the
arithmetic for v4.0 and v3.x; every result is converted to :class:`~decimal.Decimal`
through its string form so nothing downstream touches binary floats.
Missing or invalid inputs fall back to the worst case and say so in ``flags``
(Risk Scoring.md section 2).
"""

from __future__ import annotations

from dataclasses import dataclass
from decimal import Decimal

from cvss import CVSS3, CVSS4
from cvss.exceptions import CVSSError

from risk.types import Automatable, TechnicalImpact

WORST = Decimal("10.0")
_REQ = {"H", "M", "L"}


@dataclass(frozen=True)
class CvssBe:
    score: Decimal
    version: str | None
    flags: tuple[str, ...]


def _metrics(vector: str) -> tuple[str, dict[str, str]]:
    parts = vector.strip().split("/")
    if not parts or not parts[0].startswith("CVSS:"):
        raise ValueError(f"not a CVSS v3/v4 vector: {vector!r}")
    version = parts[0].split(":", 1)[1]
    metrics: dict[str, str] = {}
    for part in parts[1:]:
        name, _, value = part.partition(":")
        if not name or not value:
            raise ValueError(f"malformed CVSS metric {part!r}")
        metrics[name] = value
    return version, metrics


def _with_requirements(vector: str, requirements: dict[str, str]) -> str:
    """Append the BIA's CR/IR/AR to a base vector, replacing any already present."""
    kept = [p for p in vector.split("/") if p.split(":", 1)[0] not in {"CR", "IR", "AR"}]
    kept += [f"{name}:{requirements[name]}" for name in ("CR", "IR", "AR")]
    return "/".join(kept)


def cvss_be(
    vector: str | None,
    base_score: Decimal | None,
    requirements: dict[str, str] | None,
) -> CvssBe:
    """The CVSS-BE number for one finding on one asset.

    ``requirements`` holds the asset's BIA Security Requirements as ``CR``/``IR``/``AR``
    letters ``H``/``M``/``L``; ``None`` means the BIA gave none.
    """
    if vector:
        try:
            version, _ = _metrics(vector)
        except ValueError:
            vector = None
        else:
            flag: tuple[str, ...]
            if requirements is None or not set(requirements.values()) <= _REQ:
                flag = ("cvss_env_missing",)
                use_env = False
            else:
                flag = ()
                use_env = True
            try:
                if version == "4.0":
                    text = (
                        _with_requirements(vector, requirements)
                        if use_env and requirements
                        else vector
                    )
                    score = CVSS4(text).base_score
                    return CvssBe(Decimal(str(score)), "4.0", flag)
                if version in {"3.0", "3.1"}:
                    text = (
                        _with_requirements(vector, requirements)
                        if use_env and requirements
                        else vector
                    )
                    parsed = CVSS3(text)
                    score = parsed.environmental_score if use_env else parsed.base_score
                    return CvssBe(Decimal(str(score)), version, (*flag, "cvss_v3_fallback"))
            except CVSSError:
                vector = None
    if base_score is not None:
        return CvssBe(Decimal(base_score), None, ("cvss_env_missing",))
    return CvssBe(WORST, None, ("cvss_missing",))


def decision_points(vector: str | None) -> tuple[Automatable, TechnicalImpact, tuple[str, ...]]:
    """SSVC Automatable and Technical Impact from a vector (Risk Scoring.md section 3.1).

    No usable vector gives the worst case (``Yes`` / ``Total``) and a flag.
    """
    if not vector:
        return Automatable.YES, TechnicalImpact.TOTAL, ("ssvc_cvss_missing",)
    try:
        version, metrics = _metrics(vector)
    except ValueError:
        return Automatable.YES, TechnicalImpact.TOTAL, ("ssvc_cvss_missing",)

    au = metrics.get("AU")
    if version == "4.0" and au in {"Y", "N"}:
        automatable = Automatable.YES if au == "Y" else Automatable.NO
    else:
        steps = (
            metrics.get("AV") == "N",
            metrics.get("AC") == "L",
            metrics.get("PR") == "N",
            metrics.get("UI") == "N",
        )
        automatable = Automatable.YES if all(steps) else Automatable.NO

    if version == "4.0":
        total = all(metrics.get(name) == "H" for name in ("VC", "VI", "VA"))
    else:
        total = all(metrics.get(name) == "H" for name in ("C", "I", "A"))
    return automatable, TechnicalImpact.TOTAL if total else TechnicalImpact.PARTIAL, ()
