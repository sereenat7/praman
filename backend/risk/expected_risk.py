"""Probabilistic Expected Risk: ``R = 100 x P_threat x P_reach x (CVSS_BE / 10) x B_blast``.

Exact :class:`~decimal.Decimal` arithmetic throughout (Risk Scoring.md section 7).
Invalid inputs raise ``ValueError`` and are never clamped.
"""

from __future__ import annotations

from dataclasses import dataclass
from decimal import ROUND_CEILING, Context, Decimal, InvalidOperation

_CTX = Context(prec=60)
ZERO = Decimal(0)
ONE = Decimal(1)
HUNDRED = Decimal(100)
TEN = Decimal(10)


def probability(value: Decimal | str | int | float, name: str) -> Decimal:
    """Parse a probability, rejecting NaN, infinities and anything outside ``[0, 1]``."""
    try:
        number = value if isinstance(value, Decimal) else Decimal(str(value))
    except InvalidOperation as exc:
        raise ValueError(f"{name} is not a number: {value!r}") from exc
    if not number.is_finite() or not ZERO <= number <= ONE:
        raise ValueError(f"{name} must be within [0, 1], got {value!r}")
    return number


@dataclass(frozen=True)
class RiskFactors:
    p_threat: Decimal
    exposure: Decimal
    """``E(a)``."""
    ai_applicability: Decimal
    """``A(f)``; ``1`` when there is no verdict."""
    cvss_be: Decimal
    b_blast: Decimal
    vex_not_affected: bool = False
    """A human-accepted VEX ``not_affected`` sets ``P_reach`` to zero."""

    def validated(self) -> RiskFactors:
        probability(self.p_threat, "P_threat")
        probability(self.exposure, "E(a)")
        probability(self.ai_applicability, "A(f)")
        probability(self.b_blast, "B_blast")
        if not self.cvss_be.is_finite() or not ZERO <= self.cvss_be <= TEN:
            raise ValueError(f"CVSS_BE must be within [0, 10], got {self.cvss_be!r}")
        return self


def p_reach(factors: RiskFactors, *, with_ai: bool = True) -> Decimal:
    if factors.vex_not_affected:
        return ZERO
    applicability = factors.ai_applicability if with_ai else ONE
    return _CTX.multiply(factors.exposure, applicability)


def expected_risk(factors: RiskFactors, *, with_ai: bool = True) -> Decimal:
    """Raw ``R`` in ``[0, 100]``."""
    factors.validated()
    value = HUNDRED
    for term in (
        factors.p_threat,
        p_reach(factors, with_ai=with_ai),
        _CTX.divide(factors.cvss_be, TEN),
        factors.b_blast,
    ):
        value = _CTX.multiply(value, term)
    return value


def roundup_int(value: Decimal) -> int:
    """CVSS v3.1 Appendix A Roundup at integer precision: the smallest integer >= ``value``."""
    if not value.is_finite() or value < 0:
        raise ValueError(f"cannot round {value!r}")
    return int(value.to_integral_value(rounding=ROUND_CEILING))


def raw_display(value: Decimal) -> str:
    """The raw value shown beside the integer, e.g. ``25.000000``."""
    return format(value.quantize(Decimal("0.000001")), "f")
