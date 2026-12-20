"""Phase 6 risk engine: CISA SSVC tier + Probabilistic Expected Risk (docs/Risk Scoring.md v0.3).

Everything here is pure (no I/O) and uses :class:`decimal.Decimal`, never binary floats,
for every score. Loading rules, reading the graph and persisting records live elsewhere.
"""
