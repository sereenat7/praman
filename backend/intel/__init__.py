"""L1/L2 intelligence: passive discovery, infrastructure mapping, shadow-asset
attribution, technology fingerprinting and API inventory (Phase 3).

Modules here are pure parsers and decision logic. Anything that touches the
network or runs a CLI is invoked from ``workers.activities_*`` so that every
external action passes the TARGET_POLICY gate first.
"""
