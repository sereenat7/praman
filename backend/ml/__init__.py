"""Phase 4 AI components: Private-VPC LLM client, CVE applicability judge and the
3-tier hybrid environment classifier (Snorkel -> GLiClass/SetFit -> LLM).

Every LLM call goes to ``LLM_BASE_URL`` inside the private VPC (CLAUDE.md hard
never #2); outputs are validated against JSON schemas before use.
"""
