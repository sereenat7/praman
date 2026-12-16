# ADR 0002: Fingerprint passive targets from third-party captures

- **Status:** Accepted (Phase 3)
- **Applies to:** PRD T3.1, AC-1; CLAUDE.md hard never #1
- **Details:** [`../Discovery And Intelligence.md`](../Discovery%20And%20Intelligence.md)

## Context

T3.1 needs full-stack technology detection (headers, frameworks, JavaScript libraries) for every discovered asset. The locked stack names *offline* `wappalyzergo` and `retire.js`. Both need HTTP responses to analyse.

For `au.bank.in`, praman must not send HTTP requests itself: AC-1 says "zero outbound active HTTP/port-scan packets". A page fetch is exactly that kind of packet.

## Decision

1. **Passive scopes are fingerprinted from captures someone else already made:**
   - urlscan.io stored scans (headers, DOM, script bodies by hash);
   - the Wayback Machine raw `id_` captures (original headers via `x-archive-orig-*`).

   The archive client only connects to `https://urlscan.io` and `https://web.archive.org`, and never follows redirects. urlscan.io *submissions* stay forbidden.
2. **The lab scope (`labbank.local`) may be fetched by praman itself**, through a new policy tool, `http_fetch`:
   - Each URL is checked and audited by `PolicyGate.enforce_http_fetch`.
   - It's refused on passive-only scopes and whenever `PASSIVE_ONLY=true`.
   - The policy file fails to load if it allows `http_fetch` on `au.bank.in`.
3. **Captures carry their date and source.** Archived captures get a lower confidence (0.75) than live lab fetches (0.80), and lose another 0.15 after 180 days.
4. **Hosts with no capture are reported as "not fingerprinted"**, never guessed.

## Alternatives considered

| Option | Why not chosen |
|---|---|
| Fetch `au.bank.in` pages with a "polite" single GET | Still active traffic; breaks AC-1 and CLAUDE.md hard never #1 |
| Submit URLs to urlscan.io for fresh scans | Makes urlscan.io crawl the bank, which is active by proxy; the gate already forbids it |
| Use only passive dataset banners (InternetDB/Shodan) | Too coarse for T3.1 (no JavaScript libraries or frameworks), and often stale |
| Commercial fingerprint APIs (BuiltWith etc.) | Not in the locked stack; adds a vendor receiving the bank's asset list |

## Consequences

- **Coverage depends on archive coverage.** Hosts no one has scanned stay unfingerprinted until Mode B internal sources cover them (SBOM, osquery, Coroot).
- **Findings may lag the live site.** The capture date is shown with every finding, and older captures get lower confidence.
- **Lookups reveal the domain to the archives.** urlscan.io and the Wayback Machine learn which domain praman looks up. The same is true of every passive source, and it's documented as an outward action (`start_scan --confirm`).
