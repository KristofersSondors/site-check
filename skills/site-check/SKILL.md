---
name: site-check
description: Audit any live website across 10 technical pillars (SSL/TLS, HTTP security headers, DNS & email deliverability SPF/DKIM/DMARC/CAA, performance & caching, broken links & assets, social cards & brand icons, technical SEO, cookies & exposed file leaks, accessibility, and developer/ops signals), compare two sites side by side, generate drop-in header/DNS fixes, and export print-ready HTML/PDF client reports. Use when auditing a website before launch, checking security headers, debugging email SPF/DMARC deliverability, finding broken links, or comparing two sites.
---

# site-check: 10-Pillar Live Website Security, DNS, Performance & Launch Auditor

Use this skill to run a deep, zero-dependency live audit of any website across 10 pillars (100 points, 55+ checks), compare competitors, generate drop-in fixes, and export client-ready HTML/PDF reports.

## Scripts

- **Live Auditor:** `scripts/audit.mjs` (Node.js 18+, zero npm dependencies)
- **Fix Generator:** `scripts/fix.mjs` (generates Cloudflare `_headers`, Nginx, Vercel, Next.js configs + SPF/DMARC/CAA + `security.txt`)

## Commands

```bash
# Single-site 10-pillar audit
node scripts/audit.mjs https://example.com

# Side-by-side comparison
node scripts/audit.mjs https://site-a.com --compare https://site-b.com

# Export print-ready executive HTML/PDF report (works for single URL or --compare)
node scripts/audit.mjs https://example.com --report site-report.html

# Machine-readable JSON output
node scripts/audit.mjs https://example.com --json

# Generate drop-in security headers, DNS records & security.txt
node scripts/fix.mjs example.com --platform cloudflare --email security@example.com
```

## Mandatory Reporting Rules

Whenever you run a `site-check` audit for a user:

1. **Always give a full structured report in chat by default**, including:
   - Overall score (`X/100`, grade), TTFB, HTML size, TLS protocol, and certificate days remaining.
   - All **10 pillars** in a clean Markdown table (`Pillar`, `Score`, `Status`).
   - **Exact missing-point breakdown** for every single pillar that is not at 100% (`[-X pts]` + exact cause + exact fix to reach full marks). Never summarize a non-perfect pillar as "needs improvement" without listing every missing point.
   - Top prioritized quick wins ranked by impact.
2. **HTML / PDF Export:** When the user asks for a PDF, client report, or shareable file, run `audit.mjs` with `--report <path.html>` and provide a clickable link so they can open it and click **Print / Save as PDF**.
3. **Auto-fix offer:** Offer to run `scripts/fix.mjs` (or directly patch their local repo's `_headers`, `next.config`, `index.html`, or `/.well-known/security.txt`) when issues are found.

## Reference Guides

- [security-headers.md](references/security-headers.md): Recommended CSP, HSTS, COOP/CORP, and headers to strip.
- [dns-email-auth.md](references/dns-email-auth.md): SPF, DKIM, DMARC, and CAA setup without breaking email.
- [launch-checklist.md](references/launch-checklist.md): Pre-launch manual sanity checklist.
