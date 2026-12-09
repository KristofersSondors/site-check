# site-check

A 10-pillar, zero-dependency live website security, TLS, DNS/email deliverability, performance, broken links, accessibility, and launch-readiness auditor built as an **Agent Skill** (Antigravity, Claude Code, Cursor, Codex) and standalone **Node.js 18+ CLI**.

The operational companion to [geo-check](https://github.com/KristofersSondors/geo-check):
- `geo-check` checks whether ChatGPT, Perplexity, Claude, and Gemini can find and cite your site.
- `site-check` checks whether your site is secure, fast, email-deliverable, accessible, and launch-ready.

## 10 Audit Pillars (100 Points, 55+ Live Checks)

| # | Pillar | Weight | What It Checks |
|---|---|---|---|
| 1 | **SSL / TLS & Transport** | 12 | Live `tls.connect` cert validity, expiry countdown, TLSv1.3, HTTP -> HTTPS 301/308, `www`/apex consistency, mixed content |
| 2 | **HTTP Security Headers** | 15 | HSTS, CSP (flags `unsafe-inline`/`unsafe-eval`), `nosniff`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, COOP/CORP, version leakage |
| 3 | **DNS & Email Deliverability** | 12 | `A`, `AAAA` (IPv6), `NS` redundancy, `MX`, `SPF`, `DMARC` policy, `CAA`, common `DKIM` selector probes |
| 4 | **Performance & Payload** | 12 | TTFB, Brotli/gzip compression, HTML weight, `Cache-Control`/`ETag`, render-blocking `<head>` scripts, lazy images |
| 5 | **Broken Links & Assets** | 12 | Live internal link crawl, image/JS/CSS asset verification, external dead-link check, real HTTP 404 vs soft-404 |
| 6 | **Social Cards & Icons** | 8 | Open Graph tags, live `og:image` fetch & MIME/size check, Twitter card, live favicon check, `apple-touch-icon`/`manifest`/`theme-color` |
| 7 | **Technical SEO Basics** | 8 | `<title>` & `<meta name="description">` length, canonical, viewport, `html[lang]`, single `<h1>`, `noindex` check, `robots.txt` + `sitemap.xml` |
| 8 | **Cookies, Privacy & Leaks** | 8 | `Set-Cookie` (`Secure`/`SameSite`), sensitive file leak probe (`/.env`, `/.git/HEAD`, backups, `phpinfo.php`), `/.well-known/security.txt` |
| 9 | **Accessibility (a11y)** | 8 | Missing `alt` attributes, unlabeled icon-only buttons/links, `<main>` landmark, heading hierarchy, zoom lock check |
| 10 | **Developer & Ops Signals** | 5 | CDN/edge & HTTP/3 (`Alt-Svc`), wildcard+credentials CORS bug, UTF-8 declaration, public `.js.map` source map exposure |

## Quick Start

Requires Node.js 18+ (zero `npm install` needed).

```bash
# Audit any live site
node skills/site-check/scripts/audit.mjs https://example.com

# Compare two sites side by side
node skills/site-check/scripts/audit.mjs https://site-a.com --compare https://site-b.com

# Generate a print-ready HTML/PDF executive report
node skills/site-check/scripts/audit.mjs https://example.com --report site-report.html

# Output raw JSON for CI/CD
node skills/site-check/scripts/audit.mjs https://example.com --json

# Generate drop-in Cloudflare/Nginx/Vercel/Next.js headers, DNS records & security.txt
node skills/site-check/scripts/fix.mjs example.com --platform cloudflare --email security@example.com
```

## Install as an Agent Skill

Copy `skills/site-check` into your agent's global skills directory:
- **Antigravity:** `~/.gemini/config/skills/site-check/`
- **Claude Code:** `~/.claude/skills/site-check/`
- **Cursor:** `~/.cursor/skills/site-check/`

Then invoke `/site-check https://yourdomain.com` directly in chat.

## License

MIT
