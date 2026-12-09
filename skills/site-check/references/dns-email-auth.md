# DNS & Email Authentication Reference

Why domain emails land in spam and how to lock down DNS for security and deliverability.

## 1. SPF (Sender Policy Framework)
Published as a `TXT` record on the apex domain (`@`).
- **Rule:** Never publish more than ONE `v=spf1` TXT record. Multiple SPF records invalidate SPF completely.
- **Example (Google Workspace):** `v=spf1 include:_spf.google.com ~all`
- **Example (Cloudflare Email Routing + Resend):** `v=spf1 include:_spf.mx.cloudflare.net include:amazonses.com ~all`
- **No-email domain (parking/static site):** `v=spf1 -all` (blocks spoofing)
- **Avoid:** `+all` (allows anyone on the internet to spoof your domain).

## 2. DKIM (DomainKeys Identified Mail)
Published as a `TXT` or `CNAME` record at `<selector>._domainkey.<domain>`.
- Cryptographically signs outgoing emails so receivers verify the message was not altered in transit.
- Common selectors: `google` (Google Workspace), `selector1`/`selector2` (Microsoft 365), `k1` (Mailchimp), `resend` (Resend), `cf2024-1` (Cloudflare).

## 3. DMARC (Domain-based Message Authentication, Reporting, and Conformance)
Published as a `TXT` record at `_dmarc.<domain>`.
- **Stage 1 (Monitor):** `v=DMARC1; p=none; rua=mailto:dmarc@yourdomain.com`
- **Stage 2 (Quarantine):** `v=DMARC1; p=quarantine; pct=100; rua=mailto:dmarc@yourdomain.com`
- **Stage 3 (Enforce):** `v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s; rua=mailto:dmarc@yourdomain.com`
- **No-email domain:** `v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s;`

## 4. CAA (Certification Authority Authorization)
Restricts which Certificate Authorities may issue TLS certificates for your domain.
- **Let's Encrypt + Cloudflare:**
  - `0 issue "letsencrypt.org"`
  - `0 issue "pki.goog"`
  - `0 issue "digicert.com"`
  - `0 iodef "mailto:security@yourdomain.com"`

## 5. IPv6 & NS Redundancy
- Publish `AAAA` records alongside `A` records (automatic on Cloudflare/Vercel/Netlify).
- Always have at least 2 authoritative `NS` records for failover.
