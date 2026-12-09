# HTTP Security Headers Reference

Quick reference for configuring production-grade HTTP security headers without breaking legitimate embeds or analytics.

## Core Headers

| Header | Recommended Value | Why It Matters |
|---|---|---|
| `Strict-Transport-Security` | `max-age=31536000; includeSubDomains; preload` | Forces browsers to use HTTPS for 1 year and prevents SSL-stripping downgrade attacks. |
| `Content-Security-Policy` | `default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; object-src 'none'; base-uri 'self'; frame-ancestors 'none'` | Mitigates XSS and data injection by restricting script, style, and frame origins. |
| `X-Content-Type-Options` | `nosniff` | Stops browsers from MIME-sniffing responses away from declared `Content-Type`. |
| `X-Frame-Options` | `DENY` (or `SAMEORIGIN`) | Prevents clickjacking via third-party iframes (superseded by CSP `frame-ancestors`, keep both for older clients). |
| `Referrer-Policy` | `strict-origin-when-cross-origin` | Sends full path on same-origin requests, only origin on cross-origin HTTPS, nothing on HTTPS-to-HTTP downgrades. |
| `Permissions-Policy` | `camera=(), microphone=(), geolocation=(), payment=()` | Explicitly disables sensitive browser APIs the site does not need. |
| `Cross-Origin-Opener-Policy` | `same-origin` | Isolates browsing context from cross-origin popups (prevents XS-Leaks). |
| `Cross-Origin-Resource-Policy` | `same-origin` (or `same-site`) | Prevents other origins from loading your internal resources via `<img>`/`<script>`. |

## Headers to Strip
- `X-Powered-By` (e.g. `Express`, `PHP/8.2`)
- `X-AspNet-Version` / `X-AspNetMvc-Version`
- Verbose `Server` version banners (e.g. `nginx/1.24.0 (Ubuntu)`)

## Rollout Tip
When deploying a strict `Content-Security-Policy` to an existing app, start with `Content-Security-Policy-Report-Only` for 48 hours to catch third-party fonts, widgets, or analytics before enforcing.
