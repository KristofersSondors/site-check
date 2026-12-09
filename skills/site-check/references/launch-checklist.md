# Pre-Launch Website Checklist

Fast manual sanity checklist to pair with automated `site-check` audits:

1. **Transport & Redirects**
   - `http://domain.com` and `http://www.domain.com` both 301/308 to a single canonical `https://` origin.
   - Zero mixed-content warnings in DevTools Console.
2. **Security & Leaks**
   - `/.env`, `/.git/HEAD`, backups, and staging routes return `404` or `403`.
   - Production cookies set `Secure; HttpOnly; SameSite=Lax` (or `Strict`).
   - `/.well-known/security.txt` has a valid `Contact:` and future `Expires:` date.
3. **404 & Error Handling**
   - Non-existent URLs return real HTTP `404` status (not a soft-404 `200` SPA fallback).
4. **Social & Brand**
   - `og:image` is `1200x630` PNG/JPG/WebP, loads with HTTP `200`, and is under `5 MB`.
   - Favicon, `apple-touch-icon`, and `theme-color` render cleanly in both light and dark browser tabs.
5. **Accessibility**
   - Every informative `<img>` has meaningful `alt`; decorative images use `alt=""`.
   - Icon-only buttons and links have `aria-label`.
   - Headings follow logical order (`h1` -> `h2` -> `h3`) without skipping levels.
6. **Email & DNS**
   - SPF, DKIM, and DMARC are configured (or `v=spf1 -all` + `p=reject` if the domain sends no mail).
