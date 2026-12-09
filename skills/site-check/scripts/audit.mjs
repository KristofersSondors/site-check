#!/usr/bin/env node
/**
 * site-check — 10-Pillar Live Website Security, TLS, DNS/Email, Performance,
 * Broken Links, Social, SEO, Privacy, A11y & Ops Auditor (Zero Dependencies, Node 18+)
 *
 * Usage:
 *   node audit.mjs https://example.com
 *   node audit.mjs https://example.com --compare https://competitor.com
 *   node audit.mjs https://example.com --report site-report.html
 *   node audit.mjs https://example.com --json
 *   node audit.mjs https://example.com --no-links --no-probe
 */

import tls from "node:tls";
import dns from "node:dns/promises";
import fs from "node:fs";
import path from "node:path";

const UA = "Mozilla/5.0 (compatible; site-check/1.0; +https://github.com/KristofersSondors/site-check)";

function normalizeUrl(raw) {
  let u = raw.trim();
  if (!/^https?:\/\//i.test(u)) u = "https://" + u;
  const parsed = new URL(u);
  return parsed.toString();
}

function getApexDomain(hostname) {
  const clean = hostname.replace(/^www\./i, "").toLowerCase();
  const parts = clean.split(".");
  if (parts.length <= 2) return clean;
  // Handle common 2-part public suffixes (co.uk, com.au, etc.)
  const lastTwo = parts.slice(-2).join(".");
  if (/^(co|com|org|net|gov|edu)\.[a-z]{2}$/.test(lastTwo) && parts.length >= 3) {
    return parts.slice(-3).join(".");
  }
  return parts.slice(-2).join(".");
}

async function safeFetch(url, opts = {}) {
  const timeoutMs = opts.timeoutMs ?? 9000;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const start = performance.now();
  try {
    const res = await fetch(url, {
      method: opts.method || "GET",
      redirect: opts.redirect || "follow",
      signal: controller.signal,
      headers: {
        "User-Agent": UA,
        "Accept": opts.accept || "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Encoding": "gzip, deflate, br",
        ...(opts.headers || {}),
      },
    });
    const ttfbMs = Math.round(performance.now() - start);
    let text = "";
    let byteLength = 0;
    if (opts.readBody !== false && opts.method !== "HEAD") {
      const buf = await res.arrayBuffer();
      byteLength = buf.byteLength;
      if (opts.decodeText !== false) {
        text = new TextDecoder("utf-8", { fatal: false }).decode(buf);
      }
    }
    return { ok: true, res, ttfbMs, text, byteLength, url: res.url };
  } catch (err) {
    return { ok: false, error: err?.name === "AbortError" ? "Timeout" : (err?.message || String(err)), ttfbMs: Math.round(performance.now() - start) };
  } finally {
    clearTimeout(timer);
  }
}

function inspectTls(hostname, port = 443) {
  return new Promise((resolve) => {
    const timer = setTimeout(() => {
      try { socket.destroy(); } catch {}
      resolve({ ok: false, error: "TLS handshake timeout" });
    }, 7000);

    const socket = tls.connect(
      { host: hostname, port, servername: hostname, rejectUnauthorized: false },
      () => {
        clearTimeout(timer);
        try {
          const cert = socket.getPeerCertificate(false);
          const protocol = socket.getProtocol();
          const authorized = socket.authorized;
          const authError = socket.authorizationError || null;
          const cipher = socket.getCipher();
          socket.end();

          if (!cert || !cert.valid_to) {
            return resolve({ ok: false, error: "No peer certificate returned" });
          }
          const validTo = new Date(cert.valid_to);
          const validFrom = new Date(cert.valid_from);
          const daysLeft = Math.floor((validTo.getTime() - Date.now()) / 86400000);
          const issuer = cert.issuer?.O || cert.issuer?.CN || "Unknown";
          const subject = cert.subject?.CN || hostname;
          const sans = (cert.subjectaltname || "")
            .split(",")
            .map((s) => s.trim().replace(/^DNS:/, ""))
            .filter(Boolean);

          resolve({
            ok: true,
            authorized,
            authError,
            protocol,
            cipher: cipher?.name || null,
            issuer,
            subject,
            sans,
            validFrom: validFrom.toISOString().slice(0, 10),
            validTo: validTo.toISOString().slice(0, 10),
            daysLeft,
          });
        } catch (err) {
          resolve({ ok: false, error: err.message });
        }
      }
    );

    socket.on("error", (err) => {
      clearTimeout(timer);
      resolve({ ok: false, error: err.message });
    });
  });
}

async function resolveSafe(fn, ...args) {
  try {
    return await fn(...args);
  } catch {
    return [];
  }
}

async function mapLimit(items, limit, fn) {
  const results = new Array(items.length);
  let idx = 0;
  async function worker() {
    while (idx < items.length) {
      const cur = idx++;
      results[cur] = await fn(items[cur], cur);
    }
  }
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, () => worker()));
  return results;
}

function getAttr(tag, name) {
  const re = new RegExp(`\\b${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`, "i");
  const m = tag.match(re);
  return m ? (m[1] ?? m[2] ?? m[3] ?? "") : null;
}

function getMeta(html, key, attr = "name") {
  const tags = html.match(/<meta\b[^>]*>/gi) || [];
  for (const t of tags) {
    const k = getAttr(t, attr);
    if (k && k.toLowerCase() === key.toLowerCase()) {
      return getAttr(t, "content") ?? "";
    }
  }
  return null;
}

function getLinkTags(html) {
  const tags = html.match(/<link\b[^>]*>/gi) || [];
  return tags.map((t) => ({
    raw: t,
    rel: (getAttr(t, "rel") || "").toLowerCase(),
    href: getAttr(t, "href") || "",
    as: (getAttr(t, "as") || "").toLowerCase(),
  }));
}

function stripTags(s) {
  return s.replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim();
}

function makePillar(id, name, max) {
  return {
    id,
    name,
    max,
    score: 0,
    checks: [],
    missing: [],
    add(pts, status, msg, fix = null) {
      this.score = Math.min(this.max, Math.round((this.score + pts) * 10) / 10);
      this.checks.push({ status, msg, pts });
      if (fix) this.missing.push(fix);
    },
    deduct(lost, status, msg, fixText) {
      this.checks.push({ status, msg, lost });
      if (lost > 0) {
        this.missing.push({ lost, reason: msg, fix: fixText });
      }
    },
  };
}

function gradeFromScore(score) {
  if (score >= 95) return "A+";
  if (score >= 90) return "A";
  if (score >= 83) return "A-";
  if (score >= 76) return "B+";
  if (score >= 70) return "B";
  if (score >= 60) return "C";
  if (score >= 50) return "D";
  return "F";
}

async function auditSite(rawUrl, options = {}) {
  const targetUrl = normalizeUrl(rawUrl);
  const parsed = new URL(targetUrl);
  const hostname = parsed.hostname;
  const apex = getApexDomain(hostname);

  const mainFetch = await safeFetch(targetUrl, { timeoutMs: 12000 });
  if (!mainFetch.ok) {
    throw new Error(`Failed to fetch ${targetUrl}: ${mainFetch.error}`);
  }

  const finalUrl = new URL(mainFetch.url);
  const finalOrigin = finalUrl.origin;
  const html = mainFetch.text || "";
  const headers = mainFetch.res.headers;
  const h = (name) => headers.get(name) || "";

  // Run independent probes in parallel
  const httpUrl = `http://${hostname}${parsed.pathname}`;
  const altHost = hostname.startsWith("www.") ? hostname.slice(4) : `www.${hostname}`;
  const altUrl = `https://${altHost}/`;

  const [tlsInfo, httpRedirectRes, altHostRes, dnsData] = await Promise.all([
    finalUrl.protocol === "https:" ? inspectTls(finalUrl.hostname, Number(finalUrl.port) || 443) : Promise.resolve({ ok: false, error: "Site is not HTTPS" }),
    safeFetch(httpUrl, { redirect: "manual", readBody: false, timeoutMs: 7000 }),
    safeFetch(altUrl, { redirect: "manual", readBody: false, timeoutMs: 6000 }),
    (async () => {
      const [a, aaaa, ns, mx, txt, dmarcTxt, caa] = await Promise.all([
        resolveSafe(dns.resolve4, hostname),
        resolveSafe(dns.resolve6, hostname),
        resolveSafe(dns.resolveNs, apex),
        resolveSafe(dns.resolveMx, apex),
        resolveSafe(dns.resolveTxt, apex),
        resolveSafe(dns.resolveTxt, `_dmarc.${apex}`),
        resolveSafe(dns.resolveCaa, apex),
      ]);
      // Probe common DKIM selectors
      const selectors = ["default", "google", "selector1", "selector2", "k1", "resend", "cf2024-1", "mail", "dkim"];
      const dkimFound = [];
      await Promise.all(
        selectors.map(async (sel) => {
          const recs = await resolveSafe(dns.resolveTxt, `${sel}._domainkey.${apex}`);
          if (recs.length) {
            dkimFound.push(sel);
            return;
          }
          const cnames = await resolveSafe(dns.resolveCname, `${sel}._domainkey.${apex}`);
          if (cnames.length) dkimFound.push(sel);
        })
      );
      return {
        a,
        aaaa,
        ns,
        mx,
        txt: txt.map((parts) => parts.join("")),
        dmarcTxt: dmarcTxt.map((parts) => parts.join("")),
        caa,
        dkimFound,
      };
    })(),
  ]);

  const pillars = [];

  // =========================================================================
  // 1. SSL / TLS & Transport Security (12 pts)
  // =========================================================================
  const pTls = makePillar("tls", "SSL / TLS & Transport", 12);
  if (finalUrl.protocol === "https:" && tlsInfo.ok) {
    if (tlsInfo.authorized) {
      pTls.add(3, "pass", `Valid HTTPS certificate (issuer: ${tlsInfo.issuer})`);
    } else {
      pTls.deduct(3, "fail", `TLS certificate not trusted (${tlsInfo.authError})`, "Install a valid CA-signed certificate (e.g. Let's Encrypt / Cloudflare).");
    }

    if (tlsInfo.daysLeft >= 30) {
      pTls.add(2, "pass", `Cert valid for ${tlsInfo.daysLeft} more days (expires ${tlsInfo.validTo})`);
    } else if (tlsInfo.daysLeft >= 7) {
      pTls.add(1, "warn", `Cert expires soon: ${tlsInfo.daysLeft} days (${tlsInfo.validTo})`);
      pTls.deduct(1, "warn", `Certificate expires in ${tlsInfo.daysLeft} days`, "Renew certificate and enable automatic renewal.");
    } else {
      pTls.deduct(2, "fail", `Certificate critically close to expiry or expired (${tlsInfo.daysLeft} days)`, "Renew TLS certificate immediately.");
    }

    if (tlsInfo.protocol === "TLSv1.3") {
      pTls.add(2, "pass", `Modern protocol: ${tlsInfo.protocol} (${tlsInfo.cipher || "strong cipher"})`);
    } else if (tlsInfo.protocol === "TLSv1.2") {
      pTls.add(1, "warn", `Protocol is TLSv1.2 (TLSv1.3 recommended)`);
      pTls.deduct(1, "warn", "TLSv1.3 not negotiated", "Enable TLS 1.3 at your CDN or web server.");
    } else {
      pTls.deduct(2, "fail", `Outdated TLS protocol: ${tlsInfo.protocol}`, "Disable TLS 1.0/1.1 and enable TLS 1.2 + TLS 1.3.");
    }
  } else {
    pTls.deduct(7, "fail", `HTTPS/TLS check failed (${tlsInfo.error || "not HTTPS"})`, "Serve the site over HTTPS with a valid TLS 1.3 certificate.");
  }

  // HTTP -> HTTPS redirect
  if (httpRedirectRes.ok) {
    const st = httpRedirectRes.res.status;
    const loc = httpRedirectRes.res.headers.get("location") || "";
    if ([301, 308].includes(st) && loc.startsWith("https://")) {
      pTls.add(2, "pass", `HTTP permanently redirects (${st}) to HTTPS`);
    } else if ([302, 307].includes(st) && loc.startsWith("https://")) {
      pTls.add(1, "warn", `HTTP redirects to HTTPS with temporary ${st} instead of 301/308`);
      pTls.deduct(1, "warn", `HTTP redirect uses temporary status ${st}`, "Change HTTP-to-HTTPS redirect to 301 or 308.");
    } else {
      pTls.deduct(2, "fail", `HTTP does not redirect cleanly to HTTPS (status ${st})`, "Configure a permanent 301/308 redirect from http:// to https://.");
    }
  } else {
    pTls.add(1, "warn", `Port 80 unreachable (${httpRedirectRes.error})`);
    pTls.deduct(1, "warn", "HTTP port 80 did not respond with a redirect", "Ensure port 80 redirects cleanly to HTTPS for users typing bare domains.");
  }

  // www <-> apex consistency
  if (altHostRes.ok) {
    const st = altHostRes.res.status;
    const loc = altHostRes.res.headers.get("location") || "";
    if ([301, 302, 307, 308].includes(st) && loc.includes(finalUrl.hostname)) {
      pTls.add(1, "pass", `Alternate host (${altHost}) redirects (${st}) to canonical host`);
    } else if (st === 200) {
      pTls.deduct(1, "warn", `Both ${finalUrl.hostname} and ${altHost} return HTTP 200 (duplicate host)`, `Redirect ${altHost} (301) to ${finalUrl.hostname} to avoid duplicate content.`);
    } else {
      pTls.add(1, "info", `Alternate host ${altHost} returned ${st}`);
    }
  } else {
    pTls.add(1, "info", `Alternate host ${altHost} not active (single host only)`);
  }

  // Mixed content scan
  const mixedMatches = [...html.matchAll(/(?:src|href)\s*=\s*["'](http:\/\/[^"']+)["']/gi)]
    .map((m) => m[1])
    .filter((u) => /\.(js|css|png|jpe?g|gif|svg|webp|woff2?|mp4|ico)(\?|$)/i.test(u) || /<script|<img|<iframe|<link/i.test(u));
  const mixedAssetTags = [...html.matchAll(/<(?:script|img|iframe|source|link)\b[^>]*\b(?:src|href)\s*=\s*["'](http:\/\/[^"']+)["'][^>]*>/gi)]
    .map((m) => m[1]);
  const mixedList = [...new Set([...mixedMatches, ...mixedAssetTags])];
  if (mixedList.length === 0) {
    pTls.add(2, "pass", "No mixed-content (http://) assets detected");
  } else {
    pTls.deduct(2, "fail", `${mixedList.length} mixed-content http:// asset(s): ${mixedList.slice(0, 3).join(", ")}`, "Upgrade all asset URLs to https://.");
  }
  pillars.push(pTls);

  // =========================================================================
  // 2. HTTP Security Headers (15 pts)
  // =========================================================================
  const pSec = makePillar("security-headers", "HTTP Security Headers", 15);
  const hsts = h("strict-transport-security");
  const csp = h("content-security-policy");
  const xcto = h("x-content-type-options");
  const xfo = h("x-frame-options");
  const refPol = h("referrer-policy");
  const permPol = h("permissions-policy");
  const coop = h("cross-origin-opener-policy");
  const corp = h("cross-origin-resource-policy");
  const xPowered = h("x-powered-by");
  const xAspNet = h("x-aspnet-version");
  const serverHdr = h("server");

  // HSTS (3 pts)
  if (hsts) {
    const maxAgeMatch = hsts.match(/max-age=(\d+)/i);
    const maxAge = maxAgeMatch ? Number(maxAgeMatch[1]) : 0;
    const hasSub = /includeSubDomains/i.test(hsts);
    if (maxAge >= 31536000 && hasSub) {
      pSec.add(3, "pass", `HSTS strong (${hsts})`);
    } else if (maxAge >= 15552000) {
      pSec.add(2, "warn", `HSTS present but missing includeSubDomains or < 1yr (${hsts})`);
      pSec.deduct(1, "warn", "HSTS missing max-age>=31536000 or includeSubDomains", "Set Strict-Transport-Security: max-age=31536000; includeSubDomains; preload");
    } else {
      pSec.add(1, "warn", `HSTS max-age too short (${hsts})`);
      pSec.deduct(2, "warn", `HSTS max-age is under 6 months (${maxAge}s)`, "Increase HSTS max-age to 31536000 (1 year).");
    }
  } else {
    pSec.deduct(3, "fail", "Missing Strict-Transport-Security (HSTS) header", "Add Strict-Transport-Security: max-age=31536000; includeSubDomains; preload");
  }

  // CSP (4 pts)
  if (csp) {
    const unsafeEval = /'unsafe-eval'/i.test(csp);
    const scriptDirective = (csp.match(/script-src[^;]*/i) || [""])[0];
    const unsafeInlineScript = /'unsafe-inline'/i.test(scriptDirective) || (!scriptDirective && /default-src[^;]*'unsafe-inline'/i.test(csp));
    if (!unsafeEval && !unsafeInlineScript) {
      pSec.add(4, "pass", "Content-Security-Policy present without unsafe script directives");
    } else {
      pSec.add(2, "warn", `CSP present but weakens script protection (${[unsafeInlineScript && "'unsafe-inline'", unsafeEval && "'unsafe-eval'"].filter(Boolean).join(", ")})`);
      pSec.deduct(2, "warn", "CSP allows 'unsafe-inline' or 'unsafe-eval' in scripts", "Tighten CSP script-src using nonces or hashes instead of unsafe-inline/unsafe-eval.");
    }
  } else {
    pSec.deduct(4, "fail", "Missing Content-Security-Policy (CSP) header", "Add a Content-Security-Policy header restricting default-src, script-src, and frame-ancestors.");
  }

  // X-Content-Type-Options (2 pts)
  if (xcto.toLowerCase() === "nosniff") {
    pSec.add(2, "pass", "X-Content-Type-Options: nosniff");
  } else {
    pSec.deduct(2, "fail", "Missing X-Content-Type-Options: nosniff", "Add header X-Content-Type-Options: nosniff");
  }

  // Clickjacking (2 pts)
  const hasFrameAncestors = /frame-ancestors/i.test(csp);
  if (/^(DENY|SAMEORIGIN)$/i.test(xfo.trim()) || hasFrameAncestors) {
    pSec.add(2, "pass", `Clickjacking protection active (${xfo || "CSP frame-ancestors"})`);
  } else {
    pSec.deduct(2, "fail", "Missing X-Frame-Options or CSP frame-ancestors", "Add X-Frame-Options: DENY (or SAMEORIGIN) and CSP frame-ancestors 'none'.");
  }

  // Referrer-Policy (1.5 pts -> 1 pt)
  if (refPol && !/unsafe-url/i.test(refPol)) {
    pSec.add(1, "pass", `Referrer-Policy: ${refPol}`);
  } else {
    pSec.deduct(1, "warn", "Missing or unsafe Referrer-Policy header", "Add Referrer-Policy: strict-origin-when-cross-origin");
  }

  // Permissions-Policy (1 pt)
  if (permPol) {
    pSec.add(1, "pass", "Permissions-Policy header present");
  } else {
    pSec.deduct(1, "warn", "Missing Permissions-Policy header", "Add Permissions-Policy: camera=(), microphone=(), geolocation=()");
  }

  // Cross-Origin isolation (1 pt)
  if (coop || corp) {
    pSec.add(1, "pass", `Cross-Origin isolation header present (${[coop && `COOP=${coop}`, corp && `CORP=${corp}`].filter(Boolean).join(", ")})`);
  } else {
    pSec.deduct(1, "warn", "Missing COOP/CORP Cross-Origin isolation headers", "Add Cross-Origin-Opener-Policy: same-origin");
  }

  // Server fingerprinting (1 pt)
  const leaks = [];
  if (xPowered) leaks.push(`X-Powered-By: ${xPowered}`);
  if (xAspNet) leaks.push(`X-AspNet-Version: ${xAspNet}`);
  if (/\/\d+\.\d+/.test(serverHdr)) leaks.push(`Server: ${serverHdr}`);
  if (leaks.length === 0) {
    pSec.add(1, "pass", `No software version leakage in headers${serverHdr ? ` (Server: ${serverHdr})` : ""}`);
  } else {
    pSec.deduct(1, "warn", `Header exposes backend version (${leaks.join("; ")})`, "Strip X-Powered-By and hide exact version numbers in Server headers.");
  }
  pillars.push(pSec);

  // =========================================================================
  // 3. DNS & Email Deliverability (12 pts)
  // =========================================================================
  const pDns = makePillar("dns-email", "DNS & Email Deliverability", 12);

  // IPv4 + IPv6 + NS redundancy (3 pts)
  if (dnsData.a.length > 0 && dnsData.ns.length >= 2) {
    if (dnsData.aaaa.length > 0) {
      pDns.add(3, "pass", `DNS solid: ${dnsData.a.length} A, ${dnsData.aaaa.length} AAAA (IPv6), ${dnsData.ns.length} NS`);
    } else {
      pDns.add(2, "warn", `DNS resolves IPv4 (${dnsData.a.length} A, ${dnsData.ns.length} NS) but no IPv6 (AAAA)`);
      pDns.deduct(1, "warn", "No IPv6 (AAAA) DNS records found", "Enable IPv6 / AAAA records at your DNS provider.");
    }
  } else {
    pDns.deduct(3, "fail", `DNS records incomplete (A: ${dnsData.a.length}, NS: ${dnsData.ns.length})`, "Ensure at least 1 A record and 2 authoritative NS records.");
  }

  // SPF (3 pts)
  const spfRecs = dnsData.txt.filter((t) => /^v=spf1\b/i.test(t.trim()));
  if (spfRecs.length === 1) {
    const spf = spfRecs[0];
    if (/\+all\b/i.test(spf)) {
      pDns.add(1, "fail", `SPF uses dangerous '+all' (${spf})`);
      pDns.deduct(2, "fail", "SPF record ends with '+all' (allows anyone to spoof your domain)", "Change SPF terminator from +all to ~all or -all.");
    } else if (/[-~]all\b/i.test(spf)) {
      pDns.add(3, "pass", `SPF valid (${spf.slice(0, 72)}${spf.length > 72 ? "..." : ""})`);
    } else {
      pDns.add(2, "warn", `SPF missing explicit -all or ~all terminator`);
      pDns.deduct(1, "warn", "SPF record lacks -all or ~all terminator", "End your SPF record with ~all (softfail) or -all (hardfail).");
    }
  } else if (spfRecs.length > 1) {
    pDns.deduct(3, "fail", `Multiple SPF records (${spfRecs.length}) found — RFC violation breaks SPF`, "Merge all v=spf1 entries into a single TXT record.");
  } else {
    pDns.deduct(3, "fail", `No SPF (v=spf1) TXT record on ${apex}`, `Add TXT on ${apex}: v=spf1 -all (if no email) or include your mail provider.`);
  }

  // DMARC (3 pts)
  const dmarcRec = dnsData.dmarcTxt.find((t) => /^v=DMARC1\b/i.test(t.trim()));
  if (dmarcRec) {
    const policyMatch = dmarcRec.match(/\bp=(none|quarantine|reject)\b/i);
    const policy = policyMatch ? policyMatch[1].toLowerCase() : "unknown";
    if (policy === "reject" || policy === "quarantine") {
      pDns.add(3, "pass", `DMARC enforced (p=${policy})`);
    } else {
      pDns.add(1.5, "warn", `DMARC present in monitor-only mode (p=${policy})`);
      pDns.deduct(1.5, "warn", `DMARC policy is p=${policy} (does not block spoofing)`, "Upgrade _dmarc TXT policy to p=quarantine or p=reject once verified.");
    }
  } else {
    pDns.deduct(3, "fail", `No DMARC record at _dmarc.${apex}`, `Add TXT at _dmarc.${apex}: v=DMARC1; p=quarantine; rua=mailto:dmarc@${apex}`);
  }

  // MX + DKIM (2 pts)
  if (dnsData.mx.length > 0) {
    if (dnsData.dkimFound.length > 0) {
      pDns.add(2, "pass", `MX (${dnsData.mx.length}) & DKIM selector(s) found (${dnsData.dkimFound.join(", ")})`);
    } else {
      pDns.add(1, "warn", `MX present (${dnsData.mx.length} records) but no common DKIM selector detected`);
      pDns.deduct(1, "warn", "No common DKIM selector detected for active MX domain", "Publish your mail provider's DKIM TXT/CNAME record to improve inbox placement.");
    }
  } else {
    // No MX is fine for static/no-mail domains if SPF/DMARC reject spoofing
    const nullSpf = spfRecs.length === 1 && /-all\b/.test(spfRecs[0]);
    if (nullSpf && dmarcRec && /p=reject/i.test(dmarcRec)) {
      pDns.add(2, "pass", "No MX (no-mail domain) and properly locked down against spoofing");
    } else {
      pDns.add(1, "info", `No MX records on ${apex} (no-mail domain)`);
      pDns.deduct(1, "warn", "No-mail domain without strict SPF (-all) + DMARC (p=reject) lockdown", "Publish v=spf1 -all and DMARC p=reject so attackers cannot spoof your domain.");
    }
  }

  // CAA (1 pt)
  if (dnsData.caa.length > 0) {
    pDns.add(1, "pass", `CAA record restricts SSL issuers (${dnsData.caa.length} entries)`);
  } else {
    pDns.deduct(1, "warn", `No CAA DNS record on ${apex}`, 'Add CAA records restricting cert issuance (e.g. 0 issue "letsencrypt.org").');
  }
  pillars.push(pDns);

  // =========================================================================
  // 4. Performance, Caching & Payload (12 pts)
  // =========================================================================
  const pPerf = makePillar("performance", "Performance, Caching & Payload", 12);
  const ttfb = mainFetch.ttfbMs;
  if (ttfb <= 350) {
    pPerf.add(3, "pass", `Fast TTFB: ${ttfb} ms`);
  } else if (ttfb <= 800) {
    pPerf.add(2, "warn", `Moderate TTFB: ${ttfb} ms (target < 350 ms)`);
    pPerf.deduct(1, "warn", `TTFB is ${ttfb} ms`, "Enable edge caching / CDN or optimize server response time below 350 ms.");
  } else {
    pPerf.add(1, "fail", `Slow TTFB: ${ttfb} ms`);
    pPerf.deduct(2, "fail", `Slow TTFB (${ttfb} ms)`, "Add full-page caching or a CDN edge layer to bring TTFB under 350 ms.");
  }

  // Compression (2 pts)
  const enc = h("content-encoding").toLowerCase();
  if (enc.includes("br") || enc.includes("zstd") || enc.includes("gzip")) {
    pPerf.add(2, "pass", `Response compressed (${enc})`);
  } else if (mainFetch.byteLength < 1500) {
    pPerf.add(2, "pass", `Tiny HTML payload (${mainFetch.byteLength} B), compression optional`);
  } else {
    pPerf.deduct(2, "fail", "No Content-Encoding (br/gzip) detected on HTML", "Enable Brotli (br) or gzip compression on your server/CDN.");
  }

  // HTML size (2 pts)
  const htmlKb = Math.round((mainFetch.byteLength / 1024) * 10) / 10;
  if (htmlKb <= 100) {
    pPerf.add(2, "pass", `Lean HTML document (${htmlKb} KB)`);
  } else if (htmlKb <= 250) {
    pPerf.add(1, "warn", `Heavy HTML document (${htmlKb} KB, target < 100 KB)`);
    pPerf.deduct(1, "warn", `HTML payload is ${htmlKb} KB`, "Trim inline JSON/CSS bloat or paginate content to keep HTML under 100 KB.");
  } else {
    pPerf.deduct(2, "fail", `Bloated HTML document (${htmlKb} KB)`, "Significantly reduce HTML size (strip unused inline data/SVGs).");
  }

  // Caching headers (2 pts)
  const cc = h("cache-control");
  const etag = h("etag");
  const lastMod = h("last-modified");
  if (cc || etag || lastMod) {
    pPerf.add(2, "pass", `Caching headers present (${[cc && `Cache-Control: ${cc}`, etag && "ETag", lastMod && "Last-Modified"].filter(Boolean).join(", ")})`);
  } else {
    pPerf.deduct(2, "warn", "No Cache-Control, ETag, or Last-Modified headers on HTML", "Configure Cache-Control (and ETag) for fast repeat visits.");
  }

  // Render-blocking scripts in <head> (2 pts)
  const headMatch = html.match(/<head\b[^>]*>([\s\S]*?)<\/head>/i);
  const headHtml = headMatch ? headMatch[1] : "";
  const headScripts = headHtml.match(/<script\b[^>]*\bsrc\s*=\s*["'][^"']+["'][^>]*>/gi) || [];
  const blockingScripts = headScripts.filter((s) => !/\b(defer|async)\b/i.test(s) && !/type\s*=\s*["']module["']/i.test(s));
  if (blockingScripts.length === 0) {
    pPerf.add(2, "pass", "Zero render-blocking external <script> tags in <head>");
  } else {
    pPerf.deduct(2, "warn", `${blockingScripts.length} render-blocking <script> tag(s) in <head>`, "Add `defer`, `async`, or `type=\"module\"` to external scripts in <head>.");
  }

  // Image optimization hints (1 pt)
  const imgTags = html.match(/<img\b[^>]*>/gi) || [];
  if (imgTags.length === 0) {
    pPerf.add(1, "pass", "No <img> bloat on page");
  } else {
    const legacyImgs = imgTags.filter((t) => /\.(png|jpe?g|bmp)(\?|$)/i.test(getAttr(t, "src") || ""));
    const lazyImgs = imgTags.filter((t) => (getAttr(t, "loading") || "").toLowerCase() === "lazy");
    if (legacyImgs.length === 0 || lazyImgs.length > 0) {
      pPerf.add(1, "pass", `Image delivery clean (${imgTags.length} imgs, ${lazyImgs.length} lazy-loaded)`);
    } else {
      pPerf.deduct(1, "warn", `${legacyImgs.length} legacy PNG/JPG image(s) without loading="lazy"`, 'Convert photos to WebP/AVIF and add loading="lazy" to below-the-fold images.');
    }
  }
  pillars.push(pPerf);

  // =========================================================================
  // 5. Broken Links & Asset Integrity (12 pts)
  // =========================================================================
  const pLinks = makePillar("links-assets", "Broken Links & Asset Integrity", 12);

  // Custom 404 / soft-404 check (3 pts)
  const rand404 = `${finalOrigin}/site-check-nonexistent-${Math.random().toString(36).slice(2, 10)}`;
  const res404 = await safeFetch(rand404, { readBody: false, timeoutMs: 7000 });
  if (res404.ok && (res404.res.status === 404 || res404.res.status === 410)) {
    pLinks.add(3, "pass", `Non-existent paths return real HTTP ${res404.res.status} (no soft-404)`);
  } else if (res404.ok) {
    pLinks.deduct(3, "fail", `Soft-404 detected: random path returned HTTP ${res404.res.status} instead of 404`, "Return HTTP 404 for unknown routes instead of 200.");
  } else {
    pLinks.deduct(1, "warn", `Could not verify 404 handling (${res404.error})`, "Verify unknown routes return HTTP 404.");
  }

  if (options.noLinks) {
    pLinks.add(9, "info", "Link & asset crawl skipped (--no-links)");
  } else {
    const resolveAbs = (u) => {
      if (!u || /^(mailto:|tel:|javascript:|data:|#)/i.test(u.trim())) return null;
      try {
        return new URL(u.trim(), finalUrl.toString()).toString();
      } catch {
        return null;
      }
    };

    const anchorTags = html.match(/<a\b[^>]*\bhref\s*=\s*["'][^"']+["'][^>]*>/gi) || [];
    const internalLinks = new Set();
    const externalLinks = new Set();
    for (const a of anchorTags) {
      const abs = resolveAbs(getAttr(a, "href"));
      if (!abs) continue;
      const u = new URL(abs);
      if (u.origin === finalOrigin) internalLinks.add(u.origin + u.pathname + u.search);
      else externalLinks.add(abs);
    }

    const assetUrls = new Set();
    for (const img of imgTags) {
      const abs = resolveAbs(getAttr(img, "src"));
      if (abs) assetUrls.add(abs);
    }
    for (const s of html.match(/<script\b[^>]*\bsrc\s*=\s*["'][^"']+["'][^>]*>/gi) || []) {
      const abs = resolveAbs(getAttr(s, "src"));
      if (abs) assetUrls.add(abs);
    }
    for (const l of getLinkTags(html)) {
      if (l.rel.includes("stylesheet")) {
        const abs = resolveAbs(l.href);
        if (abs) assetUrls.add(abs);
      }
    }

    const checkUrl = async (url) => {
      let r = await safeFetch(url, { method: "HEAD", readBody: false, timeoutMs: 6500 });
      if (r.ok && (r.res.status === 405 || r.res.status === 403 || r.res.status === 501)) {
        r = await safeFetch(url, { method: "GET", readBody: false, timeoutMs: 6500 });
      }
      return { url, ok: r.ok, status: r.ok ? r.res.status : 0, error: r.error || null };
    };

    const internalSample = [...internalLinks].slice(0, 25);
    const assetSample = [...assetUrls].slice(0, 25);
    const externalSample = [...externalLinks].slice(0, 12);

    const [internalRes, assetRes, externalRes] = await Promise.all([
      mapLimit(internalSample, 6, checkUrl),
      mapLimit(assetSample, 6, checkUrl),
      mapLimit(externalSample, 5, checkUrl),
    ]);

    const brokenInternal = internalRes.filter((r) => !r.ok || r.status >= 400);
    const brokenAssets = assetRes.filter((r) => !r.ok || r.status >= 400);
    // Ignore 403/429/999 bot-blocks on external links (LinkedIn/Instagram often return 999/403 to bots)
    const brokenExternal = externalRes.filter((r) => r.ok && [404, 410, 500, 502, 503].includes(r.status));

    // Internal links (4 pts)
    if (brokenInternal.length === 0) {
      pLinks.add(4, "pass", `All ${internalSample.length} internal link(s) healthy`);
    } else {
      pLinks.deduct(4, "fail", `${brokenInternal.length} broken internal link(s): ${brokenInternal.slice(0, 3).map((b) => `${b.url} (${b.status || b.error})`).join(", ")}`, "Fix or remove broken internal links.");
    }

    // Assets (3 pts)
    if (brokenAssets.length === 0) {
      pLinks.add(3, "pass", `All ${assetSample.length} checked asset(s) (img/js/css) returned 200`);
    } else {
      pLinks.deduct(3, "fail", `${brokenAssets.length} broken asset(s): ${brokenAssets.slice(0, 3).map((b) => `${b.url} (${b.status || b.error})`).join(", ")}`, "Fix broken image, script, or stylesheet URLs.");
    }

    // External links (2 pts)
    if (brokenExternal.length === 0) {
      pLinks.add(2, "pass", `Sampled external links (${externalSample.length}) have no 404/5xx errors`);
    } else {
      pLinks.deduct(2, "warn", `${brokenExternal.length} dead external link(s): ${brokenExternal.slice(0, 3).map((b) => `${b.url} (${b.status})`).join(", ")}`, "Update or remove dead external URLs.");
    }
  }
  pillars.push(pLinks);

  // =========================================================================
  // 6. Social Cards, Icons & Brand Polish (8 pts)
  // =========================================================================
  const pSocial = makePillar("social-brand", "Social Cards & Brand Icons", 8);
  const ogTitle = getMeta(html, "og:title", "property");
  const ogDesc = getMeta(html, "og:description", "property");
  const ogImage = getMeta(html, "og:image", "property");
  const twCard = getMeta(html, "twitter:card", "name") || getMeta(html, "twitter:card", "property");
  const themeColor = getMeta(html, "theme-color", "name");
  const links = getLinkTags(html);
  const iconLink = links.find((l) => l.rel === "icon" || l.rel === "shortcut icon" || l.rel.includes("icon"));
  const appleIcon = links.find((l) => l.rel.includes("apple-touch-icon"));
  const manifestLink = links.find((l) => l.rel === "manifest");

  // OG basics (2 pts)
  if (ogTitle && ogDesc) {
    pSocial.add(2, "pass", "Open Graph title & description present");
  } else {
    const miss = [!ogTitle && "og:title", !ogDesc && "og:description"].filter(Boolean).join(", ");
    pSocial.deduct(2, "warn", `Missing Open Graph tags: ${miss}`, "Add og:title and og:description meta tags for clean link previews.");
  }

  // Live og:image verification (2 pts)
  if (ogImage) {
    try {
      const ogImgAbs = new URL(ogImage, finalUrl.toString()).toString();
      const imgRes = await safeFetch(ogImgAbs, { readBody: true, decodeText: false, timeoutMs: 7000 });
      const ct = imgRes.ok ? (imgRes.res.headers.get("content-type") || "") : "";
      if (imgRes.ok && imgRes.res.status === 200 && ct.startsWith("image/") && imgRes.byteLength < 5 * 1024 * 1024) {
        pSocial.add(2, "pass", `og:image verified live (${ct.split(";")[0]}, ${Math.round(imgRes.byteLength / 1024)} KB)`);
      } else {
        pSocial.deduct(2, "fail", `og:image invalid or unreachable (${imgRes.ok ? `HTTP ${imgRes.res.status}, ${ct}` : imgRes.error})`, "Host a valid 1200x630 PNG/JPG/WebP og:image under 5 MB.");
      }
    } catch {
      pSocial.deduct(2, "fail", `Malformed og:image URL: ${ogImage}`, "Use a full absolute https:// URL for og:image.");
    }
  } else {
    pSocial.deduct(2, "warn", "Missing og:image (links shared on Slack/X/LinkedIn have no preview image)", "Add a 1200x630 og:image meta tag.");
  }

  // Twitter card (1 pt)
  if (twCard) {
    pSocial.add(1, "pass", `Twitter/X card configured (${twCard})`);
  } else {
    pSocial.deduct(1, "warn", "Missing twitter:card meta tag", 'Add <meta name="twitter:card" content="summary_large_image" />.');
  }

  // Favicon live check (2 pts)
  const favUrl = iconLink?.href ? new URL(iconLink.href, finalUrl.toString()).toString() : `${finalOrigin}/favicon.ico`;
  const favRes = await safeFetch(favUrl, { method: "GET", readBody: false, timeoutMs: 6000 });
  if (favRes.ok && favRes.res.status === 200) {
    pSocial.add(2, "pass", `Favicon verified live (${new URL(favUrl).pathname})`);
  } else {
    pSocial.deduct(2, "warn", `Favicon missing or 404 (${favUrl})`, "Add a /favicon.ico or <link rel=\"icon\"> SVG/PNG.");
  }

  // Apple touch icon / manifest / theme-color (1 pt)
  if (appleIcon || manifestLink || themeColor) {
    pSocial.add(1, "pass", `Mobile polish present (${[appleIcon && "apple-touch-icon", manifestLink && "manifest", themeColor && "theme-color"].filter(Boolean).join(", ")})`);
  } else {
    pSocial.deduct(1, "warn", "Missing apple-touch-icon, web manifest, and theme-color", "Add apple-touch-icon and <meta name=\"theme-color\"> for mobile tabs/bookmarks.");
  }
  pillars.push(pSocial);

  // =========================================================================
  // 7. Technical SEO & Crawl Basics (8 pts)
  // =========================================================================
  const pSeo = makePillar("tech-seo", "Technical SEO & Crawl Basics", 8);
  const titleMatch = html.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  const titleText = titleMatch ? stripTags(titleMatch[1]) : "";
  const metaDesc = getMeta(html, "description", "name") || "";
  const canonicalLink = links.find((l) => l.rel === "canonical");
  const viewport = getMeta(html, "viewport", "name");
  const langMatch = html.match(/<html\b[^>]*\blang\s*=\s*["']([^"']+)["']/i);
  const h1Count = (html.match(/<h1\b[^>]*>/gi) || []).length;
  const metaRobots = (getMeta(html, "robots", "name") || "").toLowerCase();
  const xRobots = h("x-robots-tag").toLowerCase();

  // Title (1.5 -> 1 pt) & Meta Description (2 pts)
  if (titleText.length >= 10 && titleText.length <= 65) {
    pSeo.add(1, "pass", `<title> optimal (${titleText.length} chars)`);
  } else {
    pSeo.deduct(1, "warn", `<title> missing or suboptimal length (${titleText.length} chars)`, "Keep <title> between 15 and 65 characters.");
  }

  if (metaDesc.length >= 70 && metaDesc.length <= 165) {
    pSeo.add(2, "pass", `<meta name="description"> optimal (${metaDesc.length} chars)`);
  } else {
    pSeo.deduct(2, "warn", `<meta name="description"> ${metaDesc ? `suboptimal (${metaDesc.length} chars)` : "missing"}`, "Write a clear 70–160 character meta description.");
  }

  // Canonical (1 pt)
  if (canonicalLink?.href) {
    pSeo.add(1, "pass", `Canonical URL set (${canonicalLink.href})`);
  } else {
    pSeo.deduct(1, "warn", "Missing <link rel=\"canonical\">", `Add <link rel="canonical" href="${finalUrl.toString()}" />.`);
  }

  // Viewport + lang + H1 (2 pts)
  const structIssues = [];
  if (!viewport) structIssues.push("missing viewport");
  if (!langMatch) structIssues.push("missing html[lang]");
  if (h1Count === 0) structIssues.push("missing <h1>");
  if (h1Count > 1) structIssues.push(`multiple <h1> (${h1Count})`);
  if (structIssues.length === 0) {
    pSeo.add(2, "pass", `Viewport, html[lang="${langMatch[1]}"], and single <h1> valid`);
  } else {
    pSeo.deduct(2, "warn", `HTML basics issues: ${structIssues.join(", ")}`, "Ensure viewport meta, html lang attribute, and exactly one <h1>.");
  }

  // Indexability + robots/sitemap (2 pts)
  const blocked = metaRobots.includes("noindex") || xRobots.includes("noindex");
  const [robotsRes, sitemapRes] = await Promise.all([
    safeFetch(`${finalOrigin}/robots.txt`, { readBody: false, timeoutMs: 6000 }),
    safeFetch(`${finalOrigin}/sitemap.xml`, { readBody: false, timeoutMs: 6000 }),
  ]);
  if (!blocked && robotsRes.ok && robotsRes.res.status === 200 && sitemapRes.ok && sitemapRes.res.status === 200) {
    pSeo.add(2, "pass", "Indexable, with live /robots.txt and /sitemap.xml");
  } else {
    const why = [
      blocked && "noindex active",
      !(robotsRes.ok && robotsRes.res.status === 200) && "/robots.txt missing",
      !(sitemapRes.ok && sitemapRes.res.status === 200) && "/sitemap.xml missing",
    ].filter(Boolean);
    pSeo.deduct(2, blocked ? "fail" : "warn", `Crawlability issue: ${why.join(", ")}`, "Remove accidental noindex and publish /robots.txt + /sitemap.xml.");
  }
  pillars.push(pSeo);

  // =========================================================================
  // 8. Cookies, Privacy & Exposed Files (8 pts)
  // =========================================================================
  const pPriv = makePillar("privacy-leaks", "Cookies, Privacy & Exposed Files", 8);

  // Cookies (2 pts)
  const setCookies = typeof headers.getSetCookie === "function" ? headers.getSetCookie() : (h("set-cookie") ? [h("set-cookie")] : []);
  if (setCookies.length === 0) {
    pPriv.add(2, "pass", "Zero cookies set on initial page load (privacy-friendly)");
  } else {
    const badCookies = setCookies.filter((c) => !/;\s*secure\b/i.test(c) || !/;\s*samesite=/i.test(c));
    if (badCookies.length === 0) {
      pPriv.add(2, "pass", `All ${setCookies.length} cookie(s) set Secure & SameSite flags`);
    } else {
      pPriv.deduct(2, "warn", `${badCookies.length}/${setCookies.length} cookie(s) missing Secure or SameSite attributes`, "Set Secure, HttpOnly, and SameSite=Lax/Strict on all cookies.");
    }
  }

  // Sensitive file exposure probe (4 pts)
  if (options.noProbe) {
    pPriv.add(4, "info", "Sensitive file exposure probe skipped (--no-probe)");
  } else {
    const probes = [
      { path: "/.env", sig: /^[A-Z0-9_]{2,}=/m },
      { path: "/.git/HEAD", sig: /^ref:\s+refs\//m },
      { path: "/wp-config.php.bak", sig: /DB_PASSWORD|DB_NAME/i },
      { path: "/phpinfo.php", sig: /PHP Version/i },
      { path: "/.DS_Store", sig: /Bud1/ },
    ];
    const probeResults = await Promise.all(
      probes.map(async (p) => {
        const r = await safeFetch(`${finalOrigin}${p.path}`, { timeoutMs: 5000 });
        if (r.ok && r.res.status === 200 && p.sig.test(r.text || "")) {
          return p.path;
        }
        return null;
      })
    );
    const exposed = probeResults.filter(Boolean);
    if (exposed.length === 0) {
      pPriv.add(4, "pass", "No exposed sensitive files (/.env, /.git/HEAD, backups, phpinfo)");
    } else {
      pPriv.deduct(4, "fail", `CRITICAL: Exposed sensitive file(s): ${exposed.join(", ")}`, "Block public access to dotfiles and backup files immediately and rotate exposed secrets.");
    }
  }

  // security.txt (2 pts)
  const secTxt = await safeFetch(`${finalOrigin}/.well-known/security.txt`, { timeoutMs: 5000 });
  if (secTxt.ok && secTxt.res.status === 200 && /^Contact:/im.test(secTxt.text || "")) {
    pPriv.add(2, "pass", "Valid /.well-known/security.txt (RFC 9116)");
  } else {
    pPriv.deduct(2, "warn", "Missing /.well-known/security.txt", "Publish /.well-known/security.txt with Contact: and Expires: fields.");
  }
  pillars.push(pPriv);

  // =========================================================================
  // 9. Accessibility (a11y) Essentials (8 pts)
  // =========================================================================
  const pA11y = makePillar("a11y", "Accessibility (a11y) Essentials", 8);

  // Images missing alt (2 pts)
  const imgsMissingAlt = imgTags.filter((t) => getAttr(t, "alt") === null);
  if (imgsMissingAlt.length === 0) {
    pA11y.add(2, "pass", `All ${imgTags.length} <img> element(s) have alt attributes`);
  } else {
    pA11y.deduct(2, "warn", `${imgsMissingAlt.length}/${imgTags.length} <img> missing alt attribute`, 'Add descriptive alt="..." (or alt="" for decorative images) to every <img>.');
  }

  // Empty links/buttons (2 pts)
  const interactive = [...(html.match(/<(a|button)\b[^>]*>[\s\S]*?<\/\1>/gi) || [])];
  const emptyControls = interactive.filter((el) => {
    const open = el.match(/^<(?:a|button)\b[^>]*>/i)?.[0] || "";
    const aria = getAttr(open, "aria-label") || getAttr(open, "aria-labelledby") || getAttr(open, "title");
    if (aria && aria.trim()) return false;
    const inner = el.replace(/^<(?:a|button)\b[^>]*>/i, "").replace(/<\/(?:a|button)>$/i, "");
    const hasImgAlt = /<img\b[^>]*\balt\s*=\s*["'][^"']+["']/i.test(inner);
    return !hasImgAlt && stripTags(inner).length === 0;
  });
  if (emptyControls.length === 0) {
    pA11y.add(2, "pass", "No unlabeled icon-only links or buttons detected");
  } else {
    pA11y.deduct(2, "warn", `${emptyControls.length} link/button element(s) missing visible text or aria-label`, "Add aria-label to icon-only buttons and links.");
  }

  // Landmarks & heading order (2 pts)
  const hasMain = /<main\b/i.test(html);
  const headings = [...html.matchAll(/<h([1-6])\b/gi)].map((m) => Number(m[1]));
  let skippedHeading = false;
  for (let i = 1; i < headings.length; i++) {
    if (headings[i] - headings[i - 1] > 1) skippedHeading = true;
  }
  if (hasMain && !skippedHeading) {
    pA11y.add(2, "pass", "Semantic <main> landmark present & heading hierarchy clean");
  } else {
    const issues = [!hasMain && "missing <main> landmark", skippedHeading && "skipped heading level (e.g. h1->h3)"].filter(Boolean);
    pA11y.deduct(2, "warn", `Structure issue: ${issues.join(", ")}`, "Wrap primary content in <main> and keep headings sequential.");
  }

  // Viewport zoom allowed (2 pts)
  const zoomDisabled = viewport && (/user-scalable\s*=\s*(no|0)/i.test(viewport) || /maximum-scale\s*=\s*1(\.0)?(\D|$)/i.test(viewport));
  if (!zoomDisabled) {
    pA11y.add(2, "pass", "Pinch-to-zoom enabled (accessibility compliant)");
  } else {
    pA11y.deduct(2, "fail", `Viewport disables user zoom (${viewport})`, "Remove user-scalable=no and maximum-scale=1 from viewport meta.");
  }
  pillars.push(pA11y);

  // =========================================================================
  // 10. Developer & Ops Signals (5 pts)
  // =========================================================================
  const pOps = makePillar("ops", "Developer & Ops Signals", 5);

  // HTTP/3 / CDN detection (2 pts)
  const altSvc = h("alt-svc");
  const cdn =
    (h("cf-ray") && "Cloudflare") ||
    (h("x-vercel-id") && "Vercel") ||
    (h("x-nf-request-id") && "Netlify") ||
    (h("x-amz-cf-id") && "CloudFront") ||
    (h("x-served-by").includes("cache") && "Fastly") ||
    null;
  if (altSvc.includes("h3") || cdn) {
    pOps.add(2, "pass", `Edge/protocol modern (${[cdn && `CDN: ${cdn}`, altSvc.includes("h3") && "HTTP/3 advertised"].filter(Boolean).join(", ")})`);
  } else {
    pOps.deduct(2, "warn", "No CDN edge or HTTP/3 (Alt-Svc) header detected", "Put a CDN (e.g. Cloudflare) in front of the origin for HTTP/3 & edge caching.");
  }

  // CORS misconfig check (1 pt)
  const acao = h("access-control-allow-origin");
  const acac = h("access-control-allow-credentials");
  if (acao === "*" && acac.toLowerCase() === "true") {
    pOps.deduct(1, "fail", "Insecure CORS: Access-Control-Allow-Origin: * with Allow-Credentials: true", "Never combine wildcard CORS origin with credentials.");
  } else {
    pOps.add(1, "pass", "No dangerous wildcard+credentials CORS misconfiguration");
  }

  // UTF-8 charset (1 pt)
  const ctHtml = h("content-type").toLowerCase();
  if (ctHtml.includes("utf-8") || /<meta\b[^>]*charset\s*=\s*["']?utf-8/i.test(html)) {
    pOps.add(1, "pass", "UTF-8 character encoding declared");
  } else {
    pOps.deduct(1, "warn", "Missing explicit UTF-8 charset declaration", 'Add <meta charset="utf-8" /> as the first tag in <head>.');
  }

  // Production source map exposure check (1 pt)
  const firstScript = (html.match(/<script\b[^>]*\bsrc\s*=\s*["']([^"']+\.js(?:\?[^"']*)?)["']/i) || [])[1];
  if (firstScript) {
    try {
      const jsAbs = new URL(firstScript, finalUrl.toString()).toString().split("?")[0];
      if (new URL(jsAbs).origin === finalOrigin) {
        const mapRes = await safeFetch(`${jsAbs}.map`, { method: "HEAD", readBody: false, timeoutMs: 4500 });
        if (mapRes.ok && mapRes.res.status === 200) {
          pOps.deduct(1, "warn", `Public JS source map exposed (${new URL(jsAbs).pathname}.map)`, "Disable public .js.map files in production builds (upload privately to error tracker instead).");
        } else {
          pOps.add(1, "pass", "No public JS source maps exposed");
        }
      } else {
        pOps.add(1, "pass", "No first-party source maps exposed");
      }
    } catch {
      pOps.add(1, "pass", "Source map check clean");
    }
  } else {
    pOps.add(1, "pass", "No external first-party JS bundles exposing source maps");
  }
  pillars.push(pOps);

  const totalScore = Math.round(pillars.reduce((s, p) => s + p.score, 0));
  const maxScore = pillars.reduce((s, p) => s + p.max, 0);

  return {
    url: finalUrl.toString(),
    hostname: finalUrl.hostname,
    apex,
    auditedAt: new Date().toISOString(),
    score: totalScore,
    maxScore,
    grade: gradeFromScore(totalScore),
    ttfbMs: ttfb,
    htmlKb,
    tls: tlsInfo,
    dns: {
      a: dnsData.a.length,
      aaaa: dnsData.aaaa.length,
      ns: dnsData.ns.length,
      mx: dnsData.mx.length,
      dkim: dnsData.dkimFound,
      caa: dnsData.caa.length,
    },
    pillars,
  };
}

function printTextReport(report) {
  console.log(`\n======================================================================`);
  console.log(`  SITE-CHECK AUDIT: ${report.url}`);
  console.log(`  SCORE: ${report.score}/${report.maxScore} (${report.grade})  |  TTFB: ${report.ttfbMs}ms  |  HTML: ${report.htmlKb} KB`);
  console.log(`======================================================================\n`);

  for (const p of report.pillars) {
    const pct = Math.round((p.score / p.max) * 100);
    const bar = "#".repeat(Math.round(pct / 10)) + "-".repeat(10 - Math.round(pct / 10));
    console.log(`[${bar}] ${p.name.padEnd(32)} ${String(p.score).padStart(4)}/${p.max}`);
    for (const c of p.checks) {
      const icon = c.status === "pass" ? "  [OK]  " : c.status === "fail" ? "  [FAIL]" : c.status === "warn" ? "  [WARN]" : "  [INFO]";
      const lostTag = c.lost ? ` [-${c.lost} pts]` : "";
      console.log(`${icon} ${c.msg}${lostTag}`);
    }
    if (p.missing.length > 0) {
      console.log(`  -> To reach ${p.max}/${p.max}:`);
      for (const m of p.missing) {
        console.log(`     * [-${m.lost} pts] ${m.fix}`);
      }
    }
    console.log("");
  }
}

function printCompareReport(a, b) {
  console.log(`\n======================================================================`);
  console.log(`  SITE-CHECK COMPARISON`);
  console.log(`  A: ${a.url} -> ${a.score}/100 (${a.grade})`);
  console.log(`  B: ${b.url} -> ${b.score}/100 (${b.grade})`);
  console.log(`======================================================================\n`);
  console.log(`${"Pillar".padEnd(34)} | ${a.hostname.slice(0, 18).padEnd(18)} | ${b.hostname.slice(0, 18).padEnd(18)}`);
  console.log(`${"-".repeat(34)}-+-${"-".repeat(18)}-+-${"-".repeat(18)}`);
  for (let i = 0; i < a.pillars.length; i++) {
    const pa = a.pillars[i];
    const pb = b.pillars[i];
    console.log(
      `${pa.name.padEnd(34)} | ${`${pa.score}/${pa.max}`.padEnd(18)} | ${`${pb.score}/${pb.max}`.padEnd(18)}`
    );
  }
  console.log("");
  printTextReport(a);
  printTextReport(b);
}

function esc(s) {
  return String(s ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function renderHtmlReport(reports) {
  const isCompare = reports.length === 2;
  const title = isCompare
    ? `Site-Check Report: ${reports[0].hostname} vs ${reports[1].hostname}`
    : `Site-Check Report: ${reports[0].hostname}`;

  const colorFor = (pct) => (pct >= 85 ? "#10b981" : pct >= 60 ? "#f59e0b" : "#ef4444");

  const summaryCards = reports
    .map(
      (r) => `
      <div class="score-card">
        <div class="host">${esc(r.hostname)}</div>
        <div class="score-row">
          <span class="big-score">${r.score}</span><span class="max">/100</span>
          <span class="grade" style="background:${colorFor(r.score)}20;color:${colorFor(r.score)}">${esc(r.grade)}</span>
        </div>
        <div class="meta">TTFB ${r.ttfbMs} ms · HTML ${r.htmlKb} KB · TLS ${esc(r.tls?.protocol || "N/A")} · Cert ${r.tls?.daysLeft ?? "?"}d</div>
      </div>`
    )
    .join("");

  const compareTable = isCompare
    ? `
    <h2>Head-to-Head Pillar Comparison</h2>
    <table>
      <thead>
        <tr><th>Pillar</th><th>${esc(reports[0].hostname)}</th><th>${esc(reports[1].hostname)}</th><th>Delta</th></tr>
      </thead>
      <tbody>
        ${reports[0].pillars
          .map((pa, i) => {
            const pb = reports[1].pillars[i];
            const delta = Math.round((pa.score - pb.score) * 10) / 10;
            const dStr = delta > 0 ? `+${delta}` : `${delta}`;
            return `<tr><td><strong>${esc(pa.name)}</strong></td><td>${pa.score}/${pa.max}</td><td>${pb.score}/${pb.max}</td><td>${dStr}</td></tr>`;
          })
          .join("")}
      </tbody>
    </table>`
    : "";

  const detailBlocks = reports
    .map(
      (r) => `
      <section class="site-section">
        <h2>${esc(r.hostname)} — Detailed 10-Pillar Breakdown (${r.score}/100, ${esc(r.grade)})</h2>
        ${r.pillars
          .map((p) => {
            const pct = Math.round((p.score / p.max) * 100);
            const missingHtml = p.missing.length
              ? `<div class="missing-box"><strong>Missing points to reach ${p.max}/${p.max}:</strong><ul>${p.missing
                  .map((m) => `<li><span class="pts">-${m.lost} pts</span> ${esc(m.fix)}</li>`)
                  .join("")}</ul></div>`
              : "";
            return `
            <div class="pillar">
              <div class="pillar-head">
                <span class="pillar-name">${esc(p.name)}</span>
                <span class="pillar-score" style="color:${colorFor(pct)}">${p.score} / ${p.max}</span>
              </div>
              <div class="bar-bg"><div class="bar-fill" style="width:${pct}%;background:${colorFor(pct)}"></div></div>
              <ul class="checks">
                ${p.checks
                  .map(
                    (c) =>
                      `<li class="${c.status}"><span class="tag">${c.status.toUpperCase()}</span> ${esc(c.msg)}${
                        c.lost ? ` <strong>[-${c.lost} pts]</strong>` : ""
                      }</li>`
                  )
                  .join("")}
              </ul>
              ${missingHtml}
            </div>`;
          })
          .join("")}
      </section>`
    )
    .join("");

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>${esc(title)}</title>
  <style>
    * { box-sizing: border-box; }
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, sans-serif; color: #111827; background: #f9fafb; margin: 0; padding: 32px 20px; line-height: 1.5; }
    .wrap { max-width: 920px; margin: 0 auto; background: #fff; border: 1px solid #e5e7eb; border-radius: 14px; padding: 36px; }
    .topbar { display: flex; justify-content: space-between; align-items: flex-start; gap: 16px; border-bottom: 1px solid #e5e7eb; padding-bottom: 20px; margin-bottom: 24px; }
    h1 { margin: 0; font-size: 22px; letter-spacing: -0.02em; }
    .sub { color: #6b7280; font-size: 13px; margin-top: 4px; }
    .print-btn { background: #111827; color: #fff; border: 0; border-radius: 8px; padding: 9px 14px; font-size: 13px; font-weight: 500; cursor: pointer; }
    .cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 16px; margin-bottom: 28px; }
    .score-card { border: 1px solid #e5e7eb; border-radius: 10px; padding: 18px; background: #fafafa; }
    .host { font-weight: 600; font-size: 14px; color: #374151; }
    .score-row { display: flex; align-items: baseline; gap: 8px; margin: 8px 0; }
    .big-score { font-size: 38px; font-weight: 700; letter-spacing: -0.03em; }
    .max { color: #6b7280; font-size: 15px; }
    .grade { margin-left: auto; font-weight: 700; font-size: 14px; padding: 4px 10px; border-radius: 999px; }
    .meta { font-size: 12px; color: #6b7280; font-family: ui-monospace, monospace; }
    h2 { font-size: 16px; margin: 28px 0 14px; border-bottom: 1px solid #e5e7eb; padding-bottom: 6px; }
    table { width: 100%; border-collapse: collapse; font-size: 13.5px; margin-bottom: 20px; }
    th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid #e5e7eb; }
    th { background: #f9fafb; font-weight: 600; color: #4b5563; }
    .pillar { border: 1px solid #e5e7eb; border-radius: 10px; padding: 14px 16px; margin-bottom: 14px; break-inside: avoid; }
    .pillar-head { display: flex; justify-content: space-between; font-weight: 600; font-size: 14px; margin-bottom: 6px; }
    .bar-bg { height: 6px; background: #e5e7eb; border-radius: 999px; overflow: hidden; margin-bottom: 10px; }
    .bar-fill { height: 100%; border-radius: 999px; }
    .checks { list-style: none; padding: 0; margin: 0; font-size: 13px; }
    .checks li { padding: 3px 0; }
    .tag { display: inline-block; font-size: 10px; font-weight: 700; padding: 1px 6px; border-radius: 4px; margin-right: 6px; font-family: ui-monospace, monospace; }
    .pass .tag { background: #d1fae5; color: #065f46; }
    .warn .tag { background: #fef3c7; color: #92400e; }
    .fail .tag { background: #fee2e2; color: #991b1b; }
    .info .tag { background: #e5e7eb; color: #374151; }
    .missing-box { margin-top: 10px; background: #fffbeb; border: 1px solid #fde68a; border-radius: 8px; padding: 10px 12px; font-size: 12.5px; }
    .missing-box ul { margin: 6px 0 0 18px; padding: 0; }
    .pts { font-family: ui-monospace, monospace; font-weight: 700; color: #b45309; }
    @media print {
      body { background: #fff; padding: 0; }
      .wrap { border: 0; padding: 0; }
      .print-btn { display: none; }
    }
  </style>
</head>
<body>
  <div class="wrap">
    <div class="topbar">
      <div>
        <h1>${esc(title)}</h1>
        <div class="sub">Generated by site-check v1.0 · ${esc(new Date().toUTCString())}</div>
      </div>
      <button class="print-btn" onclick="window.print()">Print / Save as PDF</button>
    </div>
    <div class="cards">${summaryCards}</div>
    ${compareTable}
    ${detailBlocks}
  </div>
</body>
</html>`;
}

// =========================================================================
// CLI Entrypoint
// =========================================================================
const args = process.argv.slice(2);
if (args.length === 0 || args.includes("--help") || args.includes("-h")) {
  console.log(`site-check — 10-pillar live website security, TLS, DNS, performance & launch auditor

Usage:
  node audit.mjs <url> [options]

Options:
  --compare <url2>    Compare two URLs side by side
  --report <file>     Save a print-ready HTML/PDF executive report
  --json              Output raw JSON
  --no-links          Skip internal/external link & asset crawl
  --no-probe          Skip sensitive file exposure probe (/.env, /.git/HEAD, etc.)
`);
  process.exit(0);
}

const jsonMode = args.includes("--json");
const noLinks = args.includes("--no-links");
const noProbe = args.includes("--no-probe");

const skipIdx = new Set();
let compareUrl = null;
let reportFile = null;

for (let i = 0; i < args.length; i++) {
  if (args[i] === "--compare" && args[i + 1]) {
    compareUrl = args[i + 1];
    skipIdx.add(i);
    skipIdx.add(i + 1);
  } else if (args[i] === "--report" && args[i + 1]) {
    reportFile = args[i + 1];
    skipIdx.add(i);
    skipIdx.add(i + 1);
  } else if (args[i].startsWith("--")) {
    skipIdx.add(i);
  }
}

const primaryUrl = args.find((_, i) => !skipIdx.has(i));
if (!primaryUrl) {
  console.error("Error: Please provide a URL to audit.");
  process.exit(1);
}

try {
  const opts = { noLinks, noProbe };
  const results = compareUrl
    ? await Promise.all([auditSite(primaryUrl, opts), auditSite(compareUrl, opts)])
    : [await auditSite(primaryUrl, opts)];

  if (reportFile) {
    const outPath = path.resolve(reportFile);
    fs.mkdirSync(path.dirname(outPath), { recursive: true });
    fs.writeFileSync(outPath, renderHtmlReport(results), "utf8");
    if (!jsonMode) console.log(`Saved HTML/PDF report -> ${outPath}`);
  }

  if (jsonMode) {
    console.log(JSON.stringify(results.length === 1 ? results[0] : { comparison: results }, null, 2));
  } else if (results.length === 2) {
    printCompareReport(results[0], results[1]);
  } else {
    printTextReport(results[0]);
  }
} catch (err) {
  console.error(`Audit failed: ${err.message}`);
  process.exit(1);
}
