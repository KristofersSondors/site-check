#!/usr/bin/env node
/**
 * site-check fix generator — outputs drop-in security headers, DNS records (SPF/DMARC/CAA),
 * and RFC 9116 /.well-known/security.txt for any domain.
 *
 * Usage:
 *   node fix.mjs example.com --platform cloudflare --email security@example.com
 *   node fix.mjs example.com --platform nginx|vercel|nextjs|cloudflare --no-mail
 */

const args = process.argv.slice(2);
if (args.length === 0 || args.includes("--help") || args.includes("-h")) {
  console.log(`site-check fix — generate drop-in security headers, DNS records & security.txt

Usage:
  node fix.mjs <domain> [options]

Options:
  --platform <name>   cloudflare (default) | nginx | vercel | nextjs
  --email <addr>      Security/DMARC contact email (default: security@<domain>)
  --no-mail           Generate strict no-mail SPF (-all) & DMARC (p=reject) records
`);
  process.exit(0);
}

const getOpt = (flag, fallback = null) => {
  const i = args.indexOf(flag);
  return i !== -1 && args[i + 1] ? args[i + 1] : fallback;
};

const rawDomain = args.find((a, i) => !a.startsWith("--") && !["--platform", "--email"].includes(args[i - 1]));
if (!rawDomain) {
  console.error("Error: Please provide a domain name (e.g. example.com).");
  process.exit(1);
}

const domain = rawDomain.replace(/^https?:\/\//i, "").replace(/\/.*$/, "").replace(/^www\./i, "").toLowerCase();
const platform = (getOpt("--platform", "cloudflare") || "cloudflare").toLowerCase();
const email = getOpt("--email", `security@${domain}`);
const noMail = args.includes("--no-mail");

const expiresDate = new Date(Date.now() + 365 * 86400000).toISOString();

const headers = [
  ["Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload"],
  ["Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com data:; img-src 'self' data: https:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"],
  ["X-Content-Type-Options", "nosniff"],
  ["X-Frame-Options", "DENY"],
  ["Referrer-Policy", "strict-origin-when-cross-origin"],
  ["Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()"],
  ["Cross-Origin-Opener-Policy", "same-origin"],
  ["Cross-Origin-Resource-Policy", "same-origin"],
];

console.log(`# site-check starter fixes for ${domain} (platform: ${platform})\n`);

console.log(`## 1. HTTP Security Headers (${platform})`);
if (platform === "cloudflare") {
  console.log("Save as `_headers` in your Cloudflare Pages/Workers static assets root:\n");
  console.log("/*");
  for (const [k, v] of headers) console.log(`  ${k}: ${v}`);
} else if (platform === "nginx") {
  console.log("Add inside your Nginx `server { ... }` block:\n");
  console.log("server_tokens off;");
  for (const [k, v] of headers) console.log(`add_header ${k} "${v}" always;`);
} else if (platform === "vercel") {
  console.log("Save or merge into `vercel.json`:\n");
  console.log(
    JSON.stringify(
      {
        headers: [
          {
            source: "/(.*)",
            headers: headers.map(([key, value]) => ({ key, value })),
          },
        ],
      },
      null,
      2
    )
  );
} else if (platform === "nextjs") {
  console.log("Add `headers()` to `next.config.mjs`:\n");
  console.log(`const securityHeaders = ${JSON.stringify(headers.map(([key, value]) => ({ key, value })), null, 2)};\n`);
  console.log(`export default {\n  poweredByHeader: false,\n  async headers() {\n    return [{ source: "/(.*)", headers: securityHeaders }];\n  },\n};`);
}

console.log("\n## 2. DNS & Email Auth Records");
if (noMail) {
  console.log(`TXT   @             "v=spf1 -all"`);
  console.log(`TXT   _dmarc        "v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s; rua=mailto:${email}"`);
} else {
  console.log(`TXT   @             "v=spf1 include:_spf.google.com ~all"   # replace with your mail provider`);
  console.log(`TXT   _dmarc        "v=DMARC1; p=quarantine; pct=100; rua=mailto:${email}"`);
}
console.log(`CAA   @             0 issue "letsencrypt.org"`);
console.log(`CAA   @             0 issue "pki.goog"`);
console.log(`CAA   @             0 iodef "mailto:${email}"`);

console.log("\n## 3. /.well-known/security.txt (RFC 9116)");
console.log(`Contact: mailto:${email}`);
console.log(`Expires: ${expiresDate}`);
console.log(`Preferred-Languages: en`);
console.log(`Canonical: https://${domain}/.well-known/security.txt`);
