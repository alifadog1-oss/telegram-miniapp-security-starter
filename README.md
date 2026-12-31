# Telegram Mini App security starter (Cloudflare Worker)

A minimal, independent example for an **allowlisted, private** Telegram Mini App. No real records, credentials, external database, or bot configuration are included. The only publicly available content is a generic launch screen and its bootstrap JavaScript; the sample private response is behind authentication. This is a starting point, not a certified production security product.

## Local setup

1. Install Node.js 22+ and Wrangler 4 (e.g. `npm install --save-dev wrangler@4` after reviewing the package).
2. Run `npm test` (no external test dependencies).
3. Copy `.dev.vars.example` to `.dev.vars`. Enter your own BotFather token, an independent random session-signing secret, and a comma-separated list of numeric Telegram user IDs (no spaces). Generate the signing secret locally with `node -e "console.log(require('node:crypto').randomBytes(32).toString('base64url'))"`. Never commit these values. Do not paste them into a chat or issue.
4. Run `npm run dev`. Outside Telegram the page intentionally denies access; the tests use synthetic signed launch data. A real Telegram WebView requires HTTPS and a configured bot; never use an unsigned debug bypass.

## Deploy to an isolated environment

- Review `wrangler.toml`, choose a unique Worker name, sign in to your own Cloudflare account, and configure these three Worker secrets using Wrangler: `BOT_TOKEN`, `SESSION_SECRET`, `ALLOWED_USER_IDS` (one `npx wrangler secret put NAME` per secret). Set up the secrets before serving real data; unset or invalid configuration returns 503.
- Deploy using `npm run deploy` only when authorized. Configure the HTTPS Mini App URL in BotFather. Test once from an allowlisted Telegram account and once from a non-allowlisted one, plus a normal browser. This example has no real-data write endpoint and does not send messages.
- Before going live, scope Cloudflare account permissions, review preview URLs, routes, cache rules, WAF/rate limits, request logging and retention, rotate test secrets and use a separate production bot. Do not put private files on publicly served static assets, storage buckets or alternate routes.

## What happens

1. Telegram's official JavaScript is loaded over HTTPS. It provides signed launch data; `initDataUnsafe` is not trusted.
2. Browser POSTs raw launch data same-origin to `/api/session`. The Worker rejects duplicates, malformed encoding, oversize payloads and unexpected origin. Telegram's two-stage HMAC-SHA256 is checked using Web Crypto verification; data is accepted only within five minutes (30 seconds future-clock tolerance).
3. The Telegram user ID is checked against a strict server-side list. One Durable Object per verified launch hash consumes it atomically. An alarm clears the marker after the launch can no longer be accepted. Reopening from Telegram is required after a consumed or expired launch; failed post-consumption requests are not retried automatically.
4. A random-nonce, independently HMAC-signed, five-minute bearer session is returned. It stays in JS memory, not cookies, storage or URLs. Every private read verifies the token and rechecks the allowlist. The status response contains no user details. The bearer token is signed, not encrypted: do not place sensitive claims in it.
5. All responses prohibit caching, use a restrictive content security policy and avoid logging launch data, tokens or user records. Unknown paths deny by default; only routes explicitly coded are served.

## Threat model and remaining work

- A stolen unused launch string can be used first by a thief; a stolen bearer token can be replayed until expiry. HMAC is authentication, not confidentiality. Use HTTPS, prevent XSS, do not log secrets, and keep sessions short. For sensitive **mutations**, require fresh authorization/unique request IDs and durable atomic idempotency per action; no mutation endpoints exist here. For instant per-session revocation or multi-device sessions, implement server-managed session storage.
- The external Telegram script is a trusted dependency; review changes and Telegram WebView framing requirements. WebView restrictions vary; test desktop, mobile and web clients. No unrestricted CORS. Only same-origin browser session exchange is allowed.
- Durable Object storage contains a used flag under a derived object identifier, not the original launch payload. Allowlist values and signed tokens can contain personal identifiers; minimize retention and never expose them. Cloudflare platform traces/account configuration and backup retention are separate from the application and must be reviewed.
- Add per-resource authorization as data is introduced, input/schema validation, abuse rate limits, monitoring without personal payloads, secret rotation, explicit privacy notice, data retention rules and jurisdiction-appropriate legal review. Do not use this minimal sample for high-stakes sensitive data without an independent audit.
- Node tests exercise pure Web Crypto and Worker routing with a simulated transactional namespace; they do not substitute for Cloudflare runtime integration, deployed TLS/WAF tests or real Telegram launch tests.

## Official references

- [Telegram Mini Apps: validating initData](https://core.telegram.org/bots/webapps#validating-data-received-via-the-mini-app)
- [Cloudflare Workers secrets](https://developers.cloudflare.com/workers/configuration/secrets/)
- [SQLite-backed Durable Object storage](https://developers.cloudflare.com/durable-objects/api/sqlite-storage-api/)
- [Cloudflare Durable Object TTL example](https://developers.cloudflare.com/durable-objects/examples/durable-object-ttl/)

## License

Original example code and docs: MIT. Telegram and Cloudflare are third-party services with their own terms. No affiliation implied.
