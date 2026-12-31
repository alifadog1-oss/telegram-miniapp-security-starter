---
name: telegram-miniapp-security
description: Build or review a private Telegram Mini App on Cloudflare Workers with server-side HMAC authentication, strict allowlists, protected resources, replay controls and privacy checks.
---
# Private Telegram Mini App security
Use for designing, implementing and reviewing private Telegram Web Apps. Adapt to the actual application, do not introduce a login bypass for debugging.

1. Map public bootstrap assets, private endpoints and storage. Only a generic shell may be public. Keep protected files off public static hosting and direct storage URLs.
2. Validate raw Telegram initData server-side using the documented bot-token HMAC derivation and cryptographic verification. Reject duplicate fields, malformed encoding, unknown identity formats, stale timestamps and excess future skew. Never rely on initDataUnsafe, query user IDs or client role flags.
3. Authorize the validated numeric ID against a strict server-side allowlist. Reject missing configuration or failed dependencies. Where roles and resources differ, enforce authorization separately at each route.
4. Exchange launch data once for a short-lived, independently signed bearer session; consume a canonical verified fingerprint with atomic strongly consistent state and expire it. Never use eventually consistent KV as the replay lock. Bearer tokens themselves are replayable until expiry; sensitive changes require durable action idempotency and fresh authorization. Keep session tokens in memory, never in URLs.
5. Use secret bindings; never commit tokens or actual IDs, expose secrets to client code, or log raw auth data. Minimize personally identifiable information. Disable caching of private responses, enforce HTTPS, strong CSP and narrow same-origin requests; review third-party script trust. Do not serve data from unprotected alternate routes.
6. Test valid signature, tampering, malformed/duplicate/expired/future launch, missing configuration, unauthorized identity, replays including concurrent requests, bearer expiry and revocation, anonymous and cross-origin requests, cache headers, unprotected asset paths, and dependency failures. Test in actual staging Workers and real Telegram clients before any production deployment.
7. Preserve original files; do not change production data or deploy without explicit authorization. Use generated synthetic fixtures and safe placeholders.

Reference code and README in the accompanying project demonstrate one approach. Verify current platform APIs using the official documents:
- https://core.telegram.org/bots/webapps#validating-data-received-via-the-mini-app
- https://developers.cloudflare.com/durable-objects/api/sqlite-storage-api/
- https://developers.cloudflare.com/workers/configuration/secrets/
