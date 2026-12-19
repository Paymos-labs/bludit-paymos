# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 1.0.x   | Yes       |

## Security Design Highlights

- **Constant-time webhook verification**: `X-Webhook-Signature` is validated against exact raw UTF-8 bytes before JSON decoding, evaluating every `(secret, v1)` pair across primary and optional rotation secrets with `hash_equals()` and no early exit.
- **Strict checkout URL allowlist**: Shortcodes and API responses only accept `https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}` (`^[A-Za-z0-9_-]{1,128}$`).
- **SSRF & redirect protection**: Non-loopback API calls enforce HTTPS with TLS peer/host verification and disable redirects (`CURLOPT_FOLLOWLOCATION => false`).
- **Secret isolation**: Stored API and webhook secrets are never rendered back into Bludit admin HTML inputs, and all error paths scrub credentials and emit RFC 9457 Problem Details without raw exception messages or stack traces.

## Reporting a Vulnerability

Please report security vulnerabilities privately to **security@paymos.io** rather than opening a public GitHub issue.

Include:
- Affected plugin version, Bludit version, and PHP version
- Minimal reproduction steps or proof of concept
- Sanitized logs only (never include live `pk_live_*`, `sk_live_*`, `rk_live_*`, or `whsec_*` credentials)

We will acknowledge receipt and coordinate remediation promptly.
