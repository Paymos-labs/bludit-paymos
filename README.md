# Paymos Crypto Payments for Bludit 3.x

Zero-dependency PHP 8.1+ plugin for **Bludit 3.15 / 3.16** that connects your Bludit site to [Paymos](https://paymos.io), a custodial crypto payment processor with unified double-entry merchant balances per asset.

## Features

- **Zero external dependencies**: Pure PHP 8.1+ standard library (`hash`, `hash_hmac`, `hash_equals`, `curl` with native `stream_context_create` fallback). No Composer install step required on your Bludit host.
- **Supported assets & networks**:
  - **4 stablecoins** (`USDT`, `USDC`, `USD1`, `DAI` — 2 invoice decimal places) and **1 gold-backed asset** (`XAUT` — 6 invoice decimal places).
  - **13 mainnet deposit networks** (`TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `SUI`, `PLASMA`) and **11 withdrawal networks** (`NEAR` and `SUI` are deposit-only).
  - **45 ISO 4217 fiat pricing currencies** (4 zero-decimal, 2 three-decimal, 39 two-decimal).
- **Safe checkout shortcodes**: Embed hosted Paymos checkout links inside any Bludit page or post:
  - `[paymos invoice="inv_74BPZFhr9qy9Uz2fbRkdJX"]`
  - `[paymos url="https://checkout.paymos.io/invoice/inv_74BPZFhr9qy9Uz2fbRkdJX" label="Pay with Paymos"]`
  - Every URL is strictly verified against `https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}` (`^[A-Za-z0-9_-]{1,128}$`) and HTML-escaped before rendering.
- **Canonical Merchant API signing**:
  - Uses the single shared API host `https://api.paymos.io` for both **Sandbox** (`pk_test_*`) and **Production** (`pk_live_*`).
  - Signs requests with `Authorization: HMAC-SHA256 {api_key}:{base64_signature}` and `X-Request-Timestamp: {unix_seconds}` (empty body hashes to `""`).
- **Hardened webhook handler**:
  - Intercepts incoming POST requests at your configured webhook path (default `/paymos/webhook`).
  - Verifies raw UTF-8 request bytes against `X-Webhook-Signature` (`t={unix},v1={64-lower-hex}`) in constant time across primary and optional previous rotation secrets without early exit.
  - Emits RFC 9457 `ProblemDetails` (`application/problem+json; charset=utf-8`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`) with zero exception, stack trace, or secret leakage.
- **Localized admin UI**: Ships with natural English (`en`), German (`de`), Spanish (`es`), and Russian (`ru`) language bundles.

## Pricing

- **Incoming processing**: 1.0% standard per settled incoming transfer (configurable 0–100% payer pass-through); high-volume merchants may qualify for a reduced rate of 0.3% on request.
- **Withdrawals**: 0% Paymos withdrawal commission (disclosed subsidised network fee only).
- See full details on [Paymos Pricing](https://paymos.io/pricing).

## Installation

1. Download `paymos-1.0.0.zip` from the releases page (or build it with `./scripts/build-release.sh`).
2. Extract the `paymos/` folder into your Bludit `bl-plugins/` directory so `bl-plugins/paymos/plugin.php` exists.
3. Open **Bludit Admin → Plugins**, activate **Paymos Crypto Payments**, and click **Settings**.
4. Configure your **Paymos API Key** (`pk_test_*` for Sandbox or `pk_live_*` for Production), **API Secret**, **Project ID**, and **Webhook Secret** (`whsec_*`).
5. Save settings (stored secrets are never echoed back into the settings HTML form).

## Usage

### Shortcodes

Add a checkout button to any Bludit page or post:

```text
[paymos invoice="inv_74BPZFhr9qy9Uz2fbRkdJX"]
[paymos invoice="inv_74BPZFhr9qy9Uz2fbRkdJX" label="Pay 25 USD" class="my-cta"]
[paymos url="https://checkout.paymos.io/invoice/inv_74BPZFhr9qy9Uz2fbRkdJX"]
```

### Creating Invoices from PHP Themes or Plugins

```php
<?php
$paymos = getPlugin('pluginPaymos');
if ($paymos && $paymos->installed()) {
    $invoice = $paymos->createInvoice([
        'amount'            => '47.00',
        'currency'          => 'USD',
        'external_order_id' => 'order-1001',
    ]);
    echo $paymos->renderCheckoutButton($invoice['payment_url'], 'Pay Now');
}
```

### Handling Verified Webhooks

Register a callback in a companion Bludit plugin (inside `beforeAll()` or an earlier-loaded `beforeSiteLoad()` hook — note that theme files load after `beforeSiteLoad()` in Bludit 3.x):

```php
<?php
$GLOBALS['paymosWebhookCallback'] = static function (array $event): void {
    if (($event['event_type'] ?? '') === 'invoice.paid') {
        $invoiceId = (string) ($event['data']['invoice_id'] ?? '');
        // Fulfill order idempotently using $event['event_id'] and $invoiceId
    }
};
```

Configure your webhook endpoint URL (`https://your-site.example/paymos/webhook`) in the Paymos Merchant Dashboard. All deliveries are verified using `X-Webhook-Signature` before JSON decoding.

## Testing & Verification

Run the standalone zero-dependency test suite (covers all 20/20 Paymos SDK conformance vectors plus security, redaction, catalog, shortcode, settings form, and webhook HTTP tests):

```bash
php tests/run_tests.php
```

Build a clean deterministic release zip containing only `paymos/` runtime files:

```bash
bash scripts/build-release.sh
```

## Documentation & Legal

- [Paymos Overview](https://paymos.io/docs/overview)
- [Server SDKs](https://paymos.io/docs/server-sdks)
- [Webhooks Overview](https://paymos.io/docs/webhooks)
- [Webhook Verification](https://paymos.io/docs/webhooks/verify)
- [Supported Currencies & Networks](https://paymos.io/docs/supported-currencies)
- [Sandbox Testing](https://paymos.io/docs/testing)
- [Error Codes](https://paymos.io/docs/errors/codes)
- [Terms of Service](https://paymos.io/terms)
- [Privacy Policy](https://paymos.io/privacy)

## License

MIT License. Copyright (c) 2026 Paymos Labs.
