<?php

/**
 * Paymos Crypto Payments plugin for Bludit 3.x.
 *
 * @link    https://paymos.io/docs/overview
 * @license https://opensource.org/licenses/MIT MIT License
 *
 * SPDX-License-Identifier: MIT
 */

declare(strict_types=1);

// Scoped lazy autoloader for Paymos\Bludit\* classes.
// CRITICAL for Bludit 3.x bl-kernel/boot/rules/60.plugins.php: Bludit diffs
// get_declared_classes() right after include_once('plugin.php') and instantiates
// EVERY newly declared class as a Plugin. No helper class may be eagerly loaded here.
spl_autoload_register(static function (string $class): void {
    static $classMap = [
        'Paymos\\Bludit\\PaymosCatalog'      => __DIR__ . '/src/PaymosCatalog.php',
        'Paymos\\Bludit\\PaymosSecurity'     => __DIR__ . '/src/PaymosSecurity.php',
        'Paymos\\Bludit\\PaymosSigning'      => __DIR__ . '/src/PaymosSigning.php',
        'Paymos\\Bludit\\PaymosWebhook'      => __DIR__ . '/src/PaymosWebhook.php',
        'Paymos\\Bludit\\PaymosClient'       => __DIR__ . '/src/PaymosClient.php',
        'Paymos\\Bludit\\PaymosApiException' => __DIR__ . '/src/PaymosClient.php',
    ];

    if (isset($classMap[$class]) && is_file($classMap[$class])) {
        require_once $classMap[$class];
    }
});

use Paymos\Bludit\PaymosCatalog;
use Paymos\Bludit\PaymosClient;
use Paymos\Bludit\PaymosSecurity;
use Paymos\Bludit\PaymosSigning;
use Paymos\Bludit\PaymosWebhook;

if (!class_exists('Plugin')) {
    return;
}

/**
 * Bludit 3.x plugin for Paymos custodial crypto payment processing.
 *
 * Supports:
 * - Safe checkout button shortcodes:
 *     [paymos invoice="inv_..."]
 *     [paymos url="https://checkout.paymos.io/invoice/..."]
 * - Signed Merchant API invoice creation via https://api.paymos.io
 * - Constant-time X-Webhook-Signature verification with primary + previous secret rotation
 * - RFC 9457 Problem Details error responses with zero secret or exception leakage
 */
class pluginPaymos extends Plugin
{
    /** @var callable(array<string, mixed>): void|null */
    private $webhookHandler = null;

    /**
     * Initialize plugin database fields with safe defaults.
     *
     * @return void
     */
    public function init()
    {
        $this->dbFields = [
            'apiKey'                => '',
            'apiSecret'             => '',
            'projectId'             => '',
            'webhookSecret'         => '',
            'previousWebhookSecret' => '',
            'baseUrl'               => PaymosCatalog::DEFAULT_BASE_URL,
            'webhookPath'           => '/paymos/webhook',
            'webhookTolerance'      => (string) PaymosWebhook::DEFAULT_TOLERANCE_SECONDS,
            'defaultCurrency'       => 'USD',
            'buttonLabel'           => 'Pay with Paymos',
        ];
    }

    /**
     * Register a PHP callback invoked after a webhook passes signature and envelope verification.
     *
     * @param callable(array<string, mixed>): void|null $handler
     */
    public function setWebhookHandler(?callable $handler): void
    {
        $this->webhookHandler = $handler;
    }

    /**
     * Render the Bludit admin plugin settings form.
     *
     * Secret values (apiSecret, webhookSecret, previousWebhookSecret) are NEVER echoed
     * back into HTML input values; administrators see a safe configured/not-configured
     * indicator and leave secret fields blank to preserve existing values.
     *
     * @return string
     */
    public function form()
    {
        $apiKey = $this->readSetting('apiKey');
        $projectId = $this->readSetting('projectId');
        $baseUrl = $this->readSetting('baseUrl', PaymosCatalog::DEFAULT_BASE_URL);
        $webhookPath = $this->readSetting('webhookPath', '/paymos/webhook');
        $webhookTolerance = $this->readSetting('webhookTolerance', (string) PaymosWebhook::DEFAULT_TOLERANCE_SECONDS);
        $defaultCurrency = strtoupper($this->readSetting('defaultCurrency', 'USD'));
        if (!PaymosCatalog::isSupportedPricingCurrency($defaultCurrency)) {
            $defaultCurrency = 'USD';
        }
        $buttonLabel = $this->readSetting('buttonLabel', 'Pay with Paymos');

        $hasApiSecret = $this->readSetting('apiSecret') !== '';
        $hasWebhookSecret = $this->readSetting('webhookSecret') !== '';
        $hasPreviousWebhookSecret = $this->readSetting('previousWebhookSecret') !== '';

        $esc = static fn(string $value): string => PaymosSecurity::escapeHtml($value);
        $t = fn(string $key, string $fallback): string => $esc($this->lang($key, $fallback));

        $configuredBadge = '<span class="badge badge-success" style="margin-left:6px;">'
            . $t('paymos-status-configured', 'Configured')
            . '</span>';
        $notConfiguredBadge = '<span class="badge badge-secondary" style="margin-left:6px;">'
            . $t('paymos-status-not-configured', 'Not configured')
            . '</span>';

        $secretPlaceholder = $t('paymos-secret-placeholder', 'Leave blank to keep existing secret');

        $html = '';
        $html .= '<div class="alert alert-light border" role="alert">';
        $html .= '<strong>' . $t('paymos-intro-title', 'Paymos Crypto Payments') . '</strong><br>';
        $html .= $t(
            'paymos-intro-body',
            'Accept 4 stablecoins (USDT, USDC, USD1, DAI) and gold-backed XAUT across 13 mainnet networks. Sandbox (pk_test_*) and Production (pk_live_*) share https://api.paymos.io.'
        );
        $html .= ' <a href="https://paymos.io/docs/overview" target="_blank" rel="noopener noreferrer">'
            . $t('paymos-docs-link', 'Documentation') . '</a>';
        $html .= '</div>';

        // Public / Payment API Key
        $html .= '<div class="form-group">';
        $html .= '<label for="jspaymosApiKey">' . $t('paymos-api-key-label', 'Paymos API Key (Public Key)') . '</label>';
        $html .= '<input id="jspaymosApiKey" name="apiKey" type="text" class="form-control" autocomplete="off" spellcheck="false" placeholder="pk_live_... / pk_test_..." value="' . $esc($apiKey) . '">';
        $html .= '<span class="tip">' . $t('paymos-api-key-tip', 'Payment API key (pk_live_* for Production or pk_test_* for Sandbox).') . '</span>';
        $html .= '</div>';

        // API Secret (never pre-filled in HTML)
        $html .= '<div class="form-group">';
        $html .= '<label for="jspaymosApiSecret">' . $t('paymos-api-secret-label', 'Paymos API Secret')
            . ($hasApiSecret ? $configuredBadge : $notConfiguredBadge) . '</label>';
        $html .= '<input id="jspaymosApiSecret" name="apiSecret" type="password" class="form-control" autocomplete="new-password" value="" placeholder="' . $secretPlaceholder . '">';
        if ($hasApiSecret) {
            $html .= '<div class="form-check mt-1">';
            $html .= '<input class="form-check-input" type="checkbox" id="jsclearApiSecret" name="clearApiSecret" value="1">';
            $html .= '<label class="form-check-label" for="jsclearApiSecret">' . $t('paymos-clear-secret', 'Clear stored secret') . '</label>';
            $html .= '</div>';
        }
        $html .= '<span class="tip">' . $t('paymos-api-secret-tip', 'Secret used to compute HMAC-SHA256 request signatures. Never echoed back into the form.') . '</span>';
        $html .= '</div>';

        // Project ID
        $html .= '<div class="form-group">';
        $html .= '<label for="jspaymosProjectId">' . $t('paymos-project-id-label', 'Project ID') . '</label>';
        $html .= '<input id="jspaymosProjectId" name="projectId" type="text" class="form-control" autocomplete="off" spellcheck="false" placeholder="prj_..." value="' . $esc($projectId) . '">';
        $html .= '<span class="tip">' . $t('paymos-project-id-tip', 'Default Paymos project identifier used when creating invoices.') . '</span>';
        $html .= '</div>';

        // Primary Webhook Secret (never pre-filled in HTML)
        $html .= '<div class="form-group">';
        $html .= '<label for="jspaymosWebhookSecret">' . $t('paymos-webhook-secret-label', 'Webhook Secret')
            . ($hasWebhookSecret ? $configuredBadge : $notConfiguredBadge) . '</label>';
        $html .= '<input id="jspaymosWebhookSecret" name="webhookSecret" type="password" class="form-control" autocomplete="new-password" value="" placeholder="' . $secretPlaceholder . '">';
        if ($hasWebhookSecret) {
            $html .= '<div class="form-check mt-1">';
            $html .= '<input class="form-check-input" type="checkbox" id="jsclearWebhookSecret" name="clearWebhookSecret" value="1">';
            $html .= '<label class="form-check-label" for="jsclearWebhookSecret">' . $t('paymos-clear-secret', 'Clear stored secret') . '</label>';
            $html .= '</div>';
        }
        $html .= '<span class="tip">' . $t('paymos-webhook-secret-tip', 'Primary signing secret (whsec_...) used to verify X-Webhook-Signature headers.') . '</span>';
        $html .= '</div>';

        // Previous Webhook Secret (for zero-downtime secret rotation; never pre-filled)
        $html .= '<div class="form-group">';
        $html .= '<label for="jspaymosPrevWebhookSecret">' . $t('paymos-prev-webhook-secret-label', 'Previous Webhook Secret (Rotation)')
            . ($hasPreviousWebhookSecret ? $configuredBadge : $notConfiguredBadge) . '</label>';
        $html .= '<input id="jspaymosPrevWebhookSecret" name="previousWebhookSecret" type="password" class="form-control" autocomplete="new-password" value="" placeholder="' . $secretPlaceholder . '">';
        if ($hasPreviousWebhookSecret) {
            $html .= '<div class="form-check mt-1">';
            $html .= '<input class="form-check-input" type="checkbox" id="jsclearPrevWebhookSecret" name="clearPreviousWebhookSecret" value="1">';
            $html .= '<label class="form-check-label" for="jsclearPrevWebhookSecret">' . $t('paymos-clear-secret', 'Clear stored secret') . '</label>';
            $html .= '</div>';
        }
        $html .= '<span class="tip">' . $t('paymos-prev-webhook-secret-tip', 'Optional previous secret accepted during webhook secret rotation.') . '</span>';
        $html .= '</div>';

        // API Base URL
        $html .= '<div class="form-group">';
        $html .= '<label for="jspaymosBaseUrl">' . $t('paymos-base-url-label', 'API Base URL') . '</label>';
        $html .= '<input id="jspaymosBaseUrl" name="baseUrl" type="url" class="form-control" autocomplete="off" spellcheck="false" value="' . $esc($baseUrl) . '">';
        $html .= '<span class="tip">' . $t('paymos-base-url-tip', 'Default: https://api.paymos.io (HTTPS required; private and loopback addresses are blocked).') . '</span>';
        $html .= '</div>';

        // Webhook Endpoint Path
        $html .= '<div class="form-group">';
        $html .= '<label for="jspaymosWebhookPath">' . $t('paymos-webhook-path-label', 'Webhook Endpoint Path') . '</label>';
        $html .= '<input id="jspaymosWebhookPath" name="webhookPath" type="text" class="form-control" autocomplete="off" spellcheck="false" value="' . $esc($webhookPath) . '">';
        $html .= '<span class="tip">' . $t('paymos-webhook-path-tip', 'Relative URL path on this Bludit site that receives Paymos webhook POST deliveries.') . '</span>';
        $html .= '</div>';

        // Webhook Tolerance
        $html .= '<div class="form-group">';
        $html .= '<label for="jspaymosWebhookTolerance">' . $t('paymos-webhook-tolerance-label', 'Webhook Timestamp Tolerance (seconds)') . '</label>';
        $html .= '<input id="jspaymosWebhookTolerance" name="webhookTolerance" type="number" min="1" max="86400" class="form-control" value="' . $esc($webhookTolerance) . '">';
        $html .= '<span class="tip">' . $t('paymos-webhook-tolerance-tip', 'Allowed clock skew window for X-Webhook-Signature timestamps (1 to 86400 seconds; default 300).') . '</span>';
        $html .= '</div>';

        // Default Pricing Currency
        $html .= '<div class="form-group">';
        $html .= '<label for="jspaymosDefaultCurrency">' . $t('paymos-default-currency-label', 'Default Pricing Currency') . '</label>';
        $html .= '<select id="jspaymosDefaultCurrency" name="defaultCurrency" class="form-control">';
        foreach (array_keys(PaymosCatalog::FIAT_CURRENCIES) as $fiat) {
            $selected = $fiat === $defaultCurrency ? ' selected' : '';
            $html .= '<option value="' . $esc($fiat) . '"' . $selected . '>' . $esc($fiat) . '</option>';
        }
        foreach (PaymosCatalog::SUPPORTED_ASSETS as $asset) {
            $selected = $asset === $defaultCurrency ? ' selected' : '';
            $html .= '<option value="' . $esc($asset) . '"' . $selected . '>' . $esc($asset) . '</option>';
        }
        $html .= '</select>';
        $html .= '</div>';

        // Default Checkout Button Label
        $html .= '<div class="form-group">';
        $html .= '<label for="jspaymosButtonLabel">' . $t('paymos-button-label-label', 'Checkout Button Label') . '</label>';
        $html .= '<input id="jspaymosButtonLabel" name="buttonLabel" type="text" maxlength="80" class="form-control" value="' . $esc($buttonLabel) . '">';
        $html .= '<span class="tip">' . $t('paymos-shortcode-tip', 'Embed checkout buttons in any page with [paymos invoice="inv_..."] or [paymos url="https://checkout.paymos.io/invoice/..."].') . '</span>';
        $html .= '</div>';

        return $html;
    }

    /**
     * Validate and save plugin settings submitted via the Bludit admin form.
     *
     * CSRF handling:
     * - Whenever $_POST['tokenCSRF'] is present, strictly validates it against $GLOBALS['security'].
     * - Bludit's bl-kernel/boot/rules/99.security.php validates and calls unset($_POST['tokenCSRF'])
     *   before invoking $plugin->post(). Therefore an absent tokenCSRF is permitted ONLY inside
     *   Bludit's verified authenticated admin POST pipeline (defined('BLUDIT'), REQUEST_METHOD === 'POST',
     *   and authenticated $GLOBALS['login']->isLogged() when present).
     *
     * @return bool
     */
    public function post()
    {
        if (isset($GLOBALS['security']) && is_object($GLOBALS['security'])) {
            if (array_key_exists('tokenCSRF', $_POST)) {
                $token = is_string($_POST['tokenCSRF']) ? $_POST['tokenCSRF'] : '';
                if (!$this->validateCsrfToken($GLOBALS['security'], $token)) {
                    $this->notifyAdmin($this->lang('paymos-error-csrf', 'Invalid security token. Please reload the page and try again.'));

                    return false;
                }
            } else {
                $isVerifiedBluditAdminPost = defined('BLUDIT')
                    && strtoupper((string) ($_SERVER['REQUEST_METHOD'] ?? '')) === 'POST'
                    && isset($GLOBALS['login'])
                    && is_object($GLOBALS['login'])
                    && method_exists($GLOBALS['login'], 'isLogged')
                    && (bool) $GLOBALS['login']->isLogged() === true;
                if (!$isVerifiedBluditAdminPost) {
                    $this->notifyAdmin($this->lang('paymos-error-csrf', 'Invalid security token. Please reload the page and try again.'));

                    return false;
                }
            }
        }

        $apiKey = isset($_POST['apiKey']) && is_string($_POST['apiKey']) ? trim($_POST['apiKey']) : '';
        if ($apiKey !== '') {
            if (PaymosSecurity::hasUnsafeControlChars($apiKey) || !PaymosCatalog::isValidApiKeyFormat($apiKey)) {
                $this->notifyAdmin($this->lang('paymos-error-api-key', 'Invalid Paymos API key format. Expected pk_live_*, pk_test_*, rk_live_*, or rk_test_*.'));

                return false;
            }
        }

        $projectId = isset($_POST['projectId']) && is_string($_POST['projectId']) ? trim($_POST['projectId']) : '';
        if (
            $projectId !== ''
            && (preg_match('/\A[A-Za-z0-9_-]{4,128}\z/', $projectId) !== 1 || PaymosSecurity::containsSecretPrefix($projectId))
        ) {
            $this->notifyAdmin($this->lang('paymos-error-project-id', 'Invalid Paymos project ID format.'));

            return false;
        }

        $rawBaseUrl = isset($_POST['baseUrl']) && is_string($_POST['baseUrl']) ? trim($_POST['baseUrl']) : '';
        try {
            $validatedBaseUrl = PaymosSecurity::validateBaseUrl($rawBaseUrl, false);
        } catch (\InvalidArgumentException) {
            $this->notifyAdmin($this->lang('paymos-error-base-url', 'Invalid API Base URL. Use an HTTPS public origin such as https://api.paymos.io.'));

            return false;
        }

        $rawWebhookPath = isset($_POST['webhookPath']) && is_string($_POST['webhookPath'])
            ? trim($_POST['webhookPath'])
            : '/paymos/webhook';
        $normalizedPath = self::normalizeRoutePath($rawWebhookPath);
        if (!self::isSafeWebhookRoutePath($normalizedPath)) {
            $this->notifyAdmin($this->lang('paymos-error-webhook-path', 'Invalid webhook endpoint path.'));

            return false;
        }

        if (array_key_exists('webhookTolerance', $_POST)) {
            $rawTolerance = (is_string($_POST['webhookTolerance']) || is_int($_POST['webhookTolerance']))
                ? (string) $_POST['webhookTolerance']
                : '';
        } else {
            $rawTolerance = (string) PaymosWebhook::DEFAULT_TOLERANCE_SECONDS;
        }
        $tolerance = filter_var(
            trim($rawTolerance),
            FILTER_VALIDATE_INT,
            ['options' => ['min_range' => 1, 'max_range' => PaymosWebhook::MAX_TOLERANCE_SECONDS]]
        );
        if (!is_int($tolerance)) {
            $this->notifyAdmin($this->lang('paymos-error-tolerance', 'Webhook tolerance must be between 1 and 86400 seconds.'));

            return false;
        }

        $currency = isset($_POST['defaultCurrency']) && is_string($_POST['defaultCurrency'])
            ? strtoupper(trim($_POST['defaultCurrency']))
            : 'USD';
        if (!PaymosCatalog::isSupportedPricingCurrency($currency)) {
            $currency = 'USD';
        }

        $rawButtonLabel = isset($_POST['buttonLabel']) && is_string($_POST['buttonLabel'])
            ? $_POST['buttonLabel']
            : 'Pay with Paymos';
        $cleanButtonLabel = self::sanitizeButtonLabel($rawButtonLabel);

        $secretUpdates = [
            'apiSecret'             => 'clearApiSecret',
            'webhookSecret'         => 'clearWebhookSecret',
            'previousWebhookSecret' => 'clearPreviousWebhookSecret',
        ];
        $resolvedSecrets = [];
        foreach ($secretUpdates as $field => $clearField) {
            $clearRequested = isset($_POST[$clearField])
                && (is_string($_POST[$clearField]) || is_int($_POST[$clearField]))
                && (string) $_POST[$clearField] === '1';
            $submitted = isset($_POST[$field]) && is_string($_POST[$field]) ? trim($_POST[$field]) : '';
            if ($clearRequested) {
                $resolvedSecrets[$field] = '';
            } elseif ($submitted !== '') {
                if (PaymosSecurity::hasUnsafeControlChars($submitted) || preg_match('/\s/', $submitted) === 1) {
                    $this->notifyAdmin($this->lang('paymos-error-secret', 'Secret values must not contain whitespace or control characters.'));

                    return false;
                }
                $resolvedSecrets[$field] = $submitted;
            } else {
                $resolvedSecrets[$field] = $this->readSetting($field);
            }
        }

        $apiKeyIsTest = PaymosWebhook::resolveApiKeyIsTest($apiKey);
        $primarySecretIsTest = PaymosWebhook::resolveSecretIsTest($resolvedSecrets['webhookSecret']);
        $previousSecretIsTest = PaymosWebhook::resolveSecretIsTest($resolvedSecrets['previousWebhookSecret']);
        if (
            ($apiKeyIsTest !== null && $primarySecretIsTest !== null && $apiKeyIsTest !== $primarySecretIsTest)
            || ($apiKeyIsTest !== null && $previousSecretIsTest !== null && $apiKeyIsTest !== $previousSecretIsTest)
            || ($primarySecretIsTest !== null && $previousSecretIsTest !== null && $primarySecretIsTest !== $previousSecretIsTest)
        ) {
            $this->notifyAdmin($this->lang(
                'paymos-error-environment-mismatch',
                'Webhook secret environment prefix conflicts with the configured Paymos API key.'
            ));

            return false;
        }

        $this->db['apiKey'] = $apiKey;
        $this->db['apiSecret'] = $resolvedSecrets['apiSecret'];
        $this->db['projectId'] = $projectId;
        $this->db['webhookSecret'] = $resolvedSecrets['webhookSecret'];
        $this->db['previousWebhookSecret'] = $resolvedSecrets['previousWebhookSecret'];
        $this->db['baseUrl'] = $validatedBaseUrl;
        $this->db['webhookPath'] = $normalizedPath;
        $this->db['webhookTolerance'] = (string) $tolerance;
        $this->db['defaultCurrency'] = $currency;
        $this->db['buttonLabel'] = $cleanButtonLabel;

        return $this->save();
    }

    /**
     * Inject minimal, scoped CSS for Paymos checkout buttons into the site <head>.
     *
     * @return string
     */
    public function siteHead()
    {
        return "<style>"
            . ".paymos-checkout-btn{display:inline-flex;align-items:center;gap:8px;padding:10px 18px;"
            . "border-radius:8px;background:#111827;color:#ffffff;font-weight:600;font-size:15px;"
            . "line-height:1.25;text-decoration:none;border:1px solid #1f2937;transition:background-color .15s ease;}"
            . ".paymos-checkout-btn:hover,.paymos-checkout-btn:focus-visible{background:#1f2937;color:#ffffff;outline:2px solid #10b981;outline-offset:2px;}"
            . "</style>\n";
    }

    /**
     * Bludit lifecycle hook executed before site templates render.
     *
     * 1. Intercepts incoming webhook deliveries on the configured safe webhookPath,
     *    rejecting non-POST and oversized Content-Length BEFORE reading php://input,
     *    and capping stream reads at PaymosWebhook::MAX_BODY_BYTES + 1 bytes.
     * 2. Expands [paymos ...] shortcodes safely across loaded page objects.
     *
     * @return void
     */
    public function beforeSiteLoad()
    {
        $configuredPath = self::normalizeRoutePath($this->readSetting('webhookPath', '/paymos/webhook'));
        $currentPath = $this->detectCurrentRequestPath();

        if ($currentPath !== '' && self::isSafeWebhookRoutePath($configuredPath) && $currentPath === $configuredPath) {
            $method = isset($_SERVER['REQUEST_METHOD']) && is_string($_SERVER['REQUEST_METHOD'])
                ? $_SERVER['REQUEST_METHOD']
                : 'GET';

            // Reject non-POST before touching php://input.
            if (strtoupper(trim($method)) !== 'POST') {
                $response = $this->processWebhookRequest($method, '', []);
                $this->emitHttpResponse($response['status'], $response['headers'], $response['body']);

                return;
            }

            $headers = $this->collectRequestHeaders();

            // RFC 9112 §6.3 framing validation (Content-Length & Transfer-Encoding) BEFORE reading php://input.
            $framingProblem = self::validateRequestFraming($headers);
            if ($framingProblem !== null) {
                $this->emitHttpResponse($framingProblem['status'], $framingProblem['headers'], $framingProblem['body']);

                return;
            }

            // Pre-check Content-Type before reading php://input.
            if (!self::hasValidJsonContentType($headers)) {
                $problem = PaymosSecurity::problemResponse(
                    415,
                    'unsupported_media_type',
                    'Webhook requests must use Content-Type: application/json.',
                    'Unsupported Media Type'
                );
                $this->emitHttpResponse($problem['status'], $problem['headers'], $problem['body']);

                return;
            }

            $rawBody = $this->readRawRequestBody(PaymosWebhook::MAX_BODY_BYTES);
            $response = $this->processWebhookRequest($method, $rawBody, $headers);
            $this->emitHttpResponse($response['status'], $response['headers'], $response['body']);

            return;
        }

        if (isset($GLOBALS['content']) && is_array($GLOBALS['content'])) {
            foreach ($GLOBALS['content'] as $item) {
                $this->expandPageShortcodes($item);
            }
        }

        if (isset($GLOBALS['page']) && is_object($GLOBALS['page'])) {
            $this->expandPageShortcodes($GLOBALS['page']);
        }
    }

    /**
     * Bludit template hook executed at the start of rendering a single page.
     *
     * Ensures shortcodes on the current page are expanded idempotently.
     *
     * @return string
     */
    public function pageBegin()
    {
        if (isset($GLOBALS['page']) && is_object($GLOBALS['page'])) {
            $this->expandPageShortcodes($GLOBALS['page']);
        }

        return '';
    }

    /**
     * Build a configured PaymosClient from Bludit plugin settings.
     *
     * @param callable|null $transport Optional test transport override.
     * @param callable|null $clock     Optional Unix-seconds clock override.
     */
    public function buildClient(?callable $transport = null, ?callable $clock = null, bool $allowLoopback = false): PaymosClient
    {
        return new PaymosClient(
            $this->readSetting('apiKey'),
            $this->readSetting('apiSecret'),
            $this->readSetting('projectId'),
            $this->readSetting('baseUrl', PaymosCatalog::DEFAULT_BASE_URL),
            PaymosClient::DEFAULT_TIMEOUT_SECONDS,
            $transport,
            $clock,
            $allowLoopback
        );
    }

    /**
     * Create a signed Paymos hosted checkout invoice via POST /v1/invoices.
     *
     * @param array<string, mixed> $params
     * @param callable|null        $transport
     * @param callable|null        $clock
     * @return array<string, mixed>
     */
    public function createInvoice(array $params, ?callable $transport = null, ?callable $clock = null): array
    {
        if (!isset($params['currency']) || trim((string) $params['currency']) === '') {
            $params['currency'] = $this->readSetting('defaultCurrency', 'USD');
        }

        $client = $this->buildClient($transport, $clock);

        return $client->createInvoice($params);
    }

    /**
     * Expand all [paymos ...] shortcodes in rendered HTML content safely.
     *
     * Supported forms:
     *   [paymos invoice="inv_..."]
     *   [paymos url="https://checkout.paymos.io/invoice/..."]
     *   [paymos url="https://pay.paymos.io/i/..."]
     * Optional attributes: label="...", class="..."
     *
     * Any invalid invoice ID, untrusted URL, or malformed attribute fails closed
     * and renders an empty string.
     */
    public function renderShortcodes(string $content): string
    {
        if ($content === '' || !str_contains($content, '[paymos')) {
            return $content;
        }

        $replaced = preg_replace_callback(
            '/\[paymos\s+([^\]]{1,2048})\]/',
            function (array $matches): string {
                // Unwrap Bludit 3.x Parsedown auto-linked anchors (<a href="URL">URL</a>)
                // ONLY inside the matched [paymos ...] payload and ONLY when href === anchor text.
                $attrPayload = preg_replace_callback(
                    '/<a\s+href=(?:"([^"]+)"|\'([^\']+)\')[^>]*>\s*([^<]+?)\s*<\/a>/i',
                    static function (array $anchor): string {
                        $href = $anchor[1] !== '' ? $anchor[1] : $anchor[2];
                        $text = trim($anchor[3]);

                        return ($href !== '' && $href === $text) ? $href : $anchor[0];
                    },
                    $matches[1]
                );

                return $this->renderShortcodeAttributes(is_string($attrPayload) ? $attrPayload : $matches[1]);
            },
            $content
        );

        return is_string($replaced) ? $replaced : $content;
    }

    /**
     * Render a strictly validated, HTML-escaped Paymos checkout anchor button.
     *
     * Returns empty string when the URL fails PaymosSecurity::isSafeCheckoutUrl().
     */
    public function renderCheckoutButton(string $checkoutUrl, ?string $label = null, string $extraClass = ''): string
    {
        if (!PaymosSecurity::isSafeCheckoutUrl($checkoutUrl)) {
            return '';
        }

        $rawLabel = $label !== null && trim($label) !== ''
            ? $label
            : $this->readSetting('buttonLabel', 'Pay with Paymos');
        $cleanLabel = self::sanitizeButtonLabel($rawLabel);

        $classes = ['paymos-checkout-btn'];
        if ($extraClass !== '') {
            foreach (preg_split('/\s+/', trim($extraClass)) ?: [] as $token) {
                if (preg_match('/\A[A-Za-z][A-Za-z0-9_-]{0,48}\z/', $token) === 1 && !in_array($token, $classes, true)) {
                    $classes[] = $token;
                }
            }
        }

        $safeHref = PaymosSecurity::escapeHtml($checkoutUrl);
        $safeClass = PaymosSecurity::escapeHtml(implode(' ', $classes));
        $safeLabel = PaymosSecurity::escapeHtml($cleanLabel);

        return '<a href="' . $safeHref . '" class="' . $safeClass . '" target="_blank" rel="noopener noreferrer">'
            . $safeLabel . '</a>';
    }

    /**
     * Process an incoming Paymos webhook HTTP request deterministically and fail-closed.
     *
     * Security invariants:
     * - Returns strictly RFC 9457 Problem Details on all 4xx/5xx responses.
     * - Enforces POST (405), <= 1 MiB body & Content-Length (413), and Content-Type: application/json (415).
     * - Pins $effectiveNow and performs HMAC-SHA256 verification ONCE via PaymosWebhook::verifyAndDecode().
     * - Returns the exact same generic 401 invalid_signature response regardless of whether the webhook
     *   secret is unconfigured, header is missing, timestamp is expired, or HMAC mismatches (zero oracle).
     * - Never echoes raw exceptions, stack traces, or secrets in any HTTP response.
     *
     * @param array<string, string|list<string>>        $headers
     * @param callable(array<string, mixed>): void|null $onEvent
     * @return array{status:int, headers:array<string, string>, body:string}
     */
    public function processWebhookRequest(
        string $method,
        string $rawBody,
        array $headers,
        ?int $now = null,
        ?callable $onEvent = null
    ): array {
        if (strtoupper(trim($method)) !== 'POST') {
            $problem = PaymosSecurity::problemResponse(
                405,
                'method_not_allowed',
                'Only POST requests are permitted for webhook deliveries.',
                'Method Not Allowed',
                ['Allow' => 'POST']
            );

            return [
                'status'  => $problem['status'],
                'headers' => $problem['headers'],
                'body'    => $problem['body'],
            ];
        }

        $framingProblem = self::validateRequestFraming($headers);
        if ($framingProblem !== null) {
            return [
                'status'  => $framingProblem['status'],
                'headers' => $framingProblem['headers'],
                'body'    => $framingProblem['body'],
            ];
        }

        if (strlen($rawBody) > PaymosWebhook::MAX_BODY_BYTES) {
            $problem = PaymosSecurity::problemResponse(
                413,
                'payload_too_large',
                'Webhook payload exceeds the 1 MiB limit.',
                'Payload Too Large'
            );

            return [
                'status'  => $problem['status'],
                'headers' => $problem['headers'],
                'body'    => $problem['body'],
            ];
        }

        if (!self::hasValidJsonContentType($headers)) {
            $problem = PaymosSecurity::problemResponse(
                415,
                'unsupported_media_type',
                'Webhook requests must use Content-Type: application/json.',
                'Unsupported Media Type'
            );

            return [
                'status'  => $problem['status'],
                'headers' => $problem['headers'],
                'body'    => $problem['body'],
            ];
        }

        $signatureHeader = PaymosWebhook::extractSignatureHeader($headers);
        $apiKey = $this->readSetting('apiKey');
        $primarySecret = $this->readSetting('webhookSecret');
        $previousSecret = $this->readSetting('previousWebhookSecret');
        $toleranceRaw = $this->readSetting('webhookTolerance', (string) PaymosWebhook::DEFAULT_TOLERANCE_SECONDS);
        $tolerance = filter_var(
            $toleranceRaw,
            FILTER_VALIDATE_INT,
            ['options' => ['min_range' => 1, 'max_range' => PaymosWebhook::MAX_TOLERANCE_SECONDS]]
        );
        $effectiveTolerance = is_int($tolerance) ? $tolerance : PaymosWebhook::DEFAULT_TOLERANCE_SECONDS;
        $effectiveNow = $now ?? time();

        if ($signatureHeader === null) {
            $problem = PaymosSecurity::problemResponse(
                401,
                'invalid_signature',
                'Webhook signature verification failed.',
                'Unauthorized'
            );

            return [
                'status'  => $problem['status'],
                'headers' => $problem['headers'],
                'body'    => $problem['body'],
            ];
        }

        try {
            $event = PaymosWebhook::verifyAndDecode(
                $rawBody,
                $signatureHeader,
                $primarySecret,
                $previousSecret !== '' ? $previousSecret : null,
                $effectiveTolerance,
                $effectiveNow,
                [1, 2],
                $apiKey,
                true
            );
        } catch (\Throwable $e) {
            if ($e->getCode() === 401) {
                $problem = PaymosSecurity::problemResponse(
                    401,
                    'invalid_signature',
                    'Webhook signature verification failed.',
                    'Unauthorized'
                );
            } elseif ($e->getCode() === 403) {
                $problem = PaymosSecurity::problemResponse(
                    403,
                    'environment_mismatch',
                    'Webhook environment does not match configured Paymos credentials.',
                    'Forbidden'
                );
            } else {
                $problem = PaymosSecurity::problemResponse(
                    400,
                    'invalid_payload',
                    'Webhook body must be a valid Paymos event JSON object.',
                    'Bad Request'
                );
            }

            return [
                'status'  => $problem['status'],
                'headers' => $problem['headers'],
                'body'    => $problem['body'],
            ];
        }

        $callback = $onEvent ?? $this->webhookHandler;
        if ($callback === null && isset($GLOBALS['paymosWebhookCallback']) && is_callable($GLOBALS['paymosWebhookCallback'])) {
            $callback = $GLOBALS['paymosWebhookCallback'];
        }

        if ($callback !== null) {
            try {
                $callback($event);
            } catch (\Throwable) {
                if (\PHP_SAPI !== 'cli') {
                    error_log('Paymos Bludit webhook handler encountered an error while processing event.');
                }
                $problem = PaymosSecurity::problemResponse(
                    500,
                    'webhook_processing_failed',
                    'Unable to process webhook event.',
                    'Internal Server Error'
                );

                return [
                    'status'  => $problem['status'],
                    'headers' => $problem['headers'],
                    'body'    => $problem['body'],
                ];
            }
        }

        $responsePayload = [
            'received'   => true,
            'event_id'   => (string) $event['event_id'],
            'event_type' => (string) $event['event_type'],
        ];

        return [
            'status'  => 200,
            'headers' => [
                'Content-Type'           => 'application/json; charset=utf-8',
                'X-Content-Type-Options' => 'nosniff',
                'Cache-Control'          => 'no-store',
            ],
            'body'    => json_encode($responsePayload, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE),
        ];
    }

    /**
     * Read from a PHP stream up to ($maxBytes + 1) bytes using bounded chunks so
     * oversized bodies never cause unbounded memory allocation.
     *
     * @param resource $stream
     */
    public static function readBoundedStream($stream, int $maxBytes = PaymosWebhook::MAX_BODY_BYTES): string
    {
        if (!is_resource($stream)) {
            return '';
        }

        $limit = max(0, $maxBytes) + 1;
        $buffer = '';
        $received = 0;

        while (!feof($stream) && $received < $limit) {
            $chunkSize = min(8192, $limit - $received);
            $chunk = fread($stream, $chunkSize);
            if ($chunk === false || $chunk === '') {
                break;
            }
            $buffer .= $chunk;
            $received += strlen($chunk);
        }

        return $buffer;
    }

    /**
     * Emit an HTTP response and terminate in web SAPI mode.
     * Overrideable in tests to inspect live hook responses without exiting.
     *
     * @param array<string, string> $headers
     */
    protected function emitHttpResponse(int $status, array $headers, string $body): void
    {
        if (!headers_sent()) {
            http_response_code($status);
            foreach ($headers as $name => $value) {
                header($name . ': ' . $value);
            }
        }
        echo $body;
        if (\PHP_SAPI !== 'cli') {
            exit;
        }
    }

    /**
     * Stream-read php://input capped at ($maxBytes + 1) bytes.
     */
    protected function readRawRequestBody(int $maxBytes = PaymosWebhook::MAX_BODY_BYTES): string
    {
        $stream = @fopen('php://input', 'rb');
        if ($stream === false) {
            return '';
        }

        try {
            return self::readBoundedStream($stream, $maxBytes);
        } finally {
            fclose($stream);
        }
    }

    /**
     * Parse shortcode attribute tokens safely BEFORE entity-decoding label text,
     * so attributes such as label="Buy &quot;Pro&quot;" and editor-encoded
     * &quot;...&quot; delimiters both parse cleanly without truncating values.
     */
    private function renderShortcodeAttributes(string $attrString): string
    {
        $pattern = '/([a-zA-Z][a-zA-Z0-9_-]*)\s*=\s*(?:'
            . '"([^"]*)"'
            . '|\'([^\']*)\''
            . '|(?:&quot;|&#0*34;)((?:(?!&quot;|&#0*34;).)*)(?:&quot;|&#0*34;)'
            . '|(?:&#0*39;|&apos;)((?:(?!&#0*39;|&apos;).)*)(?:&#0*39;|&apos;)'
            . ')/';

        if (preg_match_all($pattern, $attrString, $matches, PREG_SET_ORDER) === false) {
            return '';
        }

        $attrs = [];
        foreach ($matches as $match) {
            $key = strtolower($match[1]);
            $value = '';
            for ($i = 2; $i <= 5; $i++) {
                if (isset($match[$i]) && $match[$i] !== '') {
                    $value = $match[$i];
                    break;
                }
            }
            $attrs[$key] = trim($value);
        }

        $hasInvoice = isset($attrs['invoice']) && $attrs['invoice'] !== '';
        $hasUrl = isset($attrs['url']) && $attrs['url'] !== '';

        // Require exactly one target (invoice OR url).
        if ($hasInvoice === $hasUrl) {
            return '';
        }

        if ($hasInvoice) {
            try {
                $checkoutUrl = PaymosSecurity::buildCheckoutUrl($attrs['invoice']);
            } catch (\InvalidArgumentException) {
                return '';
            }
        } else {
            $checkoutUrl = $attrs['url'];
            if (!PaymosSecurity::isSafeCheckoutUrl($checkoutUrl)) {
                return '';
            }
        }

        $label = null;
        if (isset($attrs['label']) && $attrs['label'] !== '') {
            $label = html_entity_decode($attrs['label'], ENT_QUOTES | ENT_HTML5, 'UTF-8');
        }
        $extraClass = $attrs['class'] ?? '';

        return $this->renderCheckoutButton($checkoutUrl, $label, $extraClass);
    }

    /**
     * Expand shortcodes on a Bludit Page object using rendered HTML from $page->content()
     * so Parsedown Markdown rendering and relative image rewriting remain intact.
     */
    private function expandPageShortcodes(mixed $page): void
    {
        if (!is_object($page)) {
            return;
        }

        $renderedHtml = null;
        if (method_exists($page, 'content')) {
            $val = $page->content();
            if (is_string($val)) {
                $renderedHtml = $val;
            }
        } elseif (method_exists($page, 'getValue')) {
            $val = $page->getValue('content');
            if (is_string($val)) {
                $renderedHtml = $val;
            }
        } elseif (method_exists($page, 'contentRaw')) {
            $val = $page->contentRaw();
            if (is_string($val)) {
                $renderedHtml = $val;
            }
        }

        if ($renderedHtml === null || !str_contains($renderedHtml, '[paymos')) {
            return;
        }

        $expanded = $this->renderShortcodes($renderedHtml);
        if ($expanded !== $renderedHtml && method_exists($page, 'setField')) {
            $page->setField('content', $expanded);
        }
    }

    private function detectCurrentRequestPath(): string
    {
        $path = '';
        if (isset($GLOBALS['url']) && is_object($GLOBALS['url']) && method_exists($GLOBALS['url'], 'uri')) {
            $uri = (string) $GLOBALS['url']->uri();
            if ($uri !== '') {
                $parsed = parse_url($uri, PHP_URL_PATH);
                if (is_string($parsed)) {
                    $path = self::normalizeRoutePath($parsed);
                }
            }
        } elseif (isset($_SERVER['REQUEST_URI']) && is_string($_SERVER['REQUEST_URI'])) {
            $parsed = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
            if (is_string($parsed)) {
                $path = self::normalizeRoutePath($parsed);
            }
        }

        if ($path === '') {
            return '';
        }

        if (defined('HTML_PATH_ROOT') && is_string(HTML_PATH_ROOT) && HTML_PATH_ROOT !== '/') {
            $root = self::normalizeRoutePath(HTML_PATH_ROOT);
            if ($root !== '/') {
                if ($path === $root) {
                    $path = '/';
                } elseif (str_starts_with($path, $root . '/')) {
                    $path = self::normalizeRoutePath(substr($path, strlen($root)));
                }
            }
        }

        return $path;
    }

    /**
     * Collect incoming HTTP request headers including Content-Type and Content-Length.
     * Preserves conflicting duplicate Content-Length values so RFC 9112 framing checks catch them.
     *
     * @return array<string, string|list<string>>
     */
    protected function collectRequestHeaders(): array
    {
        $headers = [];
        if (function_exists('getallheaders')) {
            $all = getallheaders();
            if (is_array($all)) {
                foreach ($all as $k => $v) {
                    if (is_string($k) && is_string($v)) {
                        $headers[$k] = $v;
                    }
                }
            }
        }

        $lowerKeyMap = [];
        foreach (array_keys($headers) as $existingKey) {
            $lowerKeyMap[strtolower(trim((string) $existingKey))] = $existingKey;
        }

        foreach ($_SERVER as $key => $value) {
            if (!is_string($key) || !is_string($value)) {
                continue;
            }
            if (str_starts_with($key, 'HTTP_')) {
                $headerName = str_replace('_', '-', strtolower(substr($key, 5)));
                if (!array_key_exists($headerName, $lowerKeyMap)) {
                    $headers[$headerName] = $value;
                    $lowerKeyMap[$headerName] = $headerName;
                }
            } elseif ($key === 'CONTENT_TYPE') {
                if (!array_key_exists('content-type', $lowerKeyMap)) {
                    $headers['content-type'] = $value;
                    $lowerKeyMap['content-type'] = 'content-type';
                }
            } elseif ($key === 'CONTENT_LENGTH') {
                if (!array_key_exists('content-length', $lowerKeyMap)) {
                    $headers['content-length'] = $value;
                    $lowerKeyMap['content-length'] = 'content-length';
                } else {
                    $existingKey = $lowerKeyMap['content-length'];
                    $existingVal = $headers[$existingKey];
                    if (is_string($existingVal) && trim($existingVal) !== trim($value)) {
                        $headers[$existingKey] = [$existingVal, $value];
                    }
                }
            }
        }

        return $headers;
    }

    /**
     * Validate that Content-Type is strictly application/json (with optional charset=utf-8).
     *
     * @param array<string, string|list<string>> $headers
     */
    private static function hasValidJsonContentType(array $headers): bool
    {
        $matches = [];
        foreach ($headers as $name => $value) {
            if (strtolower(trim((string) $name)) !== 'content-type') {
                continue;
            }
            if (is_array($value)) {
                if (count($value) !== 1) {
                    return false;
                }
                $first = reset($value);
                if (!is_string($first)) {
                    return false;
                }
                $matches[] = $first;
            } elseif (is_string($value)) {
                $matches[] = $value;
            } else {
                return false;
            }
        }

        if (count($matches) !== 1) {
            return false;
        }

        $raw = $matches[0];
        if (PaymosSecurity::hasUnsafeControlChars($raw) || strlen($raw) > 256) {
            return false;
        }

        $parts = explode(';', trim($raw));
        $mediaType = strtolower(trim($parts[0]));
        if ($mediaType !== 'application/json') {
            return false;
        }

        $paramCount = count($parts);
        $seenCharset = false;
        for ($i = 1; $i < $paramCount; $i++) {
            $param = trim($parts[$i]);
            if ($param === '') {
                continue;
            }
            if (!str_contains($param, '=')) {
                return false;
            }
            [$pKey, $pVal] = explode('=', $param, 2);
            $pKey = strtolower(trim($pKey));
            $pVal = strtolower(trim($pVal));
            if (strlen($pVal) >= 2 && str_starts_with($pVal, '"') && str_ends_with($pVal, '"')) {
                $pVal = substr($pVal, 1, -1);
            }
            if ($pKey !== 'charset' || $seenCharset || $pVal !== 'utf-8') {
                return false;
            }
            $seenCharset = true;
        }

        return true;
    }

    /**
     * Validate RFC 9112 §6.3 HTTP message framing headers (Content-Length & Transfer-Encoding).
     *
     * Scans ALL headers without early return:
     * - Returns RFC 9457 400 (invalid_request_headers) when:
     *   (a) both Content-Length and Transfer-Encoding are present,
     *   (b) Transfer-Encoding has unsafe control chars or invalid transfer-coding tokens,
     *   (c) multiple, array, or comma-separated Content-Length values are present, or
     *   (d) Content-Length fails canonical /\A(?:0|[1-9][0-9]*)\z/ (leading zeros, negative, non-digits, controls).
     * - Returns RFC 9457 413 (payload_too_large) when a valid canonical Content-Length
     *   overflows PHP_INT_MAX or exceeds PaymosWebhook::MAX_BODY_BYTES (1 MiB).
     * - Returns null when framing headers are valid.
     *
     * @param array<string, mixed> $headers
     * @return array{status:int, headers:array<string, string>, body:string, payload:array<string, mixed>}|null
     */
    private static function validateRequestFraming(array $headers): ?array
    {
        $contentLengthValues = [];
        $transferEncodingValues = [];

        foreach ($headers as $name => $value) {
            $lowerName = strtolower(trim((string) $name));
            if ($lowerName === 'content-length') {
                if (is_array($value)) {
                    if ($value === []) {
                        $contentLengthValues[] = '';
                    } else {
                        foreach ($value as $item) {
                            $contentLengthValues[] = $item;
                        }
                    }
                } else {
                    $contentLengthValues[] = $value;
                }
            } elseif ($lowerName === 'transfer-encoding') {
                if (is_array($value)) {
                    if ($value === []) {
                        $transferEncodingValues[] = '';
                    } else {
                        foreach ($value as $item) {
                            $transferEncodingValues[] = $item;
                        }
                    }
                } else {
                    $transferEncodingValues[] = $value;
                }
            }
        }

        $hasCl = $contentLengthValues !== [];
        $hasTe = $transferEncodingValues !== [];

        // (a) Conflicting Content-Length + Transfer-Encoding (RFC 9112 §6.3)
        if ($hasCl && $hasTe) {
            return PaymosSecurity::problemResponse(
                400,
                'invalid_request_headers',
                'Request must not include both Content-Length and Transfer-Encoding headers.',
                'Bad Request'
            );
        }

        // (b) Validate Transfer-Encoding header syntax & allowed codings
        if ($hasTe) {
            $allowedCodings = ['chunked', 'compress', 'deflate', 'gzip', 'x-gzip'];
            foreach ($transferEncodingValues as $rawTe) {
                if (!is_string($rawTe) || PaymosSecurity::hasUnsafeControlChars($rawTe)) {
                    return PaymosSecurity::problemResponse(
                        400,
                        'invalid_request_headers',
                        'Invalid Transfer-Encoding header.',
                        'Bad Request'
                    );
                }
                $trimmedTe = trim($rawTe);
                if ($trimmedTe === '') {
                    return PaymosSecurity::problemResponse(
                        400,
                        'invalid_request_headers',
                        'Invalid Transfer-Encoding header.',
                        'Bad Request'
                    );
                }
                foreach (explode(',', $trimmedTe) as $part) {
                    $coding = strtolower(trim($part));
                    if ($coding === '' || !in_array($coding, $allowedCodings, true)) {
                        return PaymosSecurity::problemResponse(
                            400,
                            'invalid_request_headers',
                            'Unsupported or malformed Transfer-Encoding header.',
                            'Bad Request'
                        );
                    }
                }
            }
        }

        // (c) & (d) Strict single canonical Content-Length validation + 1 MiB / PHP_INT_MAX cap
        if ($hasCl) {
            if (count($contentLengthValues) !== 1) {
                return PaymosSecurity::problemResponse(
                    400,
                    'invalid_request_headers',
                    'Multiple Content-Length headers are not permitted.',
                    'Bad Request'
                );
            }

            $rawCl = $contentLengthValues[0];
            if (!is_string($rawCl) && !is_int($rawCl)) {
                return PaymosSecurity::problemResponse(
                    400,
                    'invalid_request_headers',
                    'Malformed Content-Length header.',
                    'Bad Request'
                );
            }

            $rawStr = (string) $rawCl;
            if (PaymosSecurity::hasUnsafeControlChars($rawStr) || str_contains($rawStr, ',')) {
                return PaymosSecurity::problemResponse(
                    400,
                    'invalid_request_headers',
                    'Malformed Content-Length header.',
                    'Bad Request'
                );
            }

            $trimmedCl = trim($rawStr);
            if (preg_match('/\A(?:0|[1-9][0-9]*)\z/', $trimmedCl) !== 1) {
                return PaymosSecurity::problemResponse(
                    400,
                    'invalid_request_headers',
                    'Content-Length must be a canonical non-negative integer without leading zeros.',
                    'Bad Request'
                );
            }

            $parsedCl = filter_var($trimmedCl, FILTER_VALIDATE_INT, ['options' => ['min_range' => 0]]);
            if (!is_int($parsedCl) || $parsedCl > PaymosWebhook::MAX_BODY_BYTES) {
                return PaymosSecurity::problemResponse(
                    413,
                    'payload_too_large',
                    'Webhook payload exceeds the 1 MiB limit.',
                    'Payload Too Large'
                );
            }
        }

        return null;
    }

    private static function isSafeWebhookRoutePath(string $normalizedPath): bool
    {
        if ($normalizedPath === '' || $normalizedPath === '/') {
            return false;
        }

        try {
            PaymosSigning::validatePath($normalizedPath);
            $decoded = PaymosSecurity::inspectPercentEncoding($normalizedPath, 'webhook path', true);
        } catch (\InvalidArgumentException) {
            return false;
        }

        $decodedNormalized = self::normalizeRoutePath($decoded);
        if ($decodedNormalized === '/') {
            return false;
        }

        $lowerDecoded = strtolower($decodedNormalized);
        if ($lowerDecoded === '/admin' || str_starts_with($lowerDecoded, '/admin/')) {
            return false;
        }

        if (defined('ADMIN_URI_FILTER') && is_string(ADMIN_URI_FILTER) && trim(ADMIN_URI_FILTER) !== '') {
            $adminPrefix = '/' . strtolower(trim(ADMIN_URI_FILTER, "/ \t\r\n"));
            if (
                $adminPrefix !== '/'
                && ($lowerDecoded === $adminPrefix || str_starts_with($lowerDecoded, $adminPrefix . '/'))
            ) {
                return false;
            }
        }

        return true;
    }

    private static function normalizeRoutePath(string $path): string
    {
        $trimmed = trim($path);
        if ($trimmed === '' || $trimmed === '/') {
            return '/';
        }

        return '/' . trim($trimmed, '/');
    }

    private static function sanitizeButtonLabel(string $rawLabel): string
    {
        $stripped = trim(PaymosSecurity::stripUnsafeControlChars($rawLabel));
        $bounded = PaymosSecurity::safeSubstr($stripped, 80);

        return $bounded !== '' ? $bounded : 'Pay with Paymos';
    }

    private function validateCsrfToken(object $security, string $token): bool
    {
        if ($token === '') {
            return false;
        }
        if (method_exists($security, 'validateTokenCSRF')) {
            return (bool) $security->validateTokenCSRF($token);
        }
        if (method_exists($security, 'getTokenCSRF')) {
            $expected = (string) $security->getTokenCSRF();

            return $expected !== '' && hash_equals($expected, $token);
        }

        return false;
    }

    private function readSetting(string $key, string $default = ''): string
    {
        $resolved = '';
        if (method_exists($this, 'getValue')) {
            $value = $this->getValue($key);
            if (is_string($value)) {
                $resolved = trim($value);
            } elseif (is_int($value) || is_float($value)) {
                $resolved = trim((string) $value);
            }
        } elseif (isset($this->db) && is_array($this->db) && isset($this->db[$key])) {
            $resolved = trim((string) $this->db[$key]);
        }

        if ($resolved === '' && $default !== '') {
            return $default;
        }

        return $resolved;
    }

    private function lang(string $key, string $fallback): string
    {
        if (isset($GLOBALS['L']) && is_object($GLOBALS['L']) && method_exists($GLOBALS['L'], 'get')) {
            $translated = $GLOBALS['L']->get($key);
            if (is_string($translated) && $translated !== '' && $translated !== $key) {
                return $translated;
            }
        }

        return $fallback;
    }

    private function notifyAdmin(string $message): void
    {
        if (class_exists('Alert') && method_exists('Alert', 'set')) {
            \Alert::set($message, defined('ALERT_STATUS_FAIL') ? ALERT_STATUS_FAIL : 1);
        }
    }
}
