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

namespace Paymos\Bludit;

use InvalidArgumentException;
use RuntimeException;

/**
 * Exception carrying a sanitized RFC 9457 Problem Details payload.
 */
final class PaymosApiException extends RuntimeException
{
    /** @var array<string, mixed> */
    private array $problem;
    private int $httpStatus;

    /**
     * @param array<string, mixed> $problem
     */
    public function __construct(int $httpStatus, array $problem, ?\Throwable $previous = null)
    {
        $this->httpStatus = $httpStatus;
        $this->problem = $problem;
        $detail = isset($problem['detail']) && is_string($problem['detail'])
            ? $problem['detail']
            : 'Paymos API request failed.';

        parent::__construct($detail, $httpStatus, $previous);
    }

    public function getHttpStatus(): int
    {
        return $this->httpStatus;
    }

    /**
     * @return array<string, mixed>
     */
    public function getProblem(): array
    {
        return $this->problem;
    }
}

/**
 * Zero-dependency PHP 8.1+ Paymos Merchant API client for Bludit 3.x.
 *
 * Security invariants:
 * - Single default canonical API host https://api.paymos.io (Production & Sandbox selected by key prefix).
 * - Enforces HTTPS on non-loopback hosts and blocks SSRF/redirects (CURLOPT_FOLLOWLOCATION => false).
 * - Signs requests with Authorization: HMAC-SHA256 {api_key}:{base64} and X-Request-Timestamp.
 * - Rejects embedded secrets in paths/queries and validates returned payment_url strictly.
 * - Strips and redacts secrets from all upstream error payloads before raising PaymosApiException.
 */
final class PaymosClient
{
    public const DEFAULT_TIMEOUT_SECONDS = 15;
    public const MIN_TIMEOUT_SECONDS = 5;
    public const MAX_TIMEOUT_SECONDS = 60;
    public const MAX_RESPONSE_BYTES = 4194304; // 4 MiB
    public const MAX_JSON_DEPTH = 32;
    public const STRICT_DECIMAL_PATTERN = '/\A(?:0|[1-9][0-9]{0,19})(?:\.[0-9]{1,18})?\z/';

    private string $apiKey;
    private string $apiSecret;
    private string $projectId;
    private string $baseUrl;
    private int $timeoutSeconds;
    private bool $allowLoopback;

    /** @var callable(string, string, array<string, string>, string, array<int, mixed>): array{status:int, body:string}|null */
    private $transport;

    /** @var callable(): int */
    private $clock;

    /**
     * @param callable(string, string, array<string, string>, string, array<int, mixed>): array{status:int, body:string}|null $transport
     * @param callable(): int|null $clock
     */
    public function __construct(
        string $apiKey = '',
        string $apiSecret = '',
        string $projectId = '',
        string $baseUrl = PaymosCatalog::DEFAULT_BASE_URL,
        int $timeoutSeconds = self::DEFAULT_TIMEOUT_SECONDS,
        ?callable $transport = null,
        ?callable $clock = null,
        bool $allowLoopback = false
    ) {
        if (PaymosSecurity::hasUnsafeControlChars($apiKey) || preg_match('/[\s:]/', $apiKey) === 1) {
            throw new InvalidArgumentException('Paymos API key must not contain whitespace, colons, or control characters.');
        }
        $cleanKey = trim($apiKey);
        if ($cleanKey !== '' && !PaymosCatalog::isValidApiKeyFormat($cleanKey)) {
            throw new InvalidArgumentException('Paymos API key must start with pk_live_, pk_test_, rk_live_, or rk_test_.');
        }

        if (PaymosSecurity::hasUnsafeControlChars($apiSecret)) {
            throw new InvalidArgumentException('Paymos API secret must not contain control characters.');
        }
        if (PaymosSecurity::hasUnsafeControlChars($projectId)) {
            throw new InvalidArgumentException('Paymos project_id must not contain control characters.');
        }

        $this->apiKey = $cleanKey;
        $this->apiSecret = trim($apiSecret);
        $this->projectId = trim($projectId);
        $this->allowLoopback = $allowLoopback;
        $this->baseUrl = PaymosSecurity::validateBaseUrl($baseUrl, $allowLoopback);
        $this->timeoutSeconds = max(self::MIN_TIMEOUT_SECONDS, min(self::MAX_TIMEOUT_SECONDS, $timeoutSeconds));
        $this->transport = $transport;
        $this->clock = $clock ?? static fn(): int => time();
    }

    public function getBaseUrl(): string
    {
        return $this->baseUrl;
    }

    public function hasCredentials(): bool
    {
        return $this->apiKey !== '' && $this->apiSecret !== '';
    }

    /**
     * Query canonical unauthenticated Paymos server time via GET /v1/time.
     *
     * @return array<string, mixed>
     */
    public function getTime(): array
    {
        return $this->request('GET', '/v1/time', null, [], false);
    }

    /**
     * Create a hosted Paymos checkout invoice via POST /v1/invoices.
     *
     * @param array<string, mixed> $params
     * @return array<string, mixed>
     */
    public function createInvoice(array $params): array
    {
        $this->requirePaymentKey();

        $projectId = trim((string) ($params['project_id'] ?? $this->projectId));
        if (preg_match('/\A[A-Za-z0-9_-]{4,128}\z/', $projectId) !== 1) {
            throw new InvalidArgumentException('A valid Paymos project_id is required to create an invoice.');
        }

        $currency = strtoupper(trim((string) ($params['currency'] ?? 'USD')));
        if (!PaymosCatalog::isSupportedPricingCurrency($currency)) {
            throw new InvalidArgumentException('Unsupported Paymos currency.');
        }

        $amount = self::validateAmount($params['amount'] ?? null, $currency);

        $rawOrderId = isset($params['external_order_id']) && is_string($params['external_order_id'])
            ? trim($params['external_order_id'])
            : '';
        $externalOrderId = $rawOrderId !== '' ? $rawOrderId : ('bludit_' . PaymosSigning::generateUuidV4());
        if (
            PaymosSecurity::hasUnsafeControlChars($externalOrderId)
            || strlen($externalOrderId) > 128
            || str_starts_with($externalOrderId, 'wgt_')
        ) {
            throw new InvalidArgumentException('external_order_id must be 1-128 characters without control characters and cannot start with "wgt_".');
        }

        $payload = [
            'project_id'        => $projectId,
            'amount'            => $amount,
            'currency'          => $currency,
            'external_order_id' => $externalOrderId,
        ];

        if (isset($params['network']) && is_string($params['network']) && trim($params['network']) !== '') {
            if (!PaymosCatalog::isSupportedAsset($currency)) {
                throw new InvalidArgumentException('network may only be set on crypto-priced invoices.');
            }
            $network = strtoupper(trim($params['network']));
            if (!PaymosCatalog::isSupportedDepositNetwork($network)) {
                throw new InvalidArgumentException('Unsupported Paymos deposit network.');
            }
            $payload['network'] = $network;
        }

        if (isset($params['client_id']) && is_string($params['client_id']) && trim($params['client_id']) !== '') {
            $clientId = trim($params['client_id']);
            if (PaymosSecurity::hasUnsafeControlChars($clientId)) {
                throw new InvalidArgumentException('client_id must not contain control characters.');
            }
            $payload['client_id'] = PaymosSecurity::safeSubstr($clientId, 200);
        }

        if (isset($params['customer_fee_percent']) && $params['customer_fee_percent'] !== '') {
            if (is_bool($params['customer_fee_percent'])) {
                throw new InvalidArgumentException('customer_fee_percent must be an integer between 0 and 100.');
            }
            $feePercent = filter_var(
                $params['customer_fee_percent'],
                FILTER_VALIDATE_INT,
                ['options' => ['min_range' => 0, 'max_range' => 100]]
            );
            if (!is_int($feePercent)) {
                throw new InvalidArgumentException('customer_fee_percent must be an integer between 0 and 100.');
            }
            $payload['customer_fee_percent'] = $feePercent;
        }

        if (array_key_exists('products', $params) && $params['products'] !== null) {
            if (!is_array($params['products']) || $params['products'] === [] || count($params['products']) > 50) {
                throw new InvalidArgumentException('Invoice products must contain 1 to 50 items when provided.');
            }
            $sanitizedProducts = [];
            foreach ($params['products'] as $item) {
                if (!is_array($item)) {
                    throw new InvalidArgumentException('Each product item must be an associative array.');
                }
                $title = isset($item['title']) && is_string($item['title']) ? trim($item['title']) : '';
                if ($title === '' || PaymosSecurity::hasUnsafeControlChars($title)) {
                    throw new InvalidArgumentException('Each product item requires a valid title.');
                }
                $qty = filter_var($item['quantity'] ?? null, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
                if (!is_int($qty) || is_bool($item['quantity'] ?? null)) {
                    throw new InvalidArgumentException('Each product item requires an integer quantity >= 1.');
                }
                $rawUnitAmount = $item['unit_amount'] ?? null;
                if (is_bool($rawUnitAmount) || (!is_string($rawUnitAmount) && !is_int($rawUnitAmount) && !is_float($rawUnitAmount))) {
                    throw new InvalidArgumentException('Each product item requires a valid decimal unit_amount string.');
                }
                $unitAmount = trim((string) $rawUnitAmount);
                if (preg_match(self::STRICT_DECIMAL_PATTERN, $unitAmount) !== 1) {
                    throw new InvalidArgumentException('Each product item requires a canonical decimal unit_amount string without leading zeros.');
                }
                $cleanItem = [
                    'title'       => PaymosSecurity::safeSubstr($title, 200),
                    'quantity'    => $qty,
                    'unit_amount' => $unitAmount,
                ];
                if (isset($item['description']) && is_string($item['description']) && trim($item['description']) !== '') {
                    if (PaymosSecurity::hasUnsafeControlChars($item['description'])) {
                        throw new InvalidArgumentException('Product description must not contain control characters.');
                    }
                    $cleanItem['description'] = PaymosSecurity::safeSubstr(trim($item['description']), 2000);
                }
                $sanitizedProducts[] = $cleanItem;
            }
            $payload['products'] = $sanitizedProducts;
        }

        $response = $this->request('POST', '/v1/invoices', $payload, [], true);
        self::assertSafeResponseCheckoutUrl($response);

        return $response;
    }

    /**
     * Fetch an invoice via GET /v1/invoices/{id}.
     *
     * @return array<string, mixed>
     */
    public function getInvoice(string $invoiceId): array
    {
        $this->requirePaymentKey();
        $cleanId = self::validateResourceId($invoiceId, 'invoice_id');
        $response = $this->request('GET', '/v1/invoices/' . rawurlencode($cleanId), null, [], true);
        self::assertSafeResponseCheckoutUrl($response);

        return $response;
    }

    /**
     * List invoices via GET /v1/invoices with canonical RFC 3986 query signing.
     *
     * @param array<string, scalar|list<scalar>|null> $filters
     * @return array<string, mixed>
     */
    public function listInvoices(array $filters = []): array
    {
        $this->requirePaymentKey();

        return $this->request('GET', '/v1/invoices', null, $filters, true);
    }

    /**
     * Cancel an open invoice via POST /v1/invoices/{id}/cancel.
     *
     * Live Paymos Merchant API requires a JSON body with a non-empty reason (1..500 chars).
     * Defaults to "Cancelled by merchant" when $reason is omitted (null).
     *
     * @return array<string, mixed>
     */
    public function cancelInvoice(string $invoiceId, ?string $reason = null): array
    {
        $this->requirePaymentKey();
        $cleanId = self::validateResourceId($invoiceId, 'invoice_id');

        $effectiveReason = $reason ?? 'Cancelled by merchant';
        if (PaymosSecurity::hasUnsafeControlChars($effectiveReason)) {
            throw new InvalidArgumentException('Cancellation reason must not contain control characters or invalid UTF-8.');
        }

        $cleanReason = trim($effectiveReason);
        $charLen = function_exists('mb_strlen')
            ? mb_strlen($cleanReason, 'UTF-8')
            : (int) preg_match_all('/./us', $cleanReason);
        if ($cleanReason === '' || $charLen > 500) {
            throw new InvalidArgumentException('Cancellation reason must be between 1 and 500 characters.');
        }

        return $this->request(
            'POST',
            '/v1/invoices/' . rawurlencode($cleanId) . '/cancel',
            ['reason' => $cleanReason],
            [],
            true
        );
    }

    /**
     * Create a server-calculated full or overpayment refund via POST /v1/refunds.
     *
     * @return array<string, mixed>
     */
    public function createRefund(string $invoiceId, string $mode, string $externalOrderId): array
    {
        $this->requirePaymentKey();
        $cleanInvoiceId = self::validateResourceId($invoiceId, 'invoice_id');
        $cleanMode = strtolower(trim($mode));
        if (!in_array($cleanMode, PaymosCatalog::REFUND_MODES, true)) {
            throw new InvalidArgumentException('Refund mode must be "full" or "overpayment".');
        }
        $cleanOrderId = trim($externalOrderId);
        if ($cleanOrderId === '' || strlen($cleanOrderId) > 200 || PaymosSecurity::hasUnsafeControlChars($cleanOrderId)) {
            throw new InvalidArgumentException('Refund external_order_id is required (max 200 chars, no control chars).');
        }

        return $this->request('POST', '/v1/refunds', [
            'invoice_id'        => $cleanInvoiceId,
            'mode'              => $cleanMode,
            'external_order_id' => $cleanOrderId,
        ], [], true);
    }

    /**
     * Build hardened cURL options with redirects disabled and TLS peer/host verification enabled.
     *
     * @param array<string, string> $headers
     * @return array<int, mixed>
     */
    public function buildCurlOptions(string $method, string $url, array $headers, string $body): array
    {
        $headerLines = [];
        foreach ($headers as $name => $value) {
            $headerLines[] = $name . ': ' . $value;
        }

        $options = [
            CURLOPT_URL            => $url,
            CURLOPT_CUSTOMREQUEST  => $method,
            CURLOPT_HTTPHEADER     => $headerLines,
            CURLOPT_RETURNTRANSFER => false,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_MAXREDIRS      => 0,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_TIMEOUT        => $this->timeoutSeconds,
            CURLOPT_CONNECTTIMEOUT => min(10, $this->timeoutSeconds),
        ];

        if (defined('CURLOPT_SSLVERSION') && defined('CURL_SSLVERSION_TLSv1_2')) {
            $options[CURLOPT_SSLVERSION] = CURL_SSLVERSION_TLSv1_2;
        }

        if (!$this->allowLoopback) {
            if (defined('CURLOPT_PROTOCOLS_STR')) {
                $options[CURLOPT_PROTOCOLS_STR] = 'https';
            }
            if (defined('CURLOPT_REDIR_PROTOCOLS_STR')) {
                $options[CURLOPT_REDIR_PROTOCOLS_STR] = 'https';
            }
            if (defined('CURLPROTO_HTTPS')) {
                $options[CURLOPT_PROTOCOLS] = CURLPROTO_HTTPS;
                if (defined('CURLOPT_REDIR_PROTOCOLS')) {
                    $options[CURLOPT_REDIR_PROTOCOLS] = CURLPROTO_HTTPS;
                }
            }
        }

        if ($body !== '') {
            $options[CURLOPT_POSTFIELDS] = $body;
        }

        return $options;
    }

    /**
     * Validate a strictly positive canonical decimal invoice amount (no leading zeros)
     * against currency decimal precision rules.
     *
     * @throws InvalidArgumentException
     */
    public static function validateAmount(mixed $rawAmount, string $currency): string
    {
        if (is_bool($rawAmount) || (!is_string($rawAmount) && !is_int($rawAmount) && !is_float($rawAmount))) {
            throw new InvalidArgumentException('Invoice amount must be a positive decimal string.');
        }

        $clean = trim((string) $rawAmount);
        if (
            preg_match(self::STRICT_DECIMAL_PATTERN, $clean) !== 1
            || preg_match('/[1-9]/', $clean) !== 1
        ) {
            throw new InvalidArgumentException('Invoice amount must be a strictly positive canonical decimal string without leading zeros.');
        }

        $maxDecimals = PaymosCatalog::getCurrencyDecimals($currency);
        if ($maxDecimals === null) {
            throw new InvalidArgumentException('Unsupported Paymos currency.');
        }

        if (str_contains($clean, '.')) {
            $frac = substr($clean, strpos($clean, '.') + 1);
            if ($maxDecimals === 0 || strlen($frac) > $maxDecimals) {
                throw new InvalidArgumentException('Invoice amount exceeds allowed decimal precision for currency.');
            }
        }

        return $clean;
    }

    /**
     * @param array<string, mixed>|null $payload
     * @param array<string, scalar|list<scalar>|null> $queryParams
     * @return array<string, mixed>
     */
    private function request(
        string $method,
        string $path,
        ?array $payload,
        array $queryParams,
        bool $authenticated
    ): array {
        $upperMethod = strtoupper(trim($method));
        $validPath = PaymosSigning::validatePath($path);
        $query = PaymosSigning::buildCanonicalQuery($queryParams);
        if ($this->apiSecret !== '') {
            PaymosSecurity::assertNoEmbeddedSecret($validPath, $this->apiSecret, 'request path');
            PaymosSecurity::assertNoEmbeddedSecret($query, $this->apiSecret, 'query string');
        }
        $body = $payload !== null
            ? json_encode($payload, JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES)
            : '';

        $headers = [
            'Accept'     => 'application/json',
            'User-Agent' => PaymosCatalog::userAgent(),
        ];

        if ($body !== '') {
            $headers['Content-Type'] = 'application/json; charset=utf-8';
        } elseif (in_array($upperMethod, ['POST', 'PUT', 'PATCH'], true)) {
            $headers['Content-Length'] = '0';
        }

        if ($authenticated) {
            if (!$this->hasCredentials()) {
                $res = PaymosSecurity::problemResponse(401, 'missing_api_credentials', 'Paymos API credentials are not configured.');
                throw new PaymosApiException(401, $res['payload']);
            }
            $timestamp = (string) ($this->clock)();
            $signed = PaymosSigning::buildSignedHeaders(
                $this->apiKey,
                $this->apiSecret,
                $timestamp,
                $upperMethod,
                $validPath,
                $query,
                $body
            );
            $headers['Authorization'] = $signed['Authorization'];
            $headers['X-Request-Timestamp'] = $signed['X-Request-Timestamp'];
        }

        $url = $this->baseUrl . $validPath . $query;
        $curlOptions = $this->buildCurlOptions($upperMethod, $url, $headers, $body);

        if ($this->transport !== null) {
            /** @var array{status:int, body:string} $result */
            $result = ($this->transport)($upperMethod, $url, $headers, $body, $curlOptions);
            $status = (int) ($result['status'] ?? 0);
            $rawBody = (string) ($result['body'] ?? '');
            if (strlen($rawBody) > self::MAX_RESPONSE_BYTES) {
                $res = PaymosSecurity::problemResponse(502, 'response_too_large', 'Upstream API response exceeded safety limit.');
                throw new PaymosApiException(502, $res['payload']);
            }
        } elseif (function_exists('curl_init')) {
            [$status, $rawBody] = $this->executeCurl($curlOptions);
        } else {
            [$status, $rawBody] = $this->executeStream($upperMethod, $url, $headers, $body);
        }

        if ($status >= 300 && $status < 400) {
            $res = PaymosSecurity::problemResponse(502, 'redirect_blocked', 'Upstream HTTP redirects are not permitted.');
            throw new PaymosApiException(502, $res['payload']);
        }

        if ($status < 200 || $status >= 300) {
            throw $this->buildSanitizedApiException($status, $rawBody);
        }

        if (trim($rawBody) === '') {
            $res = PaymosSecurity::problemResponse(502, 'empty_upstream_response', 'Paymos API returned an empty response body.');
            throw new PaymosApiException(502, $res['payload']);
        }

        try {
            $decoded = json_decode($rawBody, true, self::MAX_JSON_DEPTH, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            $res = PaymosSecurity::problemResponse(502, 'invalid_upstream_json', 'Paymos API returned malformed JSON.');
            throw new PaymosApiException(502, $res['payload']);
        }

        if (!is_array($decoded) || ($decoded !== [] && array_is_list($decoded))) {
            $res = PaymosSecurity::problemResponse(502, 'invalid_upstream_payload', 'Paymos API returned a non-object JSON payload.');
            throw new PaymosApiException(502, $res['payload']);
        }

        return $decoded;
    }

    /**
     * @param array<int, mixed> $options
     * @return array{0:int, 1:string}
     */
    private function executeCurl(array $options): array
    {
        $ch = curl_init();
        if ($ch === false) {
            $res = PaymosSecurity::problemResponse(502, 'transport_init_failed', 'Failed to initialize HTTPS client.');
            throw new PaymosApiException(502, $res['payload']);
        }

        $buffer = '';
        $bytesReceived = 0;
        $overflowed = false;

        $options[CURLOPT_WRITEFUNCTION] = static function ($handle, string $chunk) use (&$buffer, &$bytesReceived, &$overflowed): int {
            $len = strlen($chunk);
            if ($bytesReceived + $len > self::MAX_RESPONSE_BYTES) {
                $overflowed = true;

                return 0;
            }
            $buffer .= $chunk;
            $bytesReceived += $len;

            return $len;
        };

        curl_setopt_array($ch, $options);
        $ok = curl_exec($ch);
        $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $errno = curl_errno($ch);
        curl_close($ch);

        if ($overflowed) {
            $res = PaymosSecurity::problemResponse(502, 'response_too_large', 'Upstream API response exceeded safety limit.');
            throw new PaymosApiException(502, $res['payload']);
        }
        if ($ok === false || $errno !== 0) {
            $res = PaymosSecurity::problemResponse(502, 'upstream_transport_error', 'HTTPS transport error while contacting Paymos API.');
            throw new PaymosApiException(502, $res['payload']);
        }

        return [$status, $buffer];
    }

    /**
     * Build sanitized HTTP header lines for the native PHP stream transport,
     * ensuring Connection: close is always present to prevent keep-alive stalls.
     *
     * @param array<string, string> $headers
     * @return list<string>
     */
    public static function buildStreamHeaderLines(array $headers): array
    {
        $headerLines = [];
        $hasConnectionHeader = false;
        foreach ($headers as $name => $value) {
            if (PaymosSecurity::hasUnsafeControlChars($name) || PaymosSecurity::hasUnsafeControlChars($value)) {
                throw new InvalidArgumentException('HTTP header contains invalid control characters.');
            }
            if (strtolower(trim($name)) === 'connection') {
                $hasConnectionHeader = true;
            }
            $headerLines[] = $name . ': ' . $value;
        }
        if (!$hasConnectionHeader) {
            $headerLines[] = 'Connection: close';
        }

        return $headerLines;
    }

    /**
     * Native PHP stream fallback when ext-curl is not loaded.
     *
     * @param array<string, string> $headers
     * @return array{0:int, 1:string}
     */
    private function executeStream(string $method, string $url, array $headers, string $body): array
    {
        $headerLines = self::buildStreamHeaderLines($headers);

        $context = stream_context_create([
            'http' => [
                'method'           => $method,
                'header'           => implode("\r\n", $headerLines),
                'content'          => $body,
                'timeout'          => $this->timeoutSeconds,
                'ignore_errors'    => true,
                'follow_location'  => 0,
                'max_redirects'    => 0,
                'protocol_version' => 1.1,
            ],
            'ssl' => [
                'verify_peer'      => true,
                'verify_peer_name' => true,
            ],
        ]);

        $stream = @fopen($url, 'rb', false, $context);
        if ($stream === false) {
            $res = PaymosSecurity::problemResponse(502, 'upstream_transport_error', 'HTTPS transport error while contacting Paymos API.');
            throw new PaymosApiException(502, $res['payload']);
        }

        $meta = stream_get_meta_data($stream);
        $rawBody = stream_get_contents($stream, self::MAX_RESPONSE_BYTES + 1);
        fclose($stream);

        if (!is_string($rawBody)) {
            $res = PaymosSecurity::problemResponse(502, 'upstream_transport_error', 'Failed reading response from Paymos API.');
            throw new PaymosApiException(502, $res['payload']);
        }
        if (strlen($rawBody) > self::MAX_RESPONSE_BYTES) {
            $res = PaymosSecurity::problemResponse(502, 'response_too_large', 'Upstream API response exceeded safety limit.');
            throw new PaymosApiException(502, $res['payload']);
        }

        $status = 0;
        $wrapperData = $meta['wrapper_data'] ?? [];
        if (is_array($wrapperData)) {
            foreach ($wrapperData as $line) {
                if (is_string($line) && preg_match('/\AHTTP\/\d(?:\.\d)?\s+(\d{3})\b/', $line, $m) === 1) {
                    $status = (int) $m[1];
                }
            }
        }

        return [$status, $rawBody];
    }

    private function buildSanitizedApiException(int $status, string $rawBody): PaymosApiException
    {
        $resolvedStatus = ($status >= 400 && $status <= 599) ? $status : 502;
        $code = match ($resolvedStatus) {
            400     => 'validation',
            401     => 'authentication',
            403     => 'permission',
            404     => 'not_found',
            409     => 'conflict',
            410     => 'gone',
            415     => 'unsupported_media_type',
            429     => 'rate_limit',
            500     => 'server',
            503     => 'unavailable',
            default => $resolvedStatus >= 500 ? 'upstream_error' : 'bad_request',
        };
        $detail = 'Upstream Paymos API request failed.';
        $explicitSecrets = array_values(array_filter([$this->apiKey, $this->apiSecret]));

        if ($rawBody !== '' && strlen($rawBody) <= self::MAX_RESPONSE_BYTES) {
            try {
                $decoded = json_decode($rawBody, true, self::MAX_JSON_DEPTH, JSON_THROW_ON_ERROR);
            } catch (\JsonException) {
                $decoded = null;
            }
            if (is_array($decoded) && !array_is_list($decoded)) {
                if (isset($decoded['code']) && is_string($decoded['code']) && trim($decoded['code']) !== '') {
                    $code = PaymosSecurity::redactSecrets($decoded['code'], $explicitSecrets);
                }
                if (isset($decoded['detail']) && is_string($decoded['detail']) && trim($decoded['detail']) !== '') {
                    $detail = PaymosSecurity::redactSecrets($decoded['detail'], $explicitSecrets);
                }
            }
        }

        $problem = PaymosSecurity::problemResponse($resolvedStatus, $code, $detail);

        return new PaymosApiException($resolvedStatus, $problem['payload']);
    }

    private function requirePaymentKey(): void
    {
        if (!$this->hasCredentials()) {
            $res = PaymosSecurity::problemResponse(401, 'missing_api_credentials', 'Paymos API key and API secret must be configured.');
            throw new PaymosApiException(401, $res['payload']);
        }
        if (!PaymosCatalog::isPaymentApiKey($this->apiKey)) {
            $res = PaymosSecurity::problemResponse(403, 'invalid_api_key_scope', 'Invoice endpoints require a Paymos payment API key (pk_live_* or pk_test_*).');
            throw new PaymosApiException(403, $res['payload']);
        }
    }

    /**
     * @param array<string, mixed> $response
     */
    private static function assertSafeResponseCheckoutUrl(array $response): void
    {
        if (isset($response['payment_url']) && is_string($response['payment_url']) && $response['payment_url'] !== '') {
            if (!PaymosSecurity::isSafeCheckoutUrl($response['payment_url'])) {
                $res = PaymosSecurity::problemResponse(502, 'untrusted_checkout_url', 'Paymos API returned an untrusted checkout URL.');
                throw new PaymosApiException(502, $res['payload']);
            }
        }
    }

    private static function validateResourceId(string $id, string $name): string
    {
        $clean = trim($id);
        if (preg_match('/\A[A-Za-z0-9_-]{4,128}\z/', $clean) !== 1 || PaymosSecurity::containsSecretPrefix($clean)) {
            throw new InvalidArgumentException("Invalid Paymos {$name} format.");
        }

        return $clean;
    }
}
