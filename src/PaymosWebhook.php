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
 * Strict, fail-closed verifier for Paymos X-Webhook-Signature deliveries.
 *
 * Canonical header:
 *   X-Webhook-Signature: t={unix_seconds},v1={64-lower-hex}[,v1=...]
 *
 * Security invariants:
 * - Accepts ONLY the canonical X-Webhook-Signature header (never non-canonical aliases).
 * - Validates raw header byte length and control characters BEFORE trimming.
 * - Rejects invalid UTF-8 raw bodies before hashing or JSON decoding.
 * - Evaluates EVERY (secret, v1) pair across primary and optional previous secret without early exit.
 * - Enforces now > 0, 0 < tolerance <= 86400, no leading zeros on t=, max 16 v1= signatures,
 *   max 4096-byte header, max 1 MiB body, and constant-time hash_equals() comparison.
 */
final class PaymosWebhook
{
    public const SIGNATURE_HEADER = 'X-Webhook-Signature';
    public const DEFAULT_TOLERANCE_SECONDS = 300;
    public const MAX_TOLERANCE_SECONDS = 86400;
    public const MAX_HEADER_BYTES = 4096;
    public const MAX_BODY_BYTES = 1048576; // 1 MiB
    public const MAX_SIGNATURES = 16;
    public const MAX_JSON_DEPTH = 32;

    /**
     * Extract the single canonical X-Webhook-Signature header value from an HTTP header map.
     *
     * Validates raw byte length (<= 4096) and rejects control characters / invalid UTF-8
     * BEFORE trimming. Returns null when missing, empty, invalid, or duplicated.
     * Never accepts non-canonical header aliases.
     *
     * @param array<string, string|list<string>> $headers
     */
    public static function extractSignatureHeader(array $headers): ?string
    {
        $matches = [];
        foreach ($headers as $name => $value) {
            $normalized = strtolower(trim((string) $name));
            if ($normalized !== 'x-webhook-signature' && $normalized !== 'http_x_webhook_signature') {
                continue;
            }
            if (is_array($value)) {
                if (count($value) !== 1) {
                    return null;
                }
                $first = reset($value);
                if (!is_string($first)) {
                    return null;
                }
                $matches[] = $first;
            } elseif (is_string($value)) {
                $matches[] = $value;
            } else {
                return null;
            }
        }

        if (count($matches) !== 1) {
            return null;
        }

        $raw = $matches[0];
        if (strlen($raw) > self::MAX_HEADER_BYTES || PaymosSecurity::hasUnsafeControlChars($raw)) {
            return null;
        }

        $header = trim($raw);

        return $header !== '' ? $header : null;
    }

    /**
     * Compute a canonical X-Webhook-Signature header value ("t={unix},v1={hex}").
     *
     * @throws InvalidArgumentException
     */
    public static function sign(string $rawBody, string $secret, int $timestamp): string
    {
        if (preg_match('//u', $rawBody) !== 1) {
            throw new InvalidArgumentException('Webhook body must be valid UTF-8.');
        }
        if (PaymosSecurity::hasUnsafeControlChars($secret) || preg_match('/\s/', $secret) === 1 || trim($secret) === '') {
            throw new InvalidArgumentException('Webhook secret must be a non-empty string without whitespace or control characters.');
        }
        if ($timestamp <= 0) {
            throw new InvalidArgumentException('Webhook timestamp must be a positive Unix epoch in seconds.');
        }

        $digest = hash_hmac('sha256', $timestamp . '.' . $rawBody, $secret);

        return 't=' . $timestamp . ',v1=' . $digest;
    }

    /**
     * Strictly parse an X-Webhook-Signature header:
     *   t={unix_no_leading_zeros},v1={64-lower-hex}[,v1=...]
     *
     * Returns null on any format, length, control-char, duplicate-t, leading-zero,
     * uppercase-hex, or >16 v1 violation.
     *
     * @return array{timestamp:int, signatures:list<string>}|null
     */
    public static function parseHeader(string $signatureHeader): ?array
    {
        if ($signatureHeader === '' || strlen($signatureHeader) > self::MAX_HEADER_BYTES) {
            return null;
        }
        if (PaymosSecurity::hasUnsafeControlChars($signatureHeader)) {
            return null;
        }

        $header = trim($signatureHeader);
        if ($header === '') {
            return null;
        }

        $timestamp = null;
        $signatures = [];
        $parts = explode(',', $header);

        foreach ($parts as $rawPart) {
            $part = trim($rawPart);
            if ($part === '' || !str_contains($part, '=')) {
                return null;
            }

            [$key, $value] = explode('=', $part, 2);
            if ($key === '' || $value === '' || preg_match('/\s/', $key) === 1 || preg_match('/\s/', $value) === 1) {
                return null;
            }

            if ($key === 't') {
                if ($timestamp !== null) {
                    return null;
                }
                // Strictly positive integer with NO leading zeros (rejects "0" and "01700000000").
                if (preg_match('/\A[1-9][0-9]*\z/', $value) !== 1) {
                    return null;
                }
                $parsedTs = filter_var($value, FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
                if (!is_int($parsedTs)) {
                    return null;
                }
                $timestamp = $parsedTs;
            } elseif ($key === 'v1') {
                if (preg_match('/\A[0-9a-f]{64}\z/', $value) !== 1) {
                    return null;
                }
                if (count($signatures) >= self::MAX_SIGNATURES) {
                    return null;
                }
                $signatures[] = $value;
            } elseif (preg_match('/\A[a-z][a-z0-9_]{0,15}\z/', $key) !== 1) {
                return null;
            }
        }

        if ($timestamp === null || $signatures === []) {
            return null;
        }

        return [
            'timestamp'  => $timestamp,
            'signatures' => $signatures,
        ];
    }

    /**
     * Resolve expected is_test flag from an API key prefix.
     * pk_live_* / rk_live_* -> false (Production), pk_test_* / rk_test_* -> true (Sandbox), otherwise null.
     */
    public static function resolveApiKeyIsTest(?string $apiKey): ?bool
    {
        if (!is_string($apiKey)) {
            return null;
        }
        $clean = trim($apiKey);
        if (str_starts_with($clean, 'pk_live_') || str_starts_with($clean, 'rk_live_')) {
            return false;
        }
        if (str_starts_with($clean, 'pk_test_') || str_starts_with($clean, 'rk_test_')) {
            return true;
        }

        return null;
    }

    /**
     * Resolve expected is_test flag from an explicit webhook secret prefix.
     * whsec_live_* -> false (Production), whsec_test_* -> true (Sandbox), generic whsec_* -> null.
     */
    public static function resolveSecretIsTest(?string $secret): ?bool
    {
        if (!is_string($secret)) {
            return null;
        }
        $clean = trim($secret);
        if (str_starts_with($clean, 'whsec_live_')) {
            return false;
        }
        if (str_starts_with($clean, 'whsec_test_')) {
            return true;
        }

        return null;
    }

    /**
     * Verify a Paymos webhook signature strictly in constant time and return all active
     * signing secrets that matched (empty list when verification fails).
     *
     * Evaluates EVERY (secret, v1) combination across $secret and optional $previousSecret
     * without early exit.
     *
     * @return list<string>
     */
    public static function verifyMatchedSecrets(
        string $rawBody,
        string $signatureHeader,
        string $secret,
        ?string $previousSecret = null,
        int $toleranceSeconds = self::DEFAULT_TOLERANCE_SECONDS,
        ?int $now = null
    ): array {
        if ($toleranceSeconds <= 0 || $toleranceSeconds > self::MAX_TOLERANCE_SECONDS) {
            return [];
        }

        $currentTime = $now ?? time();
        if ($currentTime <= 0) {
            return [];
        }

        if (strlen($rawBody) > self::MAX_BODY_BYTES || preg_match('//u', $rawBody) !== 1) {
            return [];
        }

        $parsed = self::parseHeader($signatureHeader);
        if ($parsed === null) {
            return [];
        }

        $secrets = self::collectActiveSecrets($secret, $previousSecret);
        $hasConfiguredSecrets = $secrets !== [];
        $evalSecrets = $hasConfiguredSecrets ? $secrets : [hash('sha256', 'paymos_bludit_constant_time_fallback')];

        $timestamp = $parsed['timestamp'];
        $signatures = $parsed['signatures'];
        $withinWindow = abs($currentTime - $timestamp) <= $toleranceSeconds;
        $signedPayload = $timestamp . '.' . $rawBody;

        // Evaluate EVERY (secret, v1) pair with constant-time hash_equals and NO early exit.
        $matchedSecrets = [];
        foreach ($evalSecrets as $activeSecret) {
            $expected = hash_hmac('sha256', $signedPayload, $activeSecret);
            $secretMatched = 0;
            foreach ($signatures as $candidate) {
                if (hash_equals($expected, $candidate)) {
                    $secretMatched |= 1;
                }
            }
            if ($secretMatched === 1) {
                $matchedSecrets[] = $activeSecret;
            }
        }

        if (!$hasConfiguredSecrets || !$withinWindow || $matchedSecrets === []) {
            return [];
        }

        return $matchedSecrets;
    }

    /**
     * Verify a Paymos webhook signature strictly in constant time.
     *
     * Evaluates EVERY (secret, v1) combination across $secret and optional $previousSecret
     * without early exit. Fails closed on invalid UTF-8 body, invalid bounds, oversized
     * header/body, malformed headers, missing secret, replay window skew, or HMAC mismatch.
     */
    public static function verify(
        string $rawBody,
        string $signatureHeader,
        string $secret,
        ?string $previousSecret = null,
        int $toleranceSeconds = self::DEFAULT_TOLERANCE_SECONDS,
        ?int $now = null
    ): bool {
        return self::verifyMatchedSecrets($rawBody, $signatureHeader, $secret, $previousSecret, $toleranceSeconds, $now) !== [];
    }

    /**
     * Enforce environment parity across configured apiKey, matched signing secret prefix(es),
     * and strict boolean data.is_test in the decoded webhook event.
     *
     * @param array<string, mixed> $event
     * @param list<string>         $matchedSecrets
     * @throws RuntimeException with code 403 on environment_mismatch
     */
    public static function assertEnvironmentParity(
        array $event,
        array $matchedSecrets,
        ?string $apiKey = null
    ): void {
        $expectedIsTest = self::resolveApiKeyIsTest($apiKey);

        foreach ($matchedSecrets as $matchedSecret) {
            $secretIsTest = self::resolveSecretIsTest($matchedSecret);
            if ($secretIsTest !== null) {
                if ($expectedIsTest !== null && $expectedIsTest !== $secretIsTest) {
                    throw new RuntimeException(
                        'Webhook environment mismatch (environment_mismatch): signing secret conflicts with configured API key.',
                        403
                    );
                }
                $expectedIsTest = $secretIsTest;
            }
        }

        if ($expectedIsTest === null) {
            return;
        }

        $data = $event['data'] ?? null;
        if (
            !is_array($data)
            || !array_key_exists('is_test', $data)
            || !is_bool($data['is_test'])
            || $data['is_test'] !== $expectedIsTest
        ) {
            throw new RuntimeException(
                'Webhook environment mismatch (environment_mismatch): payload data.is_test does not match configured environment.',
                403
            );
        }
    }

    /**
     * Verify the signature against exact raw UTF-8 bytes FIRST, then decode and validate
     * the canonical Paymos webhook event envelope, and (when $enforceEnvironment is true
     * or $apiKey is non-empty) enforce strict boolean data.is_test environment parity.
     *
     * Throws RuntimeException with code 401 on signature failure, 400 on payload/envelope failure,
     * or 403 on environment_mismatch.
     *
     * @param list<int> $allowedVersions
     * @return array<string, mixed>
     * @throws RuntimeException
     */
    public static function verifyAndDecode(
        string $rawBody,
        string $signatureHeader,
        string $secret,
        ?string $previousSecret = null,
        int $toleranceSeconds = self::DEFAULT_TOLERANCE_SECONDS,
        ?int $now = null,
        array $allowedVersions = [1, 2],
        ?string $apiKey = null,
        bool $enforceEnvironment = false
    ): array {
        $matchedSecrets = self::verifyMatchedSecrets(
            $rawBody,
            $signatureHeader,
            $secret,
            $previousSecret,
            $toleranceSeconds,
            $now
        );
        if ($matchedSecrets === []) {
            throw new RuntimeException('Webhook signature verification failed.', 401);
        }

        if (trim($rawBody) === '') {
            throw new RuntimeException('Webhook body must be a non-empty JSON object.', 400);
        }

        try {
            $rawObject = json_decode($rawBody, false, self::MAX_JSON_DEPTH, JSON_THROW_ON_ERROR);
            $decoded = json_decode($rawBody, true, self::MAX_JSON_DEPTH, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            throw new RuntimeException('Webhook body is not valid JSON.', 400);
        }

        if (!$rawObject instanceof \stdClass || !is_array($decoded)) {
            throw new RuntimeException('Webhook payload must be a JSON object.', 400);
        }

        $eventId = isset($decoded['event_id']) && is_string($decoded['event_id'])
            ? trim($decoded['event_id'])
            : '';
        if ($eventId === '' || preg_match('/\A[A-Za-z0-9._:-]{1,128}\z/', $eventId) !== 1) {
            throw new RuntimeException('Webhook payload requires a valid string event_id.', 400);
        }

        $eventType = isset($decoded['event_type']) && is_string($decoded['event_type'])
            ? trim($decoded['event_type'])
            : '';
        if ($eventType === '' || preg_match('/\A[a-z0-9._-]{3,128}\z/', $eventType) !== 1) {
            throw new RuntimeException('Webhook payload requires a valid string event_type.', 400);
        }

        $version = $decoded['version'] ?? null;
        if (!is_int($version) || !in_array($version, $allowedVersions, true)) {
            throw new RuntimeException('Webhook payload schema version is missing or unsupported.', 400);
        }

        $occurredAt = $decoded['occurred_at'] ?? null;
        if (!is_int($occurredAt) || $occurredAt < 0) {
            throw new RuntimeException('Webhook payload requires a non-negative integer occurred_at.', 400);
        }

        // Verify raw JSON "data" is an object (stdClass) so empty {} is preserved while [] is rejected.
        if (!property_exists($rawObject, 'data') || !$rawObject->data instanceof \stdClass || !is_array($decoded['data'])) {
            throw new RuntimeException('Webhook payload requires an object data field.', 400);
        }

        if ($enforceEnvironment || ($apiKey !== null && trim($apiKey) !== '')) {
            self::assertEnvironmentParity($decoded, $matchedSecrets, $apiKey);
        }

        return $decoded;
    }

    /**
     * Collect validated non-empty active webhook secrets (primary + optional previous secret).
     *
     * @return list<string>
     */
    private static function collectActiveSecrets(string $secret, ?string $previousSecret): array
    {
        $result = [];
        foreach ([$secret, $previousSecret] as $candidate) {
            if (!is_string($candidate) || $candidate === '') {
                continue;
            }
            if (PaymosSecurity::hasUnsafeControlChars($candidate) || preg_match('/\s/', $candidate) === 1) {
                return [];
            }
            $result[] = $candidate;
        }

        return $result;
    }
}
