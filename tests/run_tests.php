<?php

/**
 * Standalone zero-dependency PHP 8.1+ test suite for the Paymos Bludit 3.x plugin.
 *
 * Covers:
 * - All 20/20 canonical vectors from tests/fixtures/contract.json (including tampered-body rejection)
 * - Bludit 3.x 60.plugins.php get_declared_classes() isolation & 99.security.php CSRF unset flow
 * - Signing, canonical query, RFC 3986 path/query validation, and active-secret leak prevention
 * - Constant-time webhook verification, header pre-trim checks, UTF-8 body validation, & rotation
 * - Checkout URL allowlist, strict base URL / port / SSRF validation, & null-safe secret redaction
 * - Exact Paymos catalog invariants (4 stablecoins + XAUT, 13/11 networks, 9 statuses, 18 events, 45 fiats)
 * - Bludit pluginPaymos lifecycle, shortcodes, XSS/CSRF form hardening, bounded streaming, & RFC 9457 responses
 *
 * Run with: php tests/run_tests.php
 */

declare(strict_types=1);

// Convert any PHP warnings/notices (e.g. Array to string conversion) into exceptions.
set_error_handler(static function (int $severity, string $message, string $file, int $line): bool {
    if (!(error_reporting() & $severity)) {
        return false;
    }
    throw new ErrorException($message, 0, $severity, $file, $line);
});

// Minimal Bludit 3.x base class & helper stubs for standalone plugin testing.
if (!class_exists('Plugin')) {
    class Plugin
    {
        /** @var array<string, mixed> */
        public array $dbFields = [];

        /** @var array<string, mixed> */
        public array $db = [];

        public int $saveCalls = 0;

        public function __construct()
        {
            $this->init();
            $this->db = $this->dbFields;
        }

        public function init()
        {
        }

        public function getValue(string $field): mixed
        {
            return $this->db[$field] ?? ($this->dbFields[$field] ?? '');
        }

        public function save(): bool
        {
            $this->saveCalls++;

            return true;
        }
    }
}

if (!class_exists('Alert')) {
    class Alert
    {
        /** @var list<string> */
        public static array $messages = [];

        public static function set(string $value, int $status = 0): void
        {
            self::$messages[] = $value;
        }
    }
}

// Verify C-1 inline as well before any Paymos\Bludit\* class is loaded:
$__classesBeforePluginInclude = get_declared_classes();
require_once __DIR__ . '/../plugin.php';
$__classesAfterPluginInclude = array_values(array_diff(get_declared_classes(), $__classesBeforePluginInclude));

use Paymos\Bludit\PaymosApiException;
use Paymos\Bludit\PaymosCatalog;
use Paymos\Bludit\PaymosClient;
use Paymos\Bludit\PaymosSecurity;
use Paymos\Bludit\PaymosSigning;
use Paymos\Bludit\PaymosWebhook;

final class MockBluditPage
{
    private string $renderedHtml;
    private string $rawMarkdown;

    public function __construct(string $renderedHtml, ?string $rawMarkdown = null)
    {
        $this->renderedHtml = $renderedHtml;
        $this->rawMarkdown = $rawMarkdown ?? $renderedHtml;
    }

    public function content(): string
    {
        return $this->renderedHtml;
    }

    public function contentRaw(): string
    {
        return $this->rawMarkdown;
    }

    public function setField(string $field, string $value): void
    {
        if ($field === 'content') {
            $this->renderedHtml = $value;
        }
    }
}

final class MockBluditSecurity
{
    private string $token;

    public function __construct(string $token)
    {
        $this->token = $token;
    }

    public function getTokenCSRF(): string
    {
        return $this->token;
    }

    public function validateTokenCSRF(string $token): bool
    {
        return $token !== '' && hash_equals($this->token, $token);
    }
}

final class MockBluditLanguage
{
    /** @var array<string, mixed> */
    private array $dict;

    /**
     * @param array<string, mixed> $dict
     */
    public function __construct(array $dict)
    {
        $this->dict = $dict;
    }

    public function get(string $key): string
    {
        return isset($this->dict[$key]) && is_string($this->dict[$key]) ? $this->dict[$key] : $key;
    }
}

final class MockBluditUrl
{
    private string $uri;

    public function __construct(string $uri)
    {
        $this->uri = $uri;
    }

    public function uri(): string
    {
        return $this->uri;
    }
}

final class TestablePluginPaymos extends pluginPaymos
{
    public string $mockRawBody = '';
    public int $readBodyCalls = 0;

    /** @var array{status:int, headers:array<string, string>, body:string}|null */
    public ?array $emittedResponse = null;

    protected function readRawRequestBody(int $maxBytes = PaymosWebhook::MAX_BODY_BYTES): string
    {
        $this->readBodyCalls++;

        return $this->mockRawBody;
    }

    protected function emitHttpResponse(int $status, array $headers, string $body): void
    {
        $this->emittedResponse = [
            'status'  => $status,
            'headers' => $headers,
            'body'    => $body,
        ];
    }

    /**
     * @return array<string, string>
     */
    public function exposeCollectRequestHeaders(): array
    {
        return $this->collectRequestHeaders();
    }
}

$passed = 0;
$failed = 0;

function assertTrue(bool $condition, string $message): void
{
    if (!$condition) {
        throw new RuntimeException('Assertion failed: ' . $message);
    }
}

function assertFalse(bool $condition, string $message): void
{
    if ($condition) {
        throw new RuntimeException('Assertion failed (expected false): ' . $message);
    }
}

function assertSame(mixed $expected, mixed $actual, string $message): void
{
    if ($expected !== $actual) {
        throw new RuntimeException(
            'Assertion failed: ' . $message
            . ' | expected=' . var_export($expected, true)
            . ' actual=' . var_export($actual, true)
        );
    }
}

function assertThrows(string $exceptionClass, callable $fn, string $message): Throwable
{
    try {
        $fn();
    } catch (Throwable $e) {
        if ($e instanceof $exceptionClass) {
            return $e;
        }
        throw new RuntimeException(
            "Assertion failed ({$message}): expected {$exceptionClass}, got " . $e::class . ': ' . $e->getMessage()
        );
    }
    throw new RuntimeException("Assertion failed ({$message}): expected {$exceptionClass} to be thrown.");
}

function runTest(string $name, callable $fn): void
{
    global $passed, $failed;
    try {
        $fn();
        $passed++;
        echo "[PASS] {$name}\n";
    } catch (Throwable $e) {
        $failed++;
        fwrite(STDERR, "[FAIL] {$name}: {$e->getMessage()}\n");
    }
}

/**
 * Run an isolated PHP CLI snippet and return [exitCode, stdout].
 *
 * @return array{0:int, 1:string}
 */
function runPhpSubprocess(string $code): array
{
    $descriptors = [
        0 => ['pipe', 'r'],
        1 => ['pipe', 'w'],
        2 => ['pipe', 'w'],
    ];
    $proc = proc_open([PHP_BINARY], $descriptors, $pipes);
    if (!is_resource($proc)) {
        throw new RuntimeException('Failed to spawn PHP subprocess.');
    }
    fwrite($pipes[0], "<?php\n" . $code);
    fclose($pipes[0]);
    $stdout = (string) stream_get_contents($pipes[1]);
    $stderr = (string) stream_get_contents($pipes[2]);
    fclose($pipes[1]);
    fclose($pipes[2]);
    $exitCode = proc_close($proc);

    return [$exitCode, trim($stdout . ($stderr !== '' ? "\n" . $stderr : ''))];
}

/**
 * @param array<string, mixed> $root
 * @param list<string>         $path
 */
function digPath(array $root, array $path): mixed
{
    $cur = $root;
    foreach ($path as $segment) {
        assertTrue(is_array($cur) && array_key_exists($segment, $cur), 'Missing expected JSON path segment: ' . $segment);
        $cur = $cur[$segment];
    }

    return $cur;
}

$contractPath = __DIR__ . '/fixtures/contract.json';
$contractJson = file_get_contents($contractPath);
assertTrue(is_string($contractJson) && $contractJson !== '', 'fixtures/contract.json must exist and be readable');
/** @var array<string, mixed> $contract */
$contract = json_decode($contractJson, true, 64, JSON_THROW_ON_ERROR);

// =========================================================================
// 1. ALL 20/20 CONFORMANCE VECTORS FROM contract.json
// =========================================================================

runTest('conformance: 1/20 post_signing vector', static function () use ($contract): void {
    $v = $contract['vectors']['post_signing'];
    assertSame($v['body_sha256'], PaymosSigning::hashBody($v['body']), 'post_signing body_sha256');
    assertSame(
        $v['signature'],
        PaymosSigning::sign($v['api_secret'], $v['timestamp'], $v['method'], $v['path'], $v['query'], $v['body']),
        'post_signing signature'
    );
    assertSame(
        $v['authorization'],
        PaymosSigning::authorizationHeader($v['api_key'], $v['api_secret'], $v['timestamp'], $v['method'], $v['path'], $v['query'], $v['body']),
        'post_signing authorization header'
    );
    $headers = PaymosSigning::buildSignedHeaders($v['api_key'], $v['api_secret'], $v['timestamp'], $v['method'], $v['path'], $v['query'], $v['body']);
    assertSame($v['authorization'], $headers['Authorization'], 'Authorization header');
    assertSame($v['timestamp'], $headers['X-Request-Timestamp'], 'X-Request-Timestamp header');
});

runTest('conformance: 2/20 post_empty_body_signing vector (body_hash === "" never sha256(""))', static function () use ($contract): void {
    $v = $contract['vectors']['post_empty_body_signing'];
    assertSame('', $v['body_sha256'], 'fixture expects empty body_sha256');
    assertSame('', PaymosSigning::hashBody(''), 'empty body hashes to ""');
    assertTrue(PaymosSigning::hashBody('') !== hash('sha256', ''), 'must never equal sha256("")');
    assertSame(
        $v['signature'],
        PaymosSigning::sign($v['api_secret'], $v['timestamp'], $v['method'], $v['path'], $v['query'], $v['body']),
        'post_empty_body_signing signature'
    );
    assertSame(
        $v['authorization'],
        PaymosSigning::authorizationHeader($v['api_key'], $v['api_secret'], $v['timestamp'], $v['method'], $v['path'], $v['query'], $v['body']),
        'post_empty_body_signing authorization header'
    );
});

runTest('conformance: 3/20 get_query_signing vector (RFC 3986 sorted keys & repeated values)', static function () use ($contract): void {
    $v = $contract['vectors']['get_query_signing'];
    $builtQuery = PaymosSigning::buildCanonicalQuery([
        'status'     => ['paid_over', 'paid'],
        'project_id' => 'prj/a',
        'limit'      => 50,
        'ignored'    => null,
    ]);
    assertSame($v['query'], $builtQuery, 'canonical query matches fixture exactly');
    assertSame(
        $v['signature'],
        PaymosSigning::sign($v['api_secret'], $v['timestamp'], $v['method'], $v['path'], $builtQuery, $v['body']),
        'get_query_signing signature'
    );
});

runTest('conformance: 4/20 webhook multi-v1 vector + tampered-body rejection', static function () use ($contract): void {
    $v = $contract['vectors']['webhook'];
    assertTrue(
        PaymosWebhook::verify($v['raw_body'], $v['header'], $v['secret'], null, (int) $v['tolerance_seconds'], (int) $v['now']),
        'canonical multi-v1 webhook verifies'
    );
    $decoded = PaymosWebhook::verifyAndDecode(
        $v['raw_body'],
        $v['header'],
        $v['secret'],
        null,
        (int) $v['tolerance_seconds'],
        (int) $v['now']
    );
    assertSame('evt_123', $decoded['event_id'], 'decoded event_id');
    assertSame('invoice.paid', $decoded['event_type'], 'decoded event_type');
    assertSame('inv_123', $decoded['data']['invoice_id'], 'decoded data.invoice_id');

    $tampered = str_replace('inv_123', 'inv_999', $v['raw_body']);
    assertFalse(
        PaymosWebhook::verify($tampered, $v['header'], $v['secret'], null, (int) $v['tolerance_seconds'], (int) $v['now']),
        'tampered webhook body must be rejected'
    );
});

runTest('conformance: 5-20/20 all 16 ton_webhooks vectors + tampered-body rejection', static function () use ($contract): void {
    $ton = $contract['vectors']['ton_webhooks'];
    $secret = (string) $ton['secret'];
    $now = (int) $ton['now'];
    $vectors = $ton['vectors'];
    assertSame(16, count($vectors), 'contract.json must contain all 16 ton_webhooks vectors');

    foreach ($vectors as $idx => $vec) {
        $name = (string) $vec['name'];
        $rawBody = (string) $vec['raw_body'];
        $header = (string) $vec['header'];

        assertTrue(
            PaymosWebhook::verify($rawBody, $header, $secret, null, 300, $now),
            "TON vector #{$idx} ({$name}) must verify"
        );
        $decoded = PaymosWebhook::verifyAndDecode($rawBody, $header, $secret, null, 300, $now, [1, 2]);
        assertSame($vec['event_id'], $decoded['event_id'], "TON vector ({$name}) event_id");
        assertSame($vec['event_type'], $decoded['event_type'], "TON vector ({$name}) event_type");
        assertSame($vec['version'], $decoded['version'], "TON vector ({$name}) version");

        foreach ($vec['expect'] as $check) {
            $actual = digPath($decoded['data'], $check['path']);
            assertSame($check['value'], $actual, "TON vector ({$name}) expect path " . implode('.', $check['path']));
        }

        $tampered = str_replace('10.50', '10.51', $rawBody);
        assertTrue($tampered !== $rawBody, "TON vector ({$name}) tamper changed body");
        assertFalse(
            PaymosWebhook::verify($tampered, $header, $secret, null, 300, $now),
            "TON vector ({$name}) tampered body must fail verification"
        );
    }
});

// =========================================================================
// 2. BLUDIT 3.x REAL RUNTIME COMPATIBILITY (C-1, C-2, M-3 SUBDIRECTORY)
// =========================================================================

runTest('bludit C-1: include_once(plugin.php) declares ONLY pluginPaymos for 60.plugins.php compatibility', static function () use ($__classesAfterPluginInclude): void {
    // Verify in-process first
    assertSame(['pluginPaymos'], $__classesAfterPluginInclude, 'inline get_declared_classes() diff must contain ONLY pluginPaymos');

    // Verify in a completely clean PHP subprocess simulating real Bludit bl-kernel/boot/rules/60.plugins.php
    $pluginFile = str_replace('\\', '/', (string) realpath(__DIR__ . '/../plugin.php'));
    $code = <<<PHP
class Plugin {
    public array \$dbFields = [];
    public array \$db = [];
    public function directoryName(): string { return 'paymos'; }
    public function init() {}
}
\$before = get_declared_classes();
include_once '{$pluginFile}';
\$after = get_declared_classes();
\$diff = array_values(array_diff(\$after, \$before));
if (\$diff !== ['pluginPaymos']) {
    fwrite(STDERR, 'Unexpected declared classes: ' . json_encode(\$diff));
    exit(1);
}
foreach (\$diff as \$cls) {
    \$inst = new \$cls();
    \$inst->init();
    if (\$inst->directoryName() !== 'paymos') {
        exit(2);
    }
}
echo 'BLUDIT_60_PLUGINS_OK';
PHP;
    [$rc, $out] = runPhpSubprocess($code);
    assertSame(0, $rc, 'Clean Bludit 60.plugins.php subprocess failed: ' . $out);
    assertSame('BLUDIT_60_PLUGINS_OK', trim($out), 'Clean Bludit 60.plugins.php output');
});

runTest('bludit C-2 & M-3: 99.security.php unset(tokenCSRF) pipeline + HTML_PATH_ROOT subdirectory dispatch', static function (): void {
    $pluginFile = str_replace('\\', '/', (string) realpath(__DIR__ . '/../plugin.php'));
    $code = <<<PHP
define('BLUDIT', true);
define('HTML_PATH_ROOT', '/blog/');
class Plugin {
    public array \$dbFields = [];
    public array \$db = [];
    public int \$saves = 0;
    public function __construct() { \$this->init(); \$this->db = \$this->dbFields; }
    public function init() {}
    public function getValue(string \$k) { return \$this->db[\$k] ?? ''; }
    public function save(): bool { \$this->saves++; return true; }
}
class Sec {
    public function validateTokenCSRF(string \$t): bool { return \$t === 'valid_tok'; }
}
class Login {
    public bool \$logged = true;
    public function isLogged(): bool { return \$this->logged; }
}
class UrlStub {
    public function __construct(private string \$u) {}
    public function uri(): string { return \$this->u; }
}
include_once '{$pluginFile}';

class SubPlugin extends pluginPaymos {
    public string \$body = '';
    public ?array \$emitted = null;
    protected function readRawRequestBody(int \$maxBytes = 1048576): string { return \$this->body; }
    protected function emitHttpResponse(int \$s, array \$h, string \$b): void { \$this->emitted = ['status'=>\$s,'headers'=>\$h,'body'=>\$b]; }
}

\$GLOBALS['security'] = new Sec();
\$login = new Login();
\$GLOBALS['login'] = \$login;
\$p = new SubPlugin();

// 1. Real Bludit 99.security.php: validated tokenCSRF & unset(\$_POST['tokenCSRF']) inside logged-in POST
\$_SERVER['REQUEST_METHOD'] = 'POST';
\$_POST = ['apiKey' => 'pk_test_bludit', 'baseUrl' => 'https://api.paymos.io', 'webhookPath' => '/paymos/webhook', 'webhookTolerance' => '300'];
if (!\$p->post() || \$p->saves !== 1) { fwrite(STDERR, 'failed real bludit unset csrf'); exit(1); }

// 2. Absent tokenCSRF when user is NOT logged in MUST fail
\$login->logged = false;
if (\$p->post()) { fwrite(STDERR, 'must fail when logged out'); exit(2); }

// 3. Absent tokenCSRF on non-POST MUST fail
\$login->logged = true;
\$_SERVER['REQUEST_METHOD'] = 'GET';
if (\$p->post()) { fwrite(STDERR, 'must fail on GET'); exit(3); }

// 4. Present but invalid/empty tokenCSRF inside BLUDIT MUST STILL fail
\$_SERVER['REQUEST_METHOD'] = 'POST';
\$_POST['tokenCSRF'] = '';
if (\$p->post()) { fwrite(STDERR, 'must fail on empty tokenCSRF'); exit(4); }
\$_POST['tokenCSRF'] = 'wrong';
if (\$p->post()) { fwrite(STDERR, 'must fail on wrong tokenCSRF'); exit(5); }

// 5. HTML_PATH_ROOT '/blog/' stripped cleanly in beforeSiteLoad()
\$p->db['webhookSecret'] = 'whsec_subdir_test';
\$now = time();
\$payload = '{"event_id":"evt_sub_1","event_type":"invoice.paid","version":1,"occurred_at":' . \$now . ',"data":{"invoice_id":"inv_1","is_test":true}}';
\$sig = \\Paymos\\Bludit\\PaymosWebhook::sign(\$payload, 'whsec_subdir_test', \$now);
\$p->body = \$payload;
\$GLOBALS['url'] = new UrlStub('/blog/paymos/webhook');
\$_SERVER['REQUEST_METHOD'] = 'POST';
\$_SERVER['CONTENT_TYPE'] = 'application/json; charset=utf-8';
\$_SERVER['HTTP_X_WEBHOOK_SIGNATURE'] = \$sig;
\$p->beforeSiteLoad();
if (\$p->emitted === null || \$p->emitted['status'] !== 200) {
    fwrite(STDERR, 'subdir dispatch failed: ' . json_encode(\$p->emitted));
    exit(6);
}
echo 'BLUDIT_99_SECURITY_AND_SUBDIR_OK';
PHP;
    [$rc, $out] = runPhpSubprocess($code);
    assertSame(0, $rc, 'Bludit 99.security.php + HTML_PATH_ROOT subprocess failed: ' . $out);
    assertSame('BLUDIT_99_SECURITY_AND_SUBDIR_OK', trim($out), 'Bludit 99.security.php + HTML_PATH_ROOT output');
});

// =========================================================================
// 3. SIGNING, CANONICAL PATH & QUERY SECURITY EDGE CASES (H-4, H-5)
// =========================================================================

runTest('signing H-4 & H-5: rejects control, non-ASCII, RFC 3986 disallowed, bad %, traversal, over-encoding, key/secret prefixes, and embedded active secret', static function (): void {
    $badPaths = [
        '',
        'v1/invoices',
        "/v1/invoices\x00",
        "/v1/invoices\r\nX-Injected: 1",
        "/v1/invoices\x7f",
        "/v1/invoices\u{0085}",
        "/v1/invoices\u{009F}",
        "/v1/invoices\u{2028}",
        "/v1/invoices\u{2029}",
        "/v1/invoices\xFF\xFE",
        '/v1/café',            // non-ASCII UTF-8
        '/v1/invoices/{id}',   // RFC 3986 disallowed {}
        '/v1/invoices/[1]',    // RFC 3986 disallowed []
        '/v1/invoices/a|b',    // RFC 3986 disallowed |
        '/v1/invoices/a^b',    // RFC 3986 disallowed ^
        '/v1/invoices/a<b',    // RFC 3986 disallowed <
        '/v1/invoices/a>b',    // RFC 3986 disallowed >
        '/v1/invoices/a"b',    // RFC 3986 disallowed "
        "/v1/invoices/a'b",    // RFC 3986 disallowed '
        '/v1/invoices/a`b',    // RFC 3986 disallowed `
        '/v1/invoices/%',      // malformed %
        '/v1/invoices/%2',     // malformed %2
        '/v1/invoices/%ZZ',    // malformed %ZZ
        '/v1/invoices/%00',
        '/v1/invoices/%0a',
        '/v1/invoices/%7F',
        '/v1/invoices/%C2%85',
        '/v1/invoices/%E2%80%A8',
        '/v1/invoices/%E2%80%A9',
        '/v1/invoices?a=1',
        '/v1/invoices#frag',
        '/v1/invoices\\admin',
        '/v1/invoices/%5cadmin',
        '/v1/../v2/invoices',
        '/v1/./invoices',
        '/v1/%2e%2e/secret',
        '/v1/%252525252525252e', // >6 passes over-encoding
        '/v1/invoices/inv_sk_123',
        '/v1/invoices/inv_pk_123',
        '/v1/invoices/pk_live_12345',
        '/v1/invoices/pk_test_12345',
        '/v1/invoices/sk_test_leak',
        '/v1/invoices/sk_live_redacted',
        '/v1/invoices/whsec_leak',
        '/v1/invoices/wgt_leak',
        '/v1/invoices/rk_test_leak',
        '/v1/invoices/foo_rs_live_leak',
        '/v1/invoices/sk%5Ftest%5Fleak',
    ];

    foreach ($badPaths as $bad) {
        assertThrows(
            InvalidArgumentException::class,
            static fn() => PaymosSigning::validatePath($bad),
            'Bad path must throw: ' . bin2hex($bad)
        );
    }

    // Benign words sharing suffixes MUST be preserved!
    assertSame('/v1/inv_orders_test_123', PaymosSigning::validatePath('/v1/inv_orders_test_123'), 'inv_orders_test_123 preserved');
    assertSame('/v1/inv_users_live_789', PaymosSigning::validatePath('/v1/inv_users_live_789'), 'inv_users_live_789 preserved');
    assertSame('/v1/inv_Park_test_42', PaymosSigning::validatePath('/v1/inv_Park_test_42'), 'inv_Park_test_42 preserved');

    $badQueries = [
        'limit=50',
        '?',
        '?a=1?b=2',
        '?&a=1',
        '?a=1&',
        '?a=1&&b=2',
        '?=val',
        '?a=1#frag',
        '?a=1\\2',
        '?a=%5c',
        '?a=café',
        '?a={1}',
        '?a=[1]',
        '?a=1|2',
        '?a=1^2',
        '?a=1<2',
        '?a=1>2',
        '?a="1"',
        "?a='1'",
        '?a=`1`',
        '?a=%',
        '?a=%2',
        '?a=%GG',
        "?a=1\x00",
        "?a=1\x7f",
        "?a=1\u{0080}",
        "?a=1\u{2029}",
        "?a=1\xFF",
        '?a=%0d%0a',
        '?a=%c2%9f',
        '?a=%e2%80%a9',
        '?a=%2525252525252520',
        '?key=inv_sk_123',
        '?key=inv_pk_123',
        '?key=pk_live_12345',
        '?key=pk_test_12345',
        '?key=sk_test_leak',
        '?key=sk_live_redacted',
        '?key=whsec_leak',
        '?key=wgt_leak',
        '?key=x_rk_live_leak',
    ];

    foreach ($badQueries as $bad) {
        assertThrows(
            InvalidArgumentException::class,
            static fn() => PaymosSigning::validateCanonicalQuery($bad),
            'Bad query must throw: ' . bin2hex($bad)
        );
    }

    // Active $apiSecret embedded in path or query (raw, encoded, or adjacent to %FF) MUST throw in sign()
    $customSecret = 'my_custom_active_secret_99';
    foreach ([
        ['/v1/invoices/' . $customSecret, ''],
        ['/v1/invoices/' . rawurlencode($customSecret), ''],
        ['/v1/invoices/' . rawurlencode(rawurlencode($customSecret)), ''],
        ['/v1/invoices/%FF' . $customSecret, ''],
        ['/v1/invoices', '?ref=' . $customSecret],
        ['/v1/invoices', '?ref=' . rawurlencode($customSecret)],
        ['/v1/invoices', '?ref=%FF' . $customSecret],
    ] as [$p, $q]) {
        assertThrows(
            InvalidArgumentException::class,
            static fn() => PaymosSigning::sign($customSecret, '1700000000', 'GET', $p, $q, ''),
            'Active secret embedded in path/query must throw: ' . $p . $q
        );
    }

    // Benign query values preserved
    $benignQuery = PaymosSigning::buildCanonicalQuery([
        'ref' => 'inv_orders_test_123',
        'usr' => 'inv_users_live_789',
        'loc' => 'inv_Park_test_42',
    ]);
    assertSame('?loc=inv_Park_test_42&ref=inv_orders_test_123&usr=inv_users_live_789', $benignQuery, 'benign query identifiers preserved');

    // UUID v4 generator format check
    $uuid = PaymosSigning::generateUuidV4();
    assertSame(36, strlen($uuid), 'UUID v4 length is 36');
    assertTrue(
        preg_match('/\A[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\z/', $uuid) === 1,
        'UUID v4 format valid'
    );
});

// =========================================================================
// 4. WEBHOOK VERIFICATION EDGE CASES (H-7)
// =========================================================================

runTest('webhook H-7: primary/previous rotation, pre-trim header checks, invalid UTF-8 body rejection, strict bounds', static function (): void {
    $body = '{"event_id":"evt_rot_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1"}}';
    $primary = 'whsec_primary_secret';
    $previous = 'whsec_previous_secret';
    $now = 1700000000;

    $sigPrimary = PaymosWebhook::sign($body, $primary, $now);
    $sigPrevious = PaymosWebhook::sign($body, $previous, $now);

    assertTrue(PaymosWebhook::verify($body, $sigPrimary, $primary, $previous, 300, $now), 'primary secret matches');
    assertTrue(PaymosWebhook::verify($body, $sigPrevious, $primary, $previous, 300, $now), 'previous rotation secret matches');
    assertFalse(PaymosWebhook::verify($body, $sigPrevious, $primary, null, 300, $now), 'previous secret fails without rotation configured');

    // H-7: Invalid UTF-8 raw body rejected by BOTH verify() and sign()
    $badUtf8 = "\xFF\xFE{\"event_id\":\"evt_bad\"}";
    assertThrows(InvalidArgumentException::class, static fn() => PaymosWebhook::sign($badUtf8, $primary, $now), 'sign() rejects invalid UTF-8 body');
    $manualBadSig = 't=' . $now . ',v1=' . hash_hmac('sha256', $now . '.' . $badUtf8, $primary);
    assertFalse(PaymosWebhook::verify($badUtf8, $manualBadSig, $primary, null, 300, $now), 'verify() rejects invalid UTF-8 body even with matching HMAC');

    // H-7: extractSignatureHeader() checks length & control chars BEFORE trimming
    assertSame(null, PaymosWebhook::extractSignatureHeader(['X-Webhook-Signature' => "\n" . $sigPrimary]), 'leading LF rejected before trim');
    assertSame(null, PaymosWebhook::extractSignatureHeader(['X-Webhook-Signature' => $sigPrimary . "\r"]), 'trailing CR rejected before trim');
    assertSame(null, PaymosWebhook::extractSignatureHeader(['X-Webhook-Signature' => str_repeat(' ', 4097) . $sigPrimary]), 'space-padded >4096B header rejected before trim');

    // Strict bounds
    assertFalse(PaymosWebhook::verify($body, $sigPrimary, $primary, null, 300, 0), 'now=0 rejected');
    assertFalse(PaymosWebhook::verify($body, $sigPrimary, $primary, null, 300, -10), 'negative now rejected');
    assertFalse(PaymosWebhook::verify($body, $sigPrimary, $primary, null, 0, $now), 'tolerance=0 rejected');
    assertFalse(PaymosWebhook::verify($body, $sigPrimary, $primary, null, -1, $now), 'negative tolerance rejected');
    assertFalse(PaymosWebhook::verify($body, $sigPrimary, $primary, null, 86401, $now), 'tolerance > 86400 rejected');
    assertTrue(PaymosWebhook::verify($body, $sigPrimary, $primary, null, 86400, $now + 86400), 'tolerance === 86400 boundary accepted');
    assertFalse(PaymosWebhook::verify($body, $sigPrimary, $primary, null, 300, $now + 301), 'expired timestamp rejected');
    assertFalse(PaymosWebhook::verify($body, $sigPrimary, $primary, null, 300, $now - 301), 'future timestamp rejected');

    $digest = hash_hmac('sha256', "1700000000.{$body}", $primary);
    assertFalse(PaymosWebhook::verify($body, "t=01700000000,v1={$digest}", $primary, null, 300, $now), 'leading zero on t= rejected');
    assertFalse(PaymosWebhook::verify($body, "t=0,v1={$digest}", $primary, null, 300, 1), 't=0 rejected');
    assertFalse(PaymosWebhook::verify($body, "t={$now},t={$now},v1={$digest}", $primary, null, 300, $now), 'duplicate t= rejected');
    assertFalse(PaymosWebhook::verify($body, "t={$now},v1=" . strtoupper($digest), $primary, null, 300, $now), 'uppercase hex v1= rejected');

    $fakes15 = array_fill(0, 15, 'v1=' . str_repeat('a', 64));
    $header16 = "t={$now}," . implode(',', $fakes15) . ",v1={$digest}";
    assertTrue(PaymosWebhook::verify($body, $header16, $primary, null, 300, $now), '16 v1 entries accepted');
    $header17 = "t={$now}," . implode(',', array_fill(0, 16, 'v1=' . str_repeat('a', 64))) . ",v1={$digest}";
    assertFalse(PaymosWebhook::verify($body, $header17, $primary, null, 300, $now), '17 v1 entries rejected');

    $oversizedHeader = "t={$now},v1={$digest},pad=" . str_repeat('x', 4096);
    assertFalse(PaymosWebhook::verify($body, $oversizedHeader, $primary, null, 300, $now), 'header > 4096B rejected');

    $oversizedBody = str_repeat('A', PaymosWebhook::MAX_BODY_BYTES + 1);
    $oversizedSig = PaymosWebhook::sign($oversizedBody, $primary, $now);
    assertFalse(PaymosWebhook::verify($oversizedBody, $oversizedSig, $primary, null, 300, $now), 'body > 1 MiB rejected');

    assertSame($sigPrimary, PaymosWebhook::extractSignatureHeader(['X-Webhook-Signature' => $sigPrimary]), 'exact header extracted');
    assertSame($sigPrimary, PaymosWebhook::extractSignatureHeader(['x-webhook-signature' => $sigPrimary]), 'lowercase header extracted');
    assertSame(null, PaymosWebhook::extractSignatureHeader(['X-Other-Signature' => $sigPrimary]), 'non-canonical header ignored');
    assertSame(null, PaymosWebhook::extractSignatureHeader(['X-Webhook-Signature' => [$sigPrimary, $sigPrimary]]), 'duplicate header rejected');
});

// =========================================================================
// 5. CHECKOUT URL ALLOWLIST (H-4) & SECRET REDACTION (H-6)
// =========================================================================

runTest('security H-4: isSafeCheckoutUrl strictly allows canonical URLs and rejects key/secret prefixes while preserving benign names', static function (): void {
    $valid = [
        'https://checkout.paymos.io/invoice/inv_74BPZFhr9qy9Uz2fbRkdJX',
        'https://pay.paymos.io/i/inv_prod_1',
        'https://checkout.paymos.io/invoice/inv_orders_test_123',
        'https://checkout.paymos.io/invoice/inv_users_live_789',
        'https://pay.paymos.io/i/inv_Park_test_42',
        'https://checkout.paymos.io/invoice/' . str_repeat('a', 128),
        'https://pay.paymos.io/i/A_0-z',
    ];
    foreach ($valid as $url) {
        assertTrue(PaymosSecurity::isSafeCheckoutUrl($url), 'Expected safe checkout URL: ' . $url);
    }

    $invalid = [
        '',
        'http://checkout.paymos.io/invoice/inv_1',
        'https://checkout.paymos.io:443/invoice/inv_1',
        'https://checkout.paymos.io:/invoice/inv_1',
        'https://user:pass@checkout.paymos.io/invoice/inv_1',
        'https://user@pay.paymos.io/i/inv_1',
        'https://checkout.paymos.io/invoice/inv_1?foo=bar',
        'https://checkout.paymos.io/invoice/inv_1#frag',
        'https://checkout.paymos.io/invoice/inv_1%2Ffoo',
        'https://checkout.paymos.io/invoice/inv_1\\foo',
        'https://checkout.paymos.io/invoice/inv_1/extra',
        'https://checkout.paymos.io/invoice/inv_1/',
        'https://checkout.paymos.io/invoice/../inv_1',
        'https://checkout.paymos.io/i/inv_1',
        'https://pay.paymos.io/invoice/inv_1',
        'https://' . 'paymos.io/i/inv_1',
        'https://evil.paymos.io/invoice/inv_1',
        'https://checkout.paymos.io/invoice/',
        'https://checkout.paymos.io/invoice/' . str_repeat('a', 129),
        'https://checkout.paymos.io/invoice/inv_sk_123',
        'https://checkout.paymos.io/invoice/inv_pk_123',
        'https://checkout.paymos.io/invoice/pk_live_12345',
        'https://checkout.paymos.io/invoice/pk_test_12345',
        'https://checkout.paymos.io/invoice/sk_test_leak',
        'https://checkout.paymos.io/invoice/whsec_leak',
        'https://checkout.paymos.io/invoice/wgt_leak',
        'javascript:alert(1)',
        "https://checkout.paymos.io/invoice/inv_1\n",
    ];
    foreach ($invalid as $url) {
        assertFalse(PaymosSecurity::isSafeCheckoutUrl($url), 'Expected unsafe checkout URL rejected: ' . $url);
    }
});

runTest('security H-6: redactSecrets null-safety, >=6 floor, prose/quote/punctuation preservation, and partial v1 redaction', static function (): void {
    // 1. Null-safe
    assertSame('', PaymosSecurity::redactSecrets(null), 'null returns empty string');
    assertSame('', PaymosSecurity::redactSecrets(''), 'empty returns empty string');

    // 2. Explicit secrets shorter than 6 chars are ignored
    assertSame('Status abc 12345 ok.', PaymosSecurity::redactSecrets('Status abc 12345 ok.', ['abc', '12345', 'REDAC']), '<6 explicit secrets ignored');

    // 3. Prose & already-redacted strings preserved verbatim
    assertSame('Invalid HMAC-SHA256 signature.', PaymosSecurity::redactSecrets('Invalid HMAC-SHA256 signature.'), 'prose HMAC-SHA256 signature preserved');
    assertSame('HMAC-SHA256 [REDACTED]: ok', PaymosSecurity::redactSecrets('HMAC-SHA256 [REDACTED]: ok'), 'HMAC-SHA256 [REDACTED]: ok preserved');

    // 4. JSON-escaped quotes and trailing sentence punctuation preserved
    assertSame('{\"key\":\"[REDACTED]\"}', PaymosSecurity::redactSecrets('{\"key\":\"sk_test_abc\"}'), 'JSON-escaped quotes preserved');
    assertSame('Rejected key [REDACTED].', PaymosSecurity::redactSecrets('Rejected key sk_test_abc.'), 'trailing period preserved on key');
    assertSame('Failed HMAC-SHA256 [REDACTED]!', PaymosSecurity::redactSecrets('Failed HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=!'), 'trailing ! preserved on HMAC');
    assertSame('Header \"HMAC-SHA256 [REDACTED]\"', PaymosSecurity::redactSecrets('Header \"HMAC-SHA256 pk_test_key:AS+sig=\"'), 'JSON-escaped quotes preserved on HMAC');

    // 5. Partial/masked v1= hex fully redacted without leaking trailing hex
    assertSame('Bad v1=[REDACTED].', PaymosSecurity::redactSecrets('Bad v1=8f628229[REDACTED]005b.'), 'partial [REDACTED] v1 fully scrubbed');
    assertSame('Bad t=[REDACTED],v1=[REDACTED]!', PaymosSecurity::redactSecrets('Bad t=1700000000,v1=8f628229****005b!'), 'masked **** v1 fully scrubbed');
    assertFalse(str_contains(PaymosSecurity::redactSecrets('v1=8f628229[REDACTED]005b'), '005b'), 'no trailing 005b hex leak');
    assertFalse(str_contains(PaymosSecurity::redactSecrets('t=1700000000,v1=8f628229****005b'), '8f628229'), 'no leading hex leak');

    // 6. Full suite: explicit raw/JSON/URL upper+lower/base64, partial HMAC, bearer, Paymos keys, benign preservation
    $explicit = 'sec/ret+val=42';
    $jsonEscaped = 'sec\/ret+val=42';
    $urlUpper = rawurlencode($explicit);
    $urlLower = strtolower($urlUpper);
    $b64 = base64_encode($explicit);
    $bearerWord = 'Bear' . 'er';

    $sample = implode(' | ', [
        "raw={$explicit}",
        "json={$jsonEscaped}",
        "upper={$urlUpper}",
        "lower={$urlLower}",
        "b64={$b64}",
        'HMAC-SHA256 pk_test_[REDACTED]:sig123',
        'pk_test_key:AS+[REDACTED]wak=',
        't=1700000000,v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b',
        'Authorization: ' . $bearerWord . ' tok_secret_value_123.',
        'sk_live_redacted',
        'sk_test_secret_123',
        'pk_live_abc123',
        'pk_test_key_456',
        'whsec_test_secret',
        'benign=orders_test_1,users_live_2,Park_test_3',
    ]);

    $redacted = PaymosSecurity::redactSecrets($sample, [$explicit]);

    foreach ([
        $explicit,
        $jsonEscaped,
        $urlUpper,
        $urlLower,
        $b64,
        'sig123',
        'AS+[REDACTED]wak=',
        '8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b',
        'tok_secret_value_123',
        'sk_live_redacted',
        'sk_test_secret_123',
        'pk_live_abc123',
        'pk_test_key_456',
        'whsec_test_secret',
    ] as $leaked) {
        assertFalse(str_contains($redacted, $leaked), 'Must redact sensitive fragment: ' . $leaked);
    }

    assertTrue(str_contains($redacted, 'HMAC-SHA256 [REDACTED]'), 'partial HMAC scrubbed');
    assertTrue(str_contains($redacted, 'Authorization: [REDACTED].'), 'bearer scrubbed while preserving trailing period');
    assertTrue(str_contains($redacted, 'orders_test_1'), 'orders_test_1 preserved');
    assertTrue(str_contains($redacted, 'users_live_2'), 'users_live_2 preserved');
    assertTrue(str_contains($redacted, 'Park_test_3'), 'Park_test_3 preserved');
});

// =========================================================================
// 6. CATALOG CANON
// =========================================================================

runTest('catalog: exact 4 stablecoins + gold-backed XAUT, 13/11 networks, 9 statuses, 18 events, 45 fiats', static function (): void {
    assertSame(['USDT', 'USDC', 'USD1', 'DAI'], PaymosCatalog::STABLECOIN_ASSETS, '4 stablecoins');
    assertSame(['XAUT'], PaymosCatalog::GOLD_BACKED_ASSETS, '1 gold-backed asset XAUT');
    assertFalse(PaymosCatalog::isStablecoin('XAUT'), 'XAUT must never be classified as a stablecoin');
    assertTrue(PaymosCatalog::isGoldBackedAsset('XAUT'), 'XAUT is gold-backed');
    assertSame(2, PaymosCatalog::getCurrencyDecimals('USDT'), 'USDT 2dp');
    assertSame(2, PaymosCatalog::getCurrencyDecimals('DAI'), 'DAI 2dp');
    assertSame(6, PaymosCatalog::getCurrencyDecimals('XAUT'), 'XAUT 6dp');

    assertSame(13, count(PaymosCatalog::DEPOSIT_NETWORKS), '13 deposit networks');
    assertSame(11, count(PaymosCatalog::WITHDRAWAL_NETWORKS), '11 withdrawal networks');
    assertTrue(PaymosCatalog::isSupportedDepositNetwork('NEAR'), 'NEAR deposit supported');
    assertTrue(PaymosCatalog::isSupportedDepositNetwork('SUI'), 'SUI deposit supported');
    assertFalse(PaymosCatalog::isSupportedWithdrawalNetwork('NEAR'), 'NEAR deposit-only');
    assertFalse(PaymosCatalog::isSupportedWithdrawalNetwork('SUI'), 'SUI deposit-only');

    assertSame(9, count(PaymosCatalog::INVOICE_STATUSES), '9 canonical invoice statuses');
    assertSame(18, count(PaymosCatalog::WEBHOOK_EVENTS), '18 canonical webhook events');

    assertSame(45, count(PaymosCatalog::FIAT_CURRENCIES), '45 ISO 4217 fiat currencies');
    $dp0 = array_keys(array_filter(PaymosCatalog::FIAT_CURRENCIES, static fn(int $d): bool => $d === 0));
    $dp3 = array_keys(array_filter(PaymosCatalog::FIAT_CURRENCIES, static fn(int $d): bool => $d === 3));
    $dp2 = array_keys(array_filter(PaymosCatalog::FIAT_CURRENCIES, static fn(int $d): bool => $d === 2));
    assertSame(['JPY', 'KRW', 'VND', 'CLP'], $dp0, '4 zero-decimal fiats');
    assertSame(['BHD', 'KWD'], $dp3, '2 three-decimal fiats');
    assertSame(39, count($dp2), '39 two-decimal fiats');
});

// =========================================================================
// 7. HTTP CLIENT (H-2, M-2, M-5, L-2, L-3)
// =========================================================================

runTest('client H-2, M-2, M-5, L-2, L-3: base URL ports/slashes, strict decimals, cancelInvoice JSON reason, Connection: close, and code redaction', static function (): void {
    // M-5: validateBaseUrl strict trailing slash, bare colon, port bounds
    assertSame('https://api.paymos.io', PaymosSecurity::validateBaseUrl(''), 'empty defaults to https://api.paymos.io');
    assertSame('https://api.paymos.io', PaymosSecurity::validateBaseUrl('https://api.paymos.io/'), 'single trailing slash stripped');
    assertSame('https://api.paymos.io:443', PaymosSecurity::validateBaseUrl('https://api.paymos.io:443'), 'valid explicit port accepted');
    assertSame('http://127.0.0.1:8080', PaymosSecurity::validateBaseUrl('http://127.0.0.1:8080', true), 'loopback allowed only when opted in');
    assertSame('http://[::1]:8080', PaymosSecurity::validateBaseUrl('http://[::1]:8080', true), 'IPv6 loopback allowed when opted in');

    foreach ([
        'http://api.paymos.io',
        'https://api.paymos.io///',
        'https://api.paymos.io//',
        'https://api.paymos.io:',
        'https://api.paymos.io:/',
        'https://api.paymos.io:0',
        'https://api.paymos.io:0443',
        'https://api.paymos.io:65536',
        'https://127.0.0.1',
        'https://[::1]',
        'https://localhost',
        'https://169.254.169.254',
        'https://10.0.0.1',
        'https://192.168.1.1',
        'https://metadata.google.internal',
        'https://2130706433',
        'https://0x7f000001',
        'https://user:pass@api.paymos.io',
        'https://api.paymos.io?x=1',
        'https://api.paymos.io#frag',
        'https://api.paymos.io/extra',
    ] as $badUrl) {
        assertThrows(
            InvalidArgumentException::class,
            static fn() => PaymosSecurity::validateBaseUrl($badUrl, false),
            'Bad baseUrl must throw: ' . $badUrl
        );
    }
    assertThrows(InvalidArgumentException::class, static fn() => PaymosSecurity::validateBaseUrl('http://api.paymos.io', true), 'non-loopback http rejected');
    assertThrows(InvalidArgumentException::class, static fn() => PaymosSecurity::validateBaseUrl('http://127.0.0.1:0', true), 'loopback port 0 rejected');

    // M-2: strict decimal validation rejects leading zeros on BOTH validateAmount & products[*].unit_amount
    assertSame('0.50', PaymosClient::validateAmount('0.50', 'USD'), '0.50 valid');
    assertSame('10.00', PaymosClient::validateAmount('10.00', 'USD'), '10.00 valid');
    foreach (['010.00', '00.50', '0', '0.00', '.50', '10.', '-5.00', '+5.00'] as $badAmt) {
        assertThrows(InvalidArgumentException::class, static fn() => PaymosClient::validateAmount($badAmt, 'USD'), 'Bad amount rejected: ' . $badAmt);
    }

    // L-2: stream transport always adds Connection: close
    $streamHeaders = PaymosClient::buildStreamHeaderLines(['Accept' => 'application/json']);
    assertTrue(in_array('Connection: close', $streamHeaders, true), 'stream transport sets Connection: close');

    // Mock transport verifying signed POST /v1/invoices, products leading-zero rejection, and cURL flags
    $captured = [];
    $client = new PaymosClient(
        'pk_test_key',
        'sk_test_secret',
        'prj_1',
        'https://api.paymos.io',
        15,
        static function (string $method, string $url, array $headers, string $body, array $curlOpts) use (&$captured): array {
            $captured = compact('method', 'url', 'headers', 'body', 'curlOpts');

            return [
                'status' => 201,
                'body'   => json_encode([
                    'invoice_id'  => 'inv_prod_1',
                    'status'      => 'awaiting_client',
                    'payment_url' => 'https://checkout.paymos.io/invoice/inv_prod_1',
                ], JSON_THROW_ON_ERROR),
            ];
        },
        static fn(): int => 1700000000
    );

    assertThrows(
        InvalidArgumentException::class,
        static fn() => $client->createInvoice([
            'amount'            => '10.00',
            'currency'          => 'USD',
            'external_order_id' => 'ord-bad-unit',
            'products'          => [['title' => 'Item', 'quantity' => 1, 'unit_amount' => '010.00']],
        ]),
        'product unit_amount with leading zero rejected'
    );
    assertThrows(
        InvalidArgumentException::class,
        static fn() => $client->createInvoice([
            'amount'            => '10.00',
            'currency'          => 'USD',
            'external_order_id' => 'ord-bad-unit2',
            'products'          => [['title' => 'Item', 'quantity' => 1, 'unit_amount' => '00.50']],
        ]),
        'product unit_amount 00.50 rejected'
    );

    $inv = $client->createInvoice([
        'amount'            => '47.00',
        'currency'          => 'USD',
        'external_order_id' => 'ord-1',
        'products'          => [['title' => 'Studio Pro', 'quantity' => 1, 'unit_amount' => '47.00']],
    ]);
    assertSame('inv_prod_1', $inv['invoice_id'], 'invoice created');
    assertSame('POST', $captured['method'], 'POST method');
    assertSame('https://api.paymos.io/v1/invoices', $captured['url'], 'canonical /v1/invoices URL');
    assertSame('1700000000', $captured['headers']['X-Request-Timestamp'], 'X-Request-Timestamp present');
    assertTrue(str_starts_with($captured['headers']['Authorization'], 'HMAC-SHA256 pk_test_key:'), 'HMAC-SHA256 auth header');
    assertSame(false, $captured['curlOpts'][CURLOPT_FOLLOWLOCATION], 'CURLOPT_FOLLOWLOCATION disabled');
    assertSame(0, $captured['curlOpts'][CURLOPT_MAXREDIRS], 'CURLOPT_MAXREDIRS=0');
    assertSame(true, $captured['curlOpts'][CURLOPT_SSL_VERIFYPEER], 'TLS peer verification enabled');
    assertSame(2, $captured['curlOpts'][CURLOPT_SSL_VERIFYHOST], 'TLS host verification enabled');

    // H-2: cancelInvoice ALWAYS sends JSON {"reason": ...} with Content-Type: application/json; charset=utf-8
    $cancelClient = new PaymosClient(
        'pk_test_key',
        'sk_test_secret',
        'prj_1',
        'https://api.paymos.io',
        15,
        static function (string $method, string $url, array $headers, string $body) use (&$captured): array {
            $captured = compact('method', 'url', 'headers', 'body');

            return ['status' => 200, 'body' => '{"invoice_id":"inv_74BPZFhr9qy9Uz2fbRkdJX","status":"cancelled"}'];
        },
        static fn(): int => 1700000000
    );
    $cancelClient->cancelInvoice('inv_74BPZFhr9qy9Uz2fbRkdJX');
    assertSame('{"reason":"Cancelled by merchant"}', $captured['body'], 'default cancel reason sent as JSON');
    assertSame('application/json; charset=utf-8', $captured['headers']['Content-Type'], 'cancel Content-Type set');
    assertThrows(InvalidArgumentException::class, static fn() => $cancelClient->cancelInvoice('inv_74BPZFhr9qy9Uz2fbRkdJX', ''), 'empty cancel reason rejected');
    assertThrows(InvalidArgumentException::class, static fn() => $cancelClient->cancelInvoice('inv_74BPZFhr9qy9Uz2fbRkdJX', "bad\nreason"), 'control char cancel reason rejected');
    assertThrows(InvalidArgumentException::class, static fn() => $cancelClient->cancelInvoice('inv_74BPZFhr9qy9Uz2fbRkdJX', str_repeat('a', 501)), '>500 char cancel reason rejected');

    // Upstream redirect blocked
    $redirectClient = new PaymosClient(
        'pk_test_key',
        'sk_test_secret',
        'prj_1',
        'https://api.paymos.io',
        15,
        static fn(): array => ['status' => 302, 'body' => ''],
        static fn(): int => 1700000000
    );
    $err = assertThrows(PaymosApiException::class, static fn() => $redirectClient->getTime(), '302 redirect rejected');
    assertSame('redirect_blocked', $err->getProblem()['code'], 'redirect_blocked problem code');

    // L-3: Upstream error containing secrets in BOTH code and detail is redacted
    $customSecret = 'super_secret_token_42';
    $leakyClient = new PaymosClient(
        'pk_test_key',
        $customSecret,
        'prj_1',
        'https://api.paymos.io',
        15,
        static fn(): array => [
            'status' => 400,
            'body'   => json_encode([
                'code'   => 'bad_' . $customSecret . '_code',
                'detail' => 'Rejected secret ' . $customSecret . ' and header HMAC-SHA256 pk_test_key:abc123',
            ], JSON_THROW_ON_ERROR),
        ],
        static fn(): int => 1700000000
    );
    $err2 = assertThrows(PaymosApiException::class, static fn() => $leakyClient->getInvoice('inv_1234'), 'upstream 400 raises PaymosApiException');
    assertFalse(str_contains($err2->getMessage(), $customSecret), 'secret scrubbed from exception detail');
    assertFalse(str_contains($err2->getMessage(), 'pk_test_key'), 'key scrubbed from exception detail');
    assertFalse(str_contains((string) $err2->getProblem()['code'], $customSecret), 'L-3: secret scrubbed from problem code');
    assertFalse(str_contains((string) $err2->getProblem()['type'], $customSecret), 'L-3: secret scrubbed from problem type');

    // Untrusted payment_url returned by upstream is rejected
    $evilUrlClient = new PaymosClient(
        'pk_test_key',
        'sk_test_secret',
        'prj_1',
        'https://api.paymos.io',
        15,
        static fn(): array => [
            'status' => 201,
            'body'   => '{"invoice_id":"inv_1","payment_url":"https://evil.example/invoice/inv_1"}',
        ],
        static fn(): int => 1700000000
    );
    $err3 = assertThrows(
        PaymosApiException::class,
        static fn() => $evilUrlClient->createInvoice(['amount' => '10.00', 'currency' => 'USD', 'external_order_id' => 'ord-2']),
        'untrusted upstream payment_url rejected'
    );
    assertSame('untrusted_checkout_url', $err3->getProblem()['code'], 'untrusted_checkout_url code');
});

// =========================================================================
// 8. BLUDIT pluginPaymos SHORTCODES (H-3, L-4), FORM (L-1, M-3), & WEBHOOKS (H-1, M-1, M-4)
// =========================================================================

runTest('bludit H-3 & L-4: shortcodes preserve quoted labels, escape XSS, strip C1/U+2028, and expand on $page->content() HTML', static function (): void {
    $plugin = new TestablePluginPaymos();
    $head = $plugin->siteHead();
    assertTrue(str_contains($head, '.paymos-checkout-btn'), 'siteHead renders scoped button CSS');
    assertFalse(str_contains(strtolower($head), '<script'), 'siteHead never injects scripts');

    $html1 = $plugin->renderShortcodes('Buy now: [paymos invoice="inv_74BPZFhr9qy9Uz2fbRkdJX"]');
    assertSame(
        'Buy now: <a href="https://checkout.paymos.io/invoice/inv_74BPZFhr9qy9Uz2fbRkdJX" class="paymos-checkout-btn" target="_blank" rel="noopener noreferrer">Pay with Paymos</a>',
        $html1,
        'invoice shortcode renders safe checkout button'
    );

    // L-4: &quot; inside quoted label attribute is preserved rather than truncating the label
    $htmlQuoted = $plugin->renderShortcodes('[paymos invoice="inv_74BPZFhr9qy9Uz2fbRkdJX" label="Buy &quot;Pro&quot;"]');
    assertSame(
        '<a href="https://checkout.paymos.io/invoice/inv_74BPZFhr9qy9Uz2fbRkdJX" class="paymos-checkout-btn" target="_blank" rel="noopener noreferrer">Buy &quot;Pro&quot;</a>',
        $htmlQuoted,
        'L-4: label="Buy &quot;Pro&quot;" preserved cleanly'
    );

    // L-4: Unicode C1 & U+2028/U+2029 stripped from button labels
    $htmlC1 = $plugin->renderCheckoutButton('https://checkout.paymos.io/invoice/inv_1', "Pay\u{0085}Now\u{2028}Fast\u{2029}!");
    assertTrue(str_contains($htmlC1, '>PayNowFast!</a>'), 'C1 and U+2028/U+2029 stripped from button label');

    // Editor-encoded outer &quot; delimiters + XSS escaping
    $html2 = $plugin->renderShortcodes('[paymos url=&quot;https://pay.paymos.io/i/inv_prod_1&quot; label="Pay <script>alert(1)</script>" class="cta-btn evil\\"onclick=alert(1)"]');
    assertTrue(str_contains($html2, 'href="https://pay.paymos.io/i/inv_prod_1"'), 'pay.paymos.io/i/ shortcode accepted');
    assertTrue(str_contains($html2, 'class="paymos-checkout-btn cta-btn"'), 'only safe CSS class tokens kept');
    assertTrue(str_contains($html2, 'Pay &lt;script&gt;alert(1)&lt;/script&gt;'), 'XSS in label escaped');
    assertFalse(str_contains($html2, '<script>'), 'no raw script tag');
    assertFalse(str_contains($html2, 'onclick'), 'no event handler injection');

    // Unsafe shortcodes fail closed to empty string
    foreach ([
        '[paymos url="javascript:alert(1)"]',
        '[paymos url="https://evil.example/invoice/inv_1"]',
        '[paymos url="https://checkout.paymos.io/invoice/inv_1?x=1"]',
        '[paymos url="https://checkout.paymos.io:443/invoice/inv_1"]',
        '[paymos invoice="../secret"]',
        '[paymos invoice="inv_sk_123"]',
        '[paymos invoice="inv_pk_123"]',
        '[paymos invoice="inv_1" url="https://checkout.paymos.io/invoice/inv_1"]',
    ] as $badShortcode) {
        assertSame('', $plugin->renderShortcodes($badShortcode), 'Unsafe shortcode must render empty: ' . $badShortcode);
    }

    // H-3: expandPageShortcodes() MUST use $page->content() (Parsedown HTML), NEVER overwriting HTML with raw Markdown!
    $page1 = new MockBluditPage(
        '<h1>Store</h1><img src="/bl-content/uploads/p.png"><p>[paymos invoice="inv_page_1"]</p>',
        "# Store\n![p](p.png)\n[paymos invoice=\"inv_page_1\"]"
    );
    $page2 = new MockBluditPage(
        '<p>[paymos url="https://checkout.paymos.io/invoice/inv_page_2"]</p>',
        '[paymos url="https://checkout.paymos.io/invoice/inv_page_2"]'
    );
    $GLOBALS['url'] = new MockBluditUrl('/blog/pricing');
    $GLOBALS['content'] = [$page1];
    $GLOBALS['page'] = $page2;

    $plugin->beforeSiteLoad();
    assertTrue(str_contains($page1->content(), '<h1>Store</h1><img src="/bl-content/uploads/p.png">'), 'H-3: Parsedown HTML & rewritten image paths preserved');
    assertTrue(str_contains($page1->content(), 'https://checkout.paymos.io/invoice/inv_page_1'), 'beforeSiteLoad expanded $content');
    assertFalse(str_contains($page1->content(), '# Store'), 'H-3: raw Markdown never overwrote rendered HTML');
    assertTrue(str_contains($page2->content(), 'https://checkout.paymos.io/invoice/inv_page_2'), 'beforeSiteLoad expanded $page');

    $snapshot = $page2->content();
    $plugin->pageBegin();
    assertSame($snapshot, $page2->content(), 'pageBegin expansion is idempotent');
    unset($GLOBALS['url'], $GLOBALS['content'], $GLOBALS['page']);
});

runTest('bludit C-2, M-3, L-1, L-4: form() secret isolation, post() CSRF, webhookPath / & /admin ban, empty default fallback, array POST safety', static function (): void {
    $enLang = json_decode((string) file_get_contents(__DIR__ . '/../languages/en.json'), true, 16, JSON_THROW_ON_ERROR);
    $GLOBALS['L'] = new MockBluditLanguage($enLang);
    $GLOBALS['security'] = new MockBluditSecurity('csrf_valid_token_123');
    Alert::$messages = [];

    $plugin = new TestablePluginPaymos();
    // M-3: empty stored baseUrl falls back to default https://api.paymos.io
    $plugin->db['baseUrl'] = '';
    assertSame('https://api.paymos.io', $plugin->buildClient()->getBaseUrl(), 'M-3: empty stored baseUrl falls back to default');

    $plugin->db['apiKey'] = 'pk_test_demo"><script>alert(1)</script>';
    $plugin->db['apiSecret'] = 'sk_test_super_secret_val';
    $plugin->db['webhookSecret'] = 'whsec_primary_hidden';
    $plugin->db['previousWebhookSecret'] = 'whsec_previous_hidden';

    $formHtml = $plugin->form();
    assertFalse(str_contains($formHtml, 'sk_test_super_secret_val'), 'form() must NEVER echo apiSecret');
    assertFalse(str_contains($formHtml, 'whsec_primary_hidden'), 'form() must NEVER echo webhookSecret');
    assertFalse(str_contains($formHtml, 'whsec_previous_hidden'), 'form() must NEVER echo previousWebhookSecret');
    assertFalse(str_contains($formHtml, '<script>alert(1)</script>'), 'form() escapes XSS in stored values');
    assertTrue(str_contains($formHtml, '&quot;&gt;&lt;script&gt;'), 'form() properly HTML-escapes attributes');

    // Absent CSRF outside BLUDIT rejected
    $_POST = ['apiKey' => 'pk_test_valid', 'baseUrl' => 'https://api.paymos.io'];
    assertFalse($plugin->post(), 'absent CSRF outside BLUDIT rejected');

    // Invalid CSRF token rejected
    $_POST = ['tokenCSRF' => 'wrong_token', 'apiKey' => 'pk_test_valid', 'baseUrl' => 'https://api.paymos.io'];
    assertFalse($plugin->post(), 'invalid CSRF rejected');

    // M-3: webhookPath '/' and '/admin*' rejected
    foreach (['/', '/admin', '/admin/settings', '/ADMIN/paymos'] as $badHookPath) {
        $_POST = [
            'tokenCSRF'   => 'csrf_valid_token_123',
            'apiKey'      => 'pk_test_valid',
            'baseUrl'     => 'https://api.paymos.io',
            'webhookPath' => $badHookPath,
        ];
        assertFalse($plugin->post(), 'M-3: forbidden webhookPath rejected: ' . $badHookPath);
    }

    // L-1: array POST values on webhookTolerance & clearApiSecret produce ZERO PHP warnings
    $_POST = [
        'tokenCSRF'        => 'csrf_valid_token_123',
        'apiKey'           => 'pk_test_valid',
        'baseUrl'          => 'https://api.paymos.io',
        'webhookPath'      => '/paymos/webhook',
        'webhookTolerance' => ['300'],
        'clearApiSecret'   => ['1'],
    ];
    assertFalse($plugin->post(), 'L-1: array webhookTolerance rejected without PHP warning');

    // Invalid SSRF baseUrl rejected
    $_POST = [
        'tokenCSRF' => 'csrf_valid_token_123',
        'apiKey'    => 'pk_test_valid',
        'baseUrl'   => 'http://169.254.169.254',
    ];
    assertFalse($plugin->post(), 'post() must reject SSRF baseUrl');
    assertSame(0, $plugin->saveCalls, 'save() not called on invalid submissions');

    // Valid POST with blank secret fields preserves existing secrets & strips C1/U+2028 from buttonLabel
    $_POST = [
        'tokenCSRF'             => 'csrf_valid_token_123',
        'apiKey'                => 'pk_test_clean_key',
        'apiSecret'             => '',
        'projectId'             => 'prj_bludit_1',
        'webhookSecret'         => '',
        'previousWebhookSecret' => '',
        'baseUrl'               => 'https://api.paymos.io',
        'webhookPath'           => '/paymos/webhook',
        'webhookTolerance'      => '300',
        'defaultCurrency'       => 'EUR',
        'buttonLabel'           => "Pay\u{0085}Now\u{2028}!",
        'clearApiSecret'        => ['1'], // array clear flag ignored safely without warning
    ];
    assertTrue($plugin->post(), 'valid post() succeeds');
    assertSame(1, $plugin->saveCalls, 'save() called once');
    assertSame('PayNow!', $plugin->db['buttonLabel'], 'L-4: C1/U+2028 stripped from saved buttonLabel');
    assertSame('sk_test_super_secret_val', $plugin->db['apiSecret'], 'blank apiSecret + array clear flag preserves existing secret');
    assertSame('whsec_primary_hidden', $plugin->db['webhookSecret'], 'blank webhookSecret preserves existing secret');
    assertSame('whsec_previous_hidden', $plugin->db['previousWebhookSecret'], 'blank previousWebhookSecret preserves existing secret');

    // Explicit clearPreviousWebhookSecret clears only previous secret
    $_POST['clearApiSecret'] = '0';
    $_POST['clearPreviousWebhookSecret'] = '1';
    assertTrue($plugin->post(), 'clear checkbox post() succeeds');
    assertSame('', $plugin->db['previousWebhookSecret'], 'previousWebhookSecret cleared');
    assertSame('whsec_primary_hidden', $plugin->db['webhookSecret'], 'primary webhookSecret preserved');

    $_POST = [];
    unset($GLOBALS['L'], $GLOBALS['security']);
});

runTest('bludit H-1, M-1, M-4: bounded stream cap, non-POST/Content-Length pre-checks, 415 Content-Type, RFC 9457, zero oracle/exception leak', static function (): void {
    // H-1: readBoundedStream stops at MAX_BODY_BYTES + 1 bytes on a 2 MiB stream
    $mem = fopen('php://temp', 'w+b');
    assertTrue(is_resource($mem), 'opened temp stream');
    fwrite($mem, str_repeat('B', 2 * 1024 * 1024));
    rewind($mem);
    $bounded = pluginPaymos::readBoundedStream($mem, PaymosWebhook::MAX_BODY_BYTES);
    fclose($mem);
    assertSame(PaymosWebhook::MAX_BODY_BYTES + 1, strlen($bounded), 'H-1: readBoundedStream caps at MAX_BODY_BYTES + 1');

    $plugin = new TestablePluginPaymos();
    $plugin->db['webhookSecret'] = 'whsec_live_handler_1';
    $plugin->db['previousWebhookSecret'] = 'whsec_prev_handler_2';
    $plugin->db['webhookPath'] = '/paymos/webhook';

    // M-1: collectRequestHeaders extracts CONTENT_TYPE and CONTENT_LENGTH
    $_SERVER['CONTENT_TYPE'] = 'application/json; charset=utf-8';
    $_SERVER['CONTENT_LENGTH'] = '123';
    $collected = array_change_key_case($plugin->exposeCollectRequestHeaders(), CASE_LOWER);
    assertSame('application/json; charset=utf-8', $collected['content-type'] ?? null, 'M-1: CONTENT_TYPE extracted');
    assertSame('123', $collected['content-length'] ?? null, 'M-1: CONTENT_LENGTH extracted');
    unset($_SERVER['CONTENT_TYPE'], $_SERVER['CONTENT_LENGTH']);

    // H-1: beforeSiteLoad rejects GET before reading body
    $plugin->readBodyCalls = 0;
    $plugin->emittedResponse = null;
    $GLOBALS['url'] = new MockBluditUrl('/paymos/webhook');
    $_SERVER['REQUEST_METHOD'] = 'GET';
    $plugin->beforeSiteLoad();
    assertSame(405, $plugin->emittedResponse['status'] ?? 0, 'H-1: GET returns 405');
    assertSame(0, $plugin->readBodyCalls, 'H-1: GET must NOT read php://input');

    // H-1: beforeSiteLoad rejects Content-Length > 1 MiB before reading body
    $plugin->readBodyCalls = 0;
    $plugin->emittedResponse = null;
    $_SERVER['REQUEST_METHOD'] = 'POST';
    $_SERVER['CONTENT_TYPE'] = 'application/json';
    $_SERVER['CONTENT_LENGTH'] = (string) (PaymosWebhook::MAX_BODY_BYTES + 100);
    $plugin->beforeSiteLoad();
    assertSame(413, $plugin->emittedResponse['status'] ?? 0, 'H-1: oversized Content-Length returns 413');
    assertSame(0, $plugin->readBodyCalls, 'H-1: oversized Content-Length must NOT read php://input');
    unset($_SERVER['CONTENT_LENGTH']);

    // M-1: 415 Unsupported Media Type on missing/non-JSON/bad-charset Content-Type
    $validBody = '{"event_id":"evt_http_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_http_1","is_test":false}}';
    $goodSig = PaymosWebhook::sign($validBody, 'whsec_live_handler_1', 1700000000);
    $prevSig = PaymosWebhook::sign($validBody, 'whsec_prev_handler_2', 1700000000);

    foreach ([
        [],
        ['Content-Type' => 'text/plain'],
        ['Content-Type' => 'application/x-www-form-urlencoded'],
        ['Content-Type' => 'application/json; charset=iso-8859-1'],
        ['Content-Type' => ['application/json', 'application/json']],
    ] as $badCtHeaders) {
        $badCtHeaders['X-Webhook-Signature'] = $goodSig;
        $res415 = $plugin->processWebhookRequest('POST', $validBody, $badCtHeaders, 1700000000);
        assertSame(415, $res415['status'], 'M-1: invalid Content-Type returns 415');
        assertSame('application/problem+json; charset=utf-8', $res415['headers']['Content-Type'], '415 ProblemDetails Content-Type');
        $p415 = json_decode($res415['body'], true, 16, JSON_THROW_ON_ERROR);
        assertSame('Unsupported Media Type', $p415['title'], '415 title');
        assertSame('unsupported_media_type', $p415['code'], '415 code');
    }

    // 405 Method Not Allowed
    $res405 = $plugin->processWebhookRequest('GET', '', [], 1700000000);
    assertSame(405, $res405['status'], 'GET returns 405');
    assertSame('POST', $res405['headers']['Allow'], 'Allow: POST header');
    $p405 = json_decode($res405['body'], true, 16, JSON_THROW_ON_ERROR);
    assertSame('https://paymos.io/docs/errors/codes#method_not_allowed', $p405['type'], 'RFC 9457 type URI');
    assertFalse(array_key_exists('error', $p405), 'no legacy error key');

    // 413 Payload Too Large
    $res413 = $plugin->processWebhookRequest('POST', str_repeat('x', PaymosWebhook::MAX_BODY_BYTES + 1), ['Content-Type' => 'application/json'], 1700000000);
    assertSame(413, $res413['status'], '> 1 MiB returns 413');

    // Zero oracle: unconfigured secret, missing header, wrong signature, expired timestamp ALL return identical 401
    $unconfigured = new TestablePluginPaymos();
    $jsonHeaders = ['Content-Type' => 'application/json; charset=utf-8'];
    $rUnconf = $unconfigured->processWebhookRequest('POST', $validBody, $jsonHeaders + ['X-Webhook-Signature' => $goodSig], 1700000000);
    $rMissing = $plugin->processWebhookRequest('POST', $validBody, $jsonHeaders, 1700000000);
    $rWrong = $plugin->processWebhookRequest('POST', $validBody, $jsonHeaders + ['X-Webhook-Signature' => 't=1700000000,v1=' . str_repeat('0', 64)], 1700000000);
    $rExpired = $plugin->processWebhookRequest('POST', $validBody, $jsonHeaders + ['X-Webhook-Signature' => $goodSig], 1700000900);

    assertSame(401, $rUnconf['status'], 'unconfigured returns 401');
    assertSame($rUnconf['body'], $rMissing['body'], 'missing header identical 401 body');
    assertSame($rUnconf['body'], $rWrong['body'], 'wrong sig identical 401 body');
    assertSame($rUnconf['body'], $rExpired['body'], 'expired sig identical 401 body');

    // M-4: Valid signature on invalid JSON returns 400 invalid_payload (single verify path)
    $badJson = '{not-valid-json';
    $badJsonSig = PaymosWebhook::sign($badJson, 'whsec_live_handler_1', 1700000000);
    $res400 = $plugin->processWebhookRequest('POST', $badJson, $jsonHeaders + ['X-Webhook-Signature' => $badJsonSig], 1700000000);
    assertSame(400, $res400['status'], 'M-4: valid sig + malformed JSON returns 400');
    $p400 = json_decode($res400['body'], true, 16, JSON_THROW_ON_ERROR);
    assertSame('invalid_payload', $p400['code'], 'M-4: 400 code is invalid_payload');

    // 200 OK with primary (application/json) AND previous rotation secret (application/json; charset="UTF-8")
    $seen = [];
    $resOk1 = $plugin->processWebhookRequest('POST', $validBody, ['Content-Type' => 'application/json', 'X-Webhook-Signature' => $goodSig], 1700000000, static function (array $evt) use (&$seen): void {
        $seen[] = $evt['event_id'];
    });
    assertSame(200, $resOk1['status'], 'valid primary webhook returns 200');
    assertSame(['evt_http_1'], $seen, 'handler invoked with decoded event');

    $resOk2 = $plugin->processWebhookRequest('POST', $validBody, ['Content-Type' => 'application/json; charset="UTF-8"', 'X-Webhook-Signature' => $prevSig], 1700000000);
    assertSame(200, $resOk2['status'], 'valid previous rotation secret webhook returns 200');

    // Throwing handler returns sanitized 500 RFC 9457 ProblemDetails without leaking exception or secret
    $res500 = $plugin->processWebhookRequest('POST', $validBody, $jsonHeaders + ['X-Webhook-Signature' => $goodSig], 1700000000, static function (): void {
        throw new RuntimeException('SQLSTATE[HY000] secret=whsec_live_handler_1 internal_stack_detail');
    });
    assertSame(500, $res500['status'], 'handler exception returns 500');
    assertFalse(str_contains($res500['body'], 'SQLSTATE'), '500 never leaks exception message');
    assertFalse(str_contains($res500['body'], 'whsec_live_handler_1'), '500 never leaks secret');
    assertFalse(str_contains($res500['body'], 'internal_stack_detail'), '500 never leaks internal details');

    // Live beforeSiteLoad interception on /paymos/webhook
    $now = time();
    $liveSig = PaymosWebhook::sign($validBody, 'whsec_live_handler_1', $now);
    $plugin->mockRawBody = $validBody;
    $plugin->emittedResponse = null;
    $plugin->readBodyCalls = 0;
    $_SERVER['REQUEST_METHOD'] = 'POST';
    $_SERVER['CONTENT_TYPE'] = 'application/json; charset=utf-8';
    $_SERVER['HTTP_X_WEBHOOK_SIGNATURE'] = $liveSig;
    $plugin->beforeSiteLoad();
    assertSame(1, $plugin->readBodyCalls, 'valid POST read body once');
    assertSame(200, $plugin->emittedResponse['status'] ?? 0, 'beforeSiteLoad emitted 200 OK');

    unset($GLOBALS['url'], $_SERVER['REQUEST_METHOD'], $_SERVER['CONTENT_TYPE'], $_SERVER['HTTP_X_WEBHOOK_SIGNATURE']);
});

runTest('bludit: metadata.json and EN/DE/ES/RU language files are valid Bludit 3.x bundles', static function (): void {
    $meta = json_decode((string) file_get_contents(__DIR__ . '/../metadata.json'), true, 16, JSON_THROW_ON_ERROR);
    foreach (['author', 'email', 'website', 'version', 'releaseDate', 'license', 'compatible', 'notes'] as $field) {
        assertTrue(isset($meta[$field]) && is_string($meta[$field]) && $meta[$field] !== '', "metadata.json missing {$field}");
    }
    assertSame('Paymos Labs', $meta['author'], 'metadata author');
    assertSame('support@paymos.io', $meta['email'], 'metadata email');
    assertSame('https://paymos.io/docs/overview', $meta['website'], 'metadata website');
    assertSame('1.0.0', $meta['version'], 'metadata version');
    assertSame('MIT', $meta['license'], 'metadata license');

    foreach (['en', 'de', 'es', 'ru'] as $locale) {
        $path = __DIR__ . "/../languages/{$locale}.json";
        assertTrue(is_file($path), "Missing language file {$locale}.json");
        $data = json_decode((string) file_get_contents($path), true, 16, JSON_THROW_ON_ERROR);
        assertTrue(isset($data['plugin-data']['name']) && is_string($data['plugin-data']['name']) && $data['plugin-data']['name'] !== '', "{$locale}.json missing plugin-data.name");
        assertTrue(isset($data['plugin-data']['description']) && is_string($data['plugin-data']['description']) && $data['plugin-data']['description'] !== '', "{$locale}.json missing plugin-data.description");
    }
});

// =========================================================================
// 9. ROUND-2 HOSTILE AUDIT REGRESSIONS (R2-H1..R2-L3)
// =========================================================================

runTest('R2-H1: quoted/JSON Authorization & Proxy-Authorization, quoted api_secret, 12 KB JSON secret (no JIT overflow), trailing dot on HMAC key', static function (): void {
    $bearerWord = 'Bear' . 'er';

    // Quoted & JSON-quoted Authorization / Proxy-Authorization forms
    assertSame('Authorization: "[REDACTED]"', PaymosSecurity::redactSecrets('Authorization: "Basic dXNlcjpwYXNz"'), 'Authorization: "Basic ..."');
    assertSame("Authorization: '[REDACTED]'", PaymosSecurity::redactSecrets("Authorization: 'Token tok_123'"), "Authorization: 'Token ...'");
    assertSame('{"Authorization":"[REDACTED]"}', PaymosSecurity::redactSecrets('{"Authorization":"Basic dXNlcjpwYXNz"}'), 'JSON {"Authorization":"Basic ..."}');
    assertSame('{"Proxy-Authorization":"[REDACTED]"}', PaymosSecurity::redactSecrets('{"Proxy-Authorization":"' . $bearerWord . ' tok_proxy_99"}'), 'JSON Proxy-Authorization');
    assertSame('Authorization="[REDACTED]"', PaymosSecurity::redactSecrets('Authorization="Basic dXNlcjpwYXNz"'), 'Authorization="Basic ..."');
    assertSame('Authorization: [REDACTED].', PaymosSecurity::redactSecrets('Authorization: Basic "dXNlcjpwYXNz".'), 'Authorization: Basic "..." preserves trailing period');
    assertSame('Authorization: [REDACTED].', PaymosSecurity::redactSecrets('Authorization: Token key_part:secret_part.'), 'Authorization: Token key_part:secret_part preserves trailing period');
    assertSame('Proxy-Authorization: [REDACTED]!', PaymosSecurity::redactSecrets('Proxy-Authorization: Basic dXNlcjpwYXNz!'), 'Proxy-Authorization: Basic ... preserves trailing !');

    // Quoted api_secret / webhook_secret preserving trailing punctuation & escaped quotes
    assertSame('api_secret="[REDACTED]".', PaymosSecurity::redactSecrets('api_secret="raw_secret_12345".'), 'api_secret="..." preserves period');
    assertSame("api_secret='[REDACTED]'!", PaymosSecurity::redactSecrets("api_secret='raw_secret_12345'!"), "api_secret='...' preserves !");
    assertSame('api_secret=\"[REDACTED]\"', PaymosSecurity::redactSecrets('api_secret=\"raw_secret_12345\"'), 'api_secret=\"...\" preserves escaped quotes');

    // Trailing period preserved on HMAC-SHA256 pk_test_key.
    assertSame('Failed HMAC-SHA256 [REDACTED].', PaymosSecurity::redactSecrets('Failed HMAC-SHA256 pk_test_key.'), 'trailing dot preserved on HMAC-SHA256 pk_test_key.');

    // 12 KB JSON secret value MUST be redacted cleanly without PCRE2 JIT stack limit failure
    $hugeSecret = str_repeat('a', 12288);
    $hugeJson = '{"secret":"' . $hugeSecret . '","ok":true}';
    $redactedHuge = PaymosSecurity::redactSecrets($hugeJson);
    assertSame('{"secret":"[REDACTED]","ok":true}', $redactedHuge, '12 KB JSON secret redacted cleanly');
    assertFalse(str_contains($redactedHuge, 'aaaa'), '12 KB secret completely scrubbed');
});

runTest('R2-H2 & R2-L3: Bludit 3.16 Parsedown auto-linked shortcode unwrapping + HTML5 &#39; entity quotes + empty webhook data {}', static function (): void {
    $plugin = new TestablePluginPaymos();

    // Real Bludit 3.16 Parsedown::text() output for [paymos url="https://checkout.paymos.io/invoice/inv_123"]
    $parsedownHtml = '<p>[paymos url="<a href="https://checkout.paymos.io/invoice/inv_123">https://checkout.paymos.io/invoice/inv_123</a>" label="Pay Now"]</p>';
    $expanded = $plugin->renderShortcodes($parsedownHtml);
    assertSame(
        '<p><a href="https://checkout.paymos.io/invoice/inv_123" class="paymos-checkout-btn" target="_blank" rel="noopener noreferrer">Pay Now</a></p>',
        $expanded,
        'R2-H2: Parsedown auto-linked checkout URL unwrapped and rendered safely'
    );

    // Parsedown auto-linked mismatched href !== text MUST fail closed (render empty)
    $spoofedAnchor = '[paymos url="<a href="https://evil.example/invoice/inv_1">https://checkout.paymos.io/invoice/inv_1</a>"]';
    assertSame('', $plugin->renderShortcodes($spoofedAnchor), 'R2-H2: mismatched href/text anchor fails closed');

    // Parsedown auto-linked unsafe URL with matching href === text MUST still fail closed via isSafeCheckoutUrl()
    $unsafeAnchor = '[paymos url="<a href="https://evil.example/invoice/inv_1">https://evil.example/invoice/inv_1</a>"]';
    assertSame('', $plugin->renderShortcodes($unsafeAnchor), 'R2-H2: unsafe auto-linked URL fails closed');

    // R2-L3: HTML5 decimal &#39; apostrophe delimiters in shortcodes
    $html5Apos = $plugin->renderShortcodes('[paymos invoice=&#39;inv_html5_1&#39; label=&#39;Pay Crypto&#39;]');
    assertSame(
        '<a href="https://checkout.paymos.io/invoice/inv_html5_1" class="paymos-checkout-btn" target="_blank" rel="noopener noreferrer">Pay Crypto</a>',
        $html5Apos,
        'R2-L3: HTML5 &#39; shortcode delimiters parsed cleanly'
    );

    // R2-L3: Webhook payload with empty JSON object "data": {} accepted, while "data": [] rejected
    $secret = 'whsec_empty_data_test';
    $now = 1700000000;
    $emptyObjBody = '{"event_id":"evt_empty_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{}}';
    $emptyObjSig = PaymosWebhook::sign($emptyObjBody, $secret, $now);
    $decodedEmptyObj = PaymosWebhook::verifyAndDecode($emptyObjBody, $emptyObjSig, $secret, null, 300, $now);
    assertSame([], $decodedEmptyObj['data'], 'R2-L3: empty JSON object data:{} accepted');

    $emptyArrBody = '{"event_id":"evt_arr_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":[]}';
    $emptyArrSig = PaymosWebhook::sign($emptyArrBody, $secret, $now);
    assertThrows(
        RuntimeException::class,
        static fn() => PaymosWebhook::verifyAndDecode($emptyArrBody, $emptyArrSig, $secret, null, 300, $now),
        'R2-L3: JSON array data:[] rejected'
    );
});

runTest('R2-H3: RFC 9112 §6.3 framing validation in BOTH beforeSiteLoad() and processWebhookRequest()', static function (): void {
    $plugin = new TestablePluginPaymos();
    $plugin->db['webhookSecret'] = 'whsec_framing_test';
    $plugin->db['webhookPath'] = '/paymos/webhook';
    $body = '{"event_id":"evt_f1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1"}}';
    $sig = PaymosWebhook::sign($body, 'whsec_framing_test', 1700000000);
    $base = ['Content-Type' => 'application/json', 'X-Webhook-Signature' => $sig];

    // All 400 invalid_request_headers framing violation cases:
    $badFramingCases = [
        'CL + TE conflict'            => $base + ['Content-Length' => '100', 'Transfer-Encoding' => 'chunked'],
        'invalid TE token'            => $base + ['Transfer-Encoding' => 'bogus_coding'],
        'TE control chars'            => $base + ['Transfer-Encoding' => "chunked\r\nX: 1"],
        'multiple CL headers (case)'  => $base + ['Content-Length' => '100', 'content-length' => '100'],
        'array CL header'             => $base + ['Content-Length' => ['100', '200']],
        'comma-separated CL'          => $base + ['Content-Length' => '100, 100'],
        'leading-zero CL 0123'        => $base + ['Content-Length' => '0123'],
        'leading-zero CL 00'          => $base + ['Content-Length' => '00'],
        'negative CL'                 => $base + ['Content-Length' => '-5'],
        'non-digit CL'                => $base + ['Content-Length' => '12abc'],
        'control char CL'             => $base + ['Content-Length' => "\n100"],
    ];

    foreach ($badFramingCases as $label => $headers) {
        $res = $plugin->processWebhookRequest('POST', $body, $headers, 1700000000);
        assertSame(400, $res['status'], "R2-H3 ({$label}) must return 400");
        assertSame('application/problem+json; charset=utf-8', $res['headers']['Content-Type'], "R2-H3 ({$label}) RFC 9457 content type");
        $p = json_decode($res['body'], true, 16, JSON_THROW_ON_ERROR);
        assertSame('invalid_request_headers', $p['code'], "R2-H3 ({$label}) code invalid_request_headers");
    }

    // Valid canonical Content-Length overflowing PHP_INT_MAX returns 413 payload_too_large
    $resOverflow = $plugin->processWebhookRequest('POST', $body, $base + ['Content-Length' => '99999999999999999999999999999999'], 1700000000);
    assertSame(413, $resOverflow['status'], 'R2-H3: PHP_INT_MAX overflow Content-Length returns 413');
    $pOverflow = json_decode($resOverflow['body'], true, 16, JSON_THROW_ON_ERROR);
    assertSame('payload_too_large', $pOverflow['code'], 'R2-H3: overflow code payload_too_large');

    // Valid Transfer-Encoding: chunked (without Content-Length) succeeds with 200
    $resChunked = $plugin->processWebhookRequest('POST', $body, $base + ['Transfer-Encoding' => 'chunked'], 1700000000);
    assertSame(200, $resChunked['status'], 'R2-H3: valid Transfer-Encoding: chunked succeeds');

    // beforeSiteLoad() rejects CL+TE conflict with 400 BEFORE reading php://input
    $plugin->readBodyCalls = 0;
    $plugin->emittedResponse = null;
    $GLOBALS['url'] = new MockBluditUrl('/paymos/webhook');
    $_SERVER['REQUEST_METHOD'] = 'POST';
    $_SERVER['CONTENT_TYPE'] = 'application/json';
    $_SERVER['CONTENT_LENGTH'] = '120';
    $_SERVER['HTTP_TRANSFER_ENCODING'] = 'chunked';
    $plugin->beforeSiteLoad();
    assertSame(400, $plugin->emittedResponse['status'] ?? 0, 'R2-H3: beforeSiteLoad rejects CL+TE with 400');
    assertSame(0, $plugin->readBodyCalls, 'R2-H3: beforeSiteLoad must NOT read php://input on CL+TE conflict');
    unset($GLOBALS['url'], $_SERVER['REQUEST_METHOD'], $_SERVER['CONTENT_TYPE'], $_SERVER['CONTENT_LENGTH'], $_SERVER['HTTP_TRANSFER_ENCODING']);
});

runTest('R2-M1, R2-M2, R2-L2: fail-closed missing $login in BLUDIT, baseUrl trailing/consecutive dots, percent-encoded /admin & ADMIN_URI_FILTER, projectId secret ban', static function (): void {
    // R2-M2: baseUrl rejects trailing dot and consecutive dots
    foreach ([
        'https://api.paymos.io.',
        'https://api.paymos.io...',
        'https://api.paymos.io...:443',
        'https://api..paymos.io',
        'https://api.paymos.io.:443',
    ] as $dotHost) {
        assertThrows(
            InvalidArgumentException::class,
            static fn() => PaymosSecurity::validateBaseUrl($dotHost, false),
            'R2-M2: trailing/consecutive dot host rejected: ' . $dotHost
        );
    }

    // R2-M2 + R2-L2 in post(): reject /%61dmin/settings and secret-prefixed projectId
    $GLOBALS['security'] = new MockBluditSecurity('csrf_r2_tok');
    $plugin = new TestablePluginPaymos();
    foreach (['/%61dmin/settings', '/%41DMIN', '/%61%64%6d%69%6e/plugins'] as $encodedAdmin) {
        $_POST = [
            'tokenCSRF'   => 'csrf_r2_tok',
            'apiKey'      => 'pk_test_ok',
            'baseUrl'     => 'https://api.paymos.io',
            'webhookPath' => $encodedAdmin,
        ];
        assertFalse($plugin->post(), 'R2-M2: percent-encoded admin webhookPath rejected: ' . $encodedAdmin);
    }

    foreach (['sk_test_leak1', 'pk_live_leak2', 'whsec_leak3', 'prj_sk_1234', 'wgt_leak4'] as $badProject) {
        $_POST = [
            'tokenCSRF'   => 'csrf_r2_tok',
            'apiKey'      => 'pk_test_ok',
            'projectId'   => $badProject,
            'baseUrl'     => 'https://api.paymos.io',
            'webhookPath' => '/paymos/webhook',
        ];
        assertFalse($plugin->post(), 'R2-L2: secret-prefixed projectId rejected: ' . $badProject);
    }
    $_POST = [];
    unset($GLOBALS['security']);

    // R2-M1 & R2-M2 (ADMIN_URI_FILTER) in isolated BLUDIT subprocess
    $pluginFile = str_replace('\\', '/', (string) realpath(__DIR__ . '/../plugin.php'));
    $code = <<<PHP
define('BLUDIT', true);
define('ADMIN_URI_FILTER', 'secret-panel');
class Plugin {
    public array \$dbFields = [];
    public array \$db = [];
    public function __construct() { \$this->init(); \$this->db = \$this->dbFields; }
    public function init() {}
    public function getValue(string \$k) { return \$this->db[\$k] ?? ''; }
    public function save(): bool { return true; }
}
class Sec {
    public function validateTokenCSRF(string \$t): bool { return \$t === 'tok'; }
}
class Login {
    public function isLogged(): bool { return true; }
}
include_once '{$pluginFile}';
\$GLOBALS['security'] = new Sec();
\$p = new pluginPaymos();

// R2-M1: Absent \$GLOBALS['login'] inside BLUDIT with absent tokenCSRF MUST FAIL CLOSED
unset(\$GLOBALS['login']);
\$_SERVER['REQUEST_METHOD'] = 'POST';
\$_POST = ['apiKey' => 'pk_test_ok', 'baseUrl' => 'https://api.paymos.io', 'webhookPath' => '/paymos/webhook'];
if (\$p->post()) { fwrite(STDERR, 'R2-M1 failed: saved without \$GLOBALS[login]'); exit(1); }

// R2-M2: Custom ADMIN_URI_FILTER ('secret-panel') and its percent-encoded form blocked
\$GLOBALS['login'] = new Login();
\$_POST['webhookPath'] = '/secret-panel/hook';
if (\$p->post()) { fwrite(STDERR, 'R2-M2 failed: allowed custom ADMIN_URI_FILTER'); exit(2); }
\$_POST['webhookPath'] = '/%73ecret-panel/hook';
if (\$p->post()) { fwrite(STDERR, 'R2-M2 failed: allowed encoded ADMIN_URI_FILTER'); exit(3); }

echo 'R2_M1_M2_SUBPROC_OK';
PHP;
    [$rc, $out] = runPhpSubprocess($code);
    assertSame(0, $rc, 'R2-M1/M2 subprocess failed: ' . $out);
    assertSame('R2_M1_M2_SUBPROC_OK', trim($out), 'R2-M1/M2 subprocess output');
});

runTest('R10-A4-07: webhook environment parity enforces apiKey vs whsec_* + strict boolean data.is_test before handler dispatch', static function (): void {
    $now = 1700000000;
    $jsonHeaders = ['Content-Type' => 'application/json; charset=utf-8'];

    $liveBody = '{"event_id":"evt_live_ok","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_live","is_test":false}}';
    $sbxBody = '{"event_id":"evt_sbx_bad","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_sbx","is_test":true}}';
    $missingBody = '{"event_id":"evt_no_flag","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_no"}}';
    $strBody = '{"event_id":"evt_str_flag","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_str","is_test":"false"}}';
    $intBody = '{"event_id":"evt_int_flag","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_int","is_test":0}}';
    $nullBody = '{"event_id":"evt_null_flag","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_null","is_test":null}}';

    // 1. Live apiKey + whsec_live_* accepts is_test=false
    $livePlugin = new TestablePluginPaymos();
    $livePlugin->db['apiKey'] = 'pk_live_bludit_1';
    $livePlugin->db['webhookSecret'] = 'whsec_live_bludit_1';
    $livePlugin->db['previousWebhookSecret'] = 'whsec_live_bludit_prev';
    $handled = [];
    $okResp = $livePlugin->processWebhookRequest(
        'POST',
        $liveBody,
        $jsonHeaders + ['X-Webhook-Signature' => PaymosWebhook::sign($liveBody, 'whsec_live_bludit_1', $now)],
        $now,
        static function (array $evt) use (&$handled): void {
            $handled[] = $evt['event_id'];
        }
    );
    assertSame(200, $okResp['status'], 'matching live event accepted');
    assertSame(['evt_live_ok'], $handled, 'handler called on matching live event');

    // 2. Rejects sandbox, missing, string, int, null data.is_test with HTTP 403 environment_mismatch BEFORE handler
    foreach ([
        'sandbox is_test=true on live' => $sbxBody,
        'missing data.is_test on live' => $missingBody,
        'string "false" on live' => $strBody,
        'int 0 on live' => $intBody,
        'null is_test on live' => $nullBody,
    ] as $label => $badBody) {
        $called = 0;
        $sig = PaymosWebhook::sign($badBody, 'whsec_live_bludit_1', $now);
        $res = $livePlugin->processWebhookRequest(
            'POST',
            $badBody,
            $jsonHeaders + ['X-Webhook-Signature' => $sig],
            $now,
            static function () use (&$called): void {
                $called++;
            }
        );
        assertSame(403, $res['status'], "R10-A4-07 ({$label}) returns HTTP 403");
        assertSame('application/problem+json; charset=utf-8', $res['headers']['Content-Type'], "R10-A4-07 ({$label}) ProblemDetails Content-Type");
        assertSame('nosniff', $res['headers']['X-Content-Type-Options'], "R10-A4-07 ({$label}) nosniff");
        assertSame('no-store', $res['headers']['Cache-Control'], "R10-A4-07 ({$label}) no-store");
        $problem = json_decode($res['body'], true, 16, JSON_THROW_ON_ERROR);
        assertSame('environment_mismatch', $problem['code'], "R10-A4-07 ({$label}) code is environment_mismatch");
        assertSame(0, $called, "R10-A4-07 ({$label}) must NEVER invoke handler");
    }

    // 3. Conflicting pk_live_* + whsec_test_* fails closed with HTTP 403 environment_mismatch (while bad sig stays 401)
    $conflictPlugin = new TestablePluginPaymos();
    $conflictPlugin->db['apiKey'] = 'pk_live_bludit_1';
    $conflictPlugin->db['webhookSecret'] = 'whsec_test_conflict_1';
    $conflictCalled = 0;
    $conflictRes = $conflictPlugin->processWebhookRequest(
        'POST',
        $liveBody,
        $jsonHeaders + ['X-Webhook-Signature' => PaymosWebhook::sign($liveBody, 'whsec_test_conflict_1', $now)],
        $now,
        static function () use (&$conflictCalled): void {
            $conflictCalled++;
        }
    );
    assertSame(403, $conflictRes['status'], 'conflicting pk_live_* + whsec_test_* returns 403');
    $conflictProblem = json_decode($conflictRes['body'], true, 16, JSON_THROW_ON_ERROR);
    assertSame('environment_mismatch', $conflictProblem['code'], 'conflicting pair returns environment_mismatch');
    assertSame(0, $conflictCalled, 'conflicting pair never invokes handler');

    $unauthConflict = $conflictPlugin->processWebhookRequest(
        'POST',
        $liveBody,
        $jsonHeaders + ['X-Webhook-Signature' => 't=' . $now . ',v1=' . str_repeat('0', 64)],
        $now
    );
    assertSame(401, $unauthConflict['status'], 'invalid signature on conflicting config still returns 401 (no config oracle)');

    // 4. Rotation: matched previous secret whsec_test_* with empty apiKey rejects live payload is_test=false
    $rotPlugin = new TestablePluginPaymos();
    $rotPlugin->db['apiKey'] = '';
    $rotPlugin->db['webhookSecret'] = 'whsec_generic_primary';
    $rotPlugin->db['previousWebhookSecret'] = 'whsec_test_prev_rot';
    $rotRes = $rotPlugin->processWebhookRequest(
        'POST',
        $liveBody,
        $jsonHeaders + ['X-Webhook-Signature' => PaymosWebhook::sign($liveBody, 'whsec_test_prev_rot', $now)],
        $now
    );
    assertSame(403, $rotRes['status'], 'matched whsec_test_* previous secret rejects live is_test=false with 403');

    // 5. Admin post() rejects conflicting apiKey vs webhookSecret prefixes
    $GLOBALS['security'] = new MockBluditSecurity('csrf_env_tok');
    $adminPlugin = new TestablePluginPaymos();
    $_POST = [
        'tokenCSRF' => 'csrf_env_tok',
        'apiKey' => 'pk_live_admin_key',
        'webhookSecret' => 'whsec_test_mismatched',
        'baseUrl' => 'https://api.paymos.io',
        'webhookPath' => '/paymos/webhook',
        'webhookTolerance' => '300',
    ];
    assertFalse($adminPlugin->post(), 'admin post() rejects conflicting pk_live_* + whsec_test_*');
    $_POST = [];
    unset($GLOBALS['security']);
});

echo "\nSummary: {$passed} passed, {$failed} failed.\n";
exit($failed === 0 ? 0 : 1);
