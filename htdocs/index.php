<?php
declare(strict_types=1);
require_once __DIR__ . '/security.php';

// Set IPV4_PROBE_HOST and IPV6_PROBE_HOST to two public hostnames that point to this same script
// with the IPv4 hostname resolving only to A records and the IPv6 hostname resolving only to AAAA records.
const IPV4_PROBE_HOST = 'v4.myip.gw2.uk';
const IPV6_PROBE_HOST = 'v6.myip.gw2.uk';

/**
 * Return the first valid IP address from a server variable.
 */
function firstValidIpFromHeader(string $headerValue, int $filterFlag = 0): ?string
{
    $candidates = array_map('trim', explode(',', $headerValue));

    foreach ($candidates as $candidate) {
        if ($candidate !== '' && filter_var($candidate, FILTER_VALIDATE_IP, $filterFlag)) {
            return $candidate;
        }
    }

    return null;
}

/**
 * Parse the first client address from an RFC 7239 Forwarded header.
 */
function firstValidIpFromForwardedHeader(string $headerValue): ?string
{
    preg_match_all('/for="?\\[?([^\\]\\;,"]+)\\]?"?/i', $headerValue, $matches);

    foreach ($matches[1] ?? [] as $candidate) {
        $candidate = trim($candidate);

        if ($candidate !== '' && filter_var($candidate, FILTER_VALIDATE_IP)) {
            return $candidate;
        }
    }

    return null;
}

/**
 * Try common proxy headers first, then fall back to REMOTE_ADDR.
 * Each request can only prove one source address family, so this returns
 * only the family actually seen on the current request.
 */
function detectIpAddresses(array $server): array
{
    $headersToCheck = ['REMOTE_ADDR'];

    foreach ($headersToCheck as $header) {
        if (empty($server[$header]) || !is_string($server[$header])) {
            continue;
        }

        $value = $server[$header];
        $clientIp = $header === 'HTTP_FORWARDED'
            ? firstValidIpFromForwardedHeader($value)
            : firstValidIpFromHeader($value);

        if ($clientIp === null) {
            continue;
        }

        return [
            'ipv4' => filter_var($clientIp, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) ? $clientIp : null,
            'ipv6' => filter_var($clientIp, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) ? $clientIp : null,
        ];
    }

    return [
        'ipv4' => null,
        'ipv6' => null,
    ];
}

function isWhoisObjectStart(string $key): bool
{
    static $objectStartKeys = [
        'inetnum',
        'inet6num',
        'organisation',
        'person',
        'role',
        'route',
        'route6',
        'aut-num',
        'domain',
        'netrange',
        'orgtechhandle',
        'orgabusehandle',
    ];

    return in_array(strtolower($key), $objectStartKeys, true);
}

function normalizeWhoisKey(string $key): string
{
    static $contactKeyMap = [
        'orgtechhandle' => 'handle',
        'orgtechname' => 'name',
        'orgtechphone' => 'phone',
        'orgtechemail' => 'email',
        'orgtechref' => 'ref',
        'orgabusehandle' => 'handle',
        'orgabusename' => 'name',
        'orgabusephone' => 'phone',
        'orgabuseemail' => 'email',
        'orgabuseref' => 'ref',
    ];

    $normalizedKey = strtolower($key);

    return $contactKeyMap[$normalizedKey] ?? $key;
}

function addWhoisLineToSection(array &$section, string $rawLine, ?string &$lastKey): void
{
    $trimmedLine = trim($rawLine);

    if ($trimmedLine === '') {
        return;
    }

    if (!str_contains($trimmedLine, ':')) {
        $isContinuationLine = preg_match('/^\s+\S/', $rawLine) === 1;

        if ($isContinuationLine && $lastKey !== null && array_key_exists($lastKey, $section)) {
            if (is_array($section[$lastKey])) {
                $lastIndex = array_key_last($section[$lastKey]);
                $section[$lastKey][$lastIndex] .= "\n" . $trimmedLine;
            } else {
                $section[$lastKey] .= "\n" . $trimmedLine;
            }
        }

        return;
    }

    [$key, $value] = array_map('trim', explode(':', $trimmedLine, 2));

    if ($key === '') {
        return;
    }

    $key = normalizeWhoisKey($key);
    $lastKey = $key;

    if (array_key_exists($key, $section)) {
        if (!is_array($section[$key])) {
            $section[$key] = [$section[$key]];
        }

        $section[$key][] = $value;
        return;
    }

    $section[$key] = $value;
}

function parseWhoisToJsonSections(string $whois): array
{
    $sections = [];
    $currentSection = [];
    $lastKey = null;

    foreach (preg_split('/\r\n|\r|\n/', trim($whois)) as $rawLine) {
        $trimmedLine = trim($rawLine);

        if ($trimmedLine === '') {
            if ($currentSection !== []) {
                $sections[] = $currentSection;
                $currentSection = [];
                $lastKey = null;
            }

            continue;
        }

        if (str_contains($trimmedLine, ':')) {
            [$key] = array_map('trim', explode(':', $trimmedLine, 2));

            if ($currentSection !== [] && isWhoisObjectStart($key)) {
                $sections[] = $currentSection;
                $currentSection = [];
                $lastKey = null;
            }
        }

        addWhoisLineToSection($currentSection, $rawLine, $lastKey);
    }

    if ($currentSection !== []) {
        $sections[] = $currentSection;
    }

    return $sections;
}

function jsonResponse(array $payload): never
{
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
    sendCorsHeader();
    $jsonPayload = $payload;

    foreach (['ipv4', 'ipv6'] as $family) {
        $whois = $jsonPayload['details'][$family]['whois'] ?? null;

        if (is_string($whois) && $whois !== '') {
            $jsonPayload['details'][$family]['whois'] = parseWhoisToJsonSections($whois);
            continue;
        }

        if (isset($jsonPayload['details'][$family])) {
            $jsonPayload['details'][$family]['whois'] = [];
        }
    }

    echo json_encode($jsonPayload, JSON_THROW_ON_ERROR | JSON_INVALID_UTF8_SUBSTITUTE);
    exit;
}

function textResponse(array $payload): never
{
    header('Content-Type: text/plain; charset=us-ascii');
    header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');

    $lines = [];

    if (array_key_exists('ipv4', $payload)) {
        $lines[] = 'IPv4: ' . ($payload['ipv4'] ?? 'Not detected');
        $lines[] = 'IPv4 DNS: ' . ($payload['details']['ipv4']['dns'] ?? 'Not available');
        $lines[] = 'IPv4 WHOIS:';
        $lines[] = $payload['details']['ipv4']['whois'] ?? 'Not available';
    }

    if (array_key_exists('ipv6', $payload)) {
        if ($lines !== []) {
            $lines[] = '';
        }

        $lines[] = 'IPv6: ' . ($payload['ipv6'] ?? 'Not detected');
        $lines[] = 'IPv6 DNS: ' . ($payload['details']['ipv6']['dns'] ?? 'Not available');
        $lines[] = 'IPv6 WHOIS:';
        $lines[] = $payload['details']['ipv6']['whois'] ?? 'Not available';
    }

    echo implode("\n", $lines) . "\n";
    exit;
}

function connectionFamily(?string $ipAddress): ?string
{
    if ($ipAddress === null || !publicIp($ipAddress)) {
        return null;
    }

    if (filter_var($ipAddress, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
        return 'ipv4';
    }

    if (filter_var($ipAddress, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6)) {
        return 'ipv6';
    }

    return null;
}

function requestScheme(array $server): string
{
    $https = $server['HTTPS'] ?? '';

    if ($https !== '' && $https !== 'off') {
        return 'https';
    }

    if (($server['SERVER_PORT'] ?? '') === '443') {
        return 'https';
    }

    return 'http';
}

function buildProbeUrl(string $host, array $server, bool $includeDetails = false): string
{
    $scheme = requestScheme($server);
    $directory = rtrim(str_replace('\\', '/', dirname($server['SCRIPT_NAME'] ?? '/')), '/');
    $path = ($directory === '' ? '' : $directory) . '/probe.php';

    return sprintf('%s://%s%s%s', $scheme, $host, $path, $includeDetails ? '?details=1' : '');
}

function fetchProbePayload(string $url): ?array
{
    $context = stream_context_create([
        'http' => [
            'timeout' => 3,
            'ignore_errors' => true,
        ],
    ]);

    $response = @file_get_contents($url, false, $context);

    if ($response === false && function_exists('curl_init')) {
        $handle = curl_init($url);

        curl_setopt_array($handle, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT => 3,
            CURLOPT_CONNECTTIMEOUT => 3,
            CURLOPT_FAILONERROR => false,
            CURLOPT_HTTPHEADER => ['Accept: application/json'],
        ]);

        $response = curl_exec($handle);
        curl_close($handle);
    }

    if (!is_string($response) || $response === '') {
        return null;
    }

    try {
        $payload = json_decode($response, true, flags: JSON_THROW_ON_ERROR | JSON_INVALID_UTF8_SUBSTITUTE);
    } catch (JsonException) {
        return null;
    }

    return is_array($payload) ? $payload : null;
}

function fetchProbeIp(string $url, string $family): ?string
{
    $payload = fetchProbePayload($url);

    if ($payload === null) {
        return null;
    }

    $ipAddress = $payload[$family] ?? null;

    if (!is_string($ipAddress) || $ipAddress === '') {
        return null;
    }

    return $ipAddress;
}

function resolveDisplayIps(array $currentRequestIps, ?array $probeUrls): array
{
    $resolvedIps = $currentRequestIps;

    if ($probeUrls !== null) {
        foreach (['ipv4', 'ipv6'] as $family) {
            $probedIp = fetchProbeIp($probeUrls[$family], $family);

            if ($probedIp !== null) {
                $resolvedIps[$family] = $probedIp;
            }
        }
    }

    return $resolvedIps;
}

function emptyDetails(): array
{
    return [
        'ipv4' => [
            'dns' => null,
            'whois' => null,
        ],
        'ipv6' => [
            'dns' => null,
            'whois' => null,
        ],
    ];
}

function resolveOutputPayload(array $currentRequestIps, ?array $probeDetailUrls): array
{
    $payload = [
        'ipv4' => $currentRequestIps['ipv4'],
        'ipv6' => $currentRequestIps['ipv6'],
        'details' => emptyDetails(),
    ];

    if ($probeDetailUrls === null) {
        return $payload;
    }

    foreach (['ipv4', 'ipv6'] as $family) {
        $probePayload = fetchProbePayload($probeDetailUrls[$family]);

        if ($probePayload === null) {
            continue;
        }

        if (isset($probePayload[$family]) && is_string($probePayload[$family]) && $probePayload[$family] !== '') {
            $payload[$family] = $probePayload[$family];
        }

        $detailPayload = $probePayload['details'][$family] ?? null;

        if (is_array($detailPayload)) {
            $payload['details'][$family] = [
                'dns' => isset($detailPayload['dns']) && is_string($detailPayload['dns']) ? $detailPayload['dns'] : null,
                'whois' => isset($detailPayload['whois']) && is_string($detailPayload['whois']) ? $detailPayload['whois'] : null,
            ];
        }
    }

    return $payload;
}

function reverseDnsLookup(?string $ipAddress): ?string
{
    if ($ipAddress === null || !publicIp($ipAddress)) {
        return null;
    }

    $hostname = @gethostbyaddr($ipAddress);

    if (!is_string($hostname) || $hostname === '' || $hostname === $ipAddress) {
        return null;
    }

    return $hostname;
}

function queryWhoisServer(string $server, string $query): ?string
{
    if (!in_array(strtolower($server), ['whois.iana.org', 'whois.arin.net', 'whois.ripe.net', 'whois.apnic.net', 'whois.lacnic.net', 'whois.afrinic.net'], true)) { return null; }
    $addresses = @gethostbynamel($server);
    if (!is_array($addresses) || !$addresses) { return null; }
    foreach ($addresses as $address) { if (!publicIp($address)) { return null; } }
    $socket = @fsockopen($addresses[0], 43, $errorNumber, $errorString, 2.0);

    if ($socket === false) {
        return null;
    }

    stream_set_timeout($socket, 2);
    fwrite($socket, $query . "\r\n");
    $response = '';
    $deadline = microtime(true) + 3;
    while (!feof($socket) && strlen($response) < 65536 && microtime(true) < $deadline) {
        $chunk = fread($socket, min(4096, 65536 - strlen($response)));
        if ($chunk === false || $chunk === '') { break; }
        $response .= $chunk;
    }
    fclose($socket);

    return is_string($response) && $response !== '' ? $response : null;
}

function extractWhoisReferral(string $response): ?string
{
    foreach (preg_split('/\r\n|\r|\n/', $response) as $line) {
        if (preg_match('/^(refer|whois|referralserver):\s*(\S+)/i', trim($line), $matches) === 1) {
            $referral = trim($matches[2]);

            if (stripos($referral, 'whois://') === 0) {
                $referral = substr($referral, 8);
            }

            $referral = rtrim($referral, "/ \t\r\n");

            if ($referral !== '') {
                return strtolower($referral);
            }
        }
    }

    return null;
}

function formatWhoisResponse(string $response): ?string
{
    $lines = preg_split('/\r\n|\r|\n/', $response);
    $cleanLines = [];
    $lastLineWasBlank = true;
    $keptContentLines = 0;

    foreach ($lines as $line) {
        $trimmedLine = trim($line);

        if (str_starts_with($trimmedLine, '%') || str_starts_with($trimmedLine, '#')) {
            continue;
        }

        if ($trimmedLine === '') {
            if (!$lastLineWasBlank && $cleanLines !== []) {
                $cleanLines[] = '';
                $lastLineWasBlank = true;
            }

            continue;
        }

        $cleanLines[] = rtrim($line);
        $lastLineWasBlank = false;
        $keptContentLines++;

        if ($keptContentLines >= 250) {
            break;
        }
    }

    while ($cleanLines !== [] && end($cleanLines) === '') {
        array_pop($cleanLines);
    }

    if ($cleanLines === []) {
        return null;
    }

    return implode("\n", $cleanLines);
}

function lookupWhois(?string $ipAddress): ?string
{
    if ($ipAddress === null || !publicIp($ipAddress)) {
        return null;
    }

    $initialServer = filter_var($ipAddress, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) ? 'whois.iana.org' : 'whois.arin.net';
    $response = queryWhoisServer($initialServer, $ipAddress);

    if ($response === null) {
        return null;
    }

    $referral = extractWhoisReferral($response);

    if ($referral !== null && $referral !== $initialServer) {
        $referredResponse = queryWhoisServer($referral, $ipAddress);

        if ($referredResponse !== null) {
            $response = $referredResponse;
        }
    }

    return formatWhoisResponse($response);
}

function buildLocalDetails(array $ipAddresses): array
{
    $details = emptyDetails();

    foreach (['ipv4', 'ipv6'] as $family) {
        $ipAddress = $ipAddresses[$family] ?? null;

        if (!is_string($ipAddress) || $ipAddress === '') {
            continue;
        }

        $details[$family] = [
            'dns' => reverseDnsLookup($ipAddress),
            'whois' => lookupWhois($ipAddress),
        ];
    }

    return $details;
}

function requestedOutputFormat(array $request): string
{
    $output = $request['output'] ?? 'html';

    if (!is_string($output)) {
        return 'html';
    }

    $output = strtolower(trim($output));

    return in_array($output, ['html', 'json', 'text'], true) ? $output : 'html';
}

function requestedHtmlFamily(array $request): ?string
{
    $family = $request['family'] ?? null;

    if (!is_string($family)) {
        return null;
    }

    $family = trim($family);

    return in_array($family, ['4', '6'], true) ? $family : null;
}

function requestedNonHtmlFamily(array $request): string
{
    $family = requestedHtmlFamily($request);

    return $family ?? '4';
}

function filterPayloadByFamily(array $payload, string $family): array
{
    if ($family === '4') {
        return [
            'ipv4' => $payload['ipv4'] ?? null,
            'details' => [
                'ipv4' => $payload['details']['ipv4'] ?? ['dns' => null, 'whois' => null],
            ],
        ];
    }

    return [
        'ipv6' => $payload['ipv6'] ?? null,
        'details' => [
            'ipv6' => $payload['details']['ipv6'] ?? ['dns' => null, 'whois' => null],
        ],
    ];
}

$currentRequestIps = detectIpAddresses($_SERVER);
$currentConnectionIp = $currentRequestIps['ipv4'] ?? $currentRequestIps['ipv6'];
$currentConnectionFamily = connectionFamily($currentConnectionIp);
$outputFormat = requestedOutputFormat($_GET);
$requestedHtmlFamily = requestedHtmlFamily($_GET);
$requestedNonHtmlFamily = requestedNonHtmlFamily($_GET);
$probeConfig = [
    'ipv4' => IPV4_PROBE_HOST,
    'ipv6' => IPV6_PROBE_HOST,
];

$hasProbeConfiguration = $probeConfig['ipv4'] !== '' && $probeConfig['ipv6'] !== '';
$probeUrls = $hasProbeConfiguration ? [
    'ipv4' => buildProbeUrl($probeConfig['ipv4'], $_SERVER),
    'ipv6' => buildProbeUrl($probeConfig['ipv6'], $_SERVER),
] : null;
$probeDetailUrls = $hasProbeConfiguration ? [
    'ipv4' => buildProbeUrl($probeConfig['ipv4'], $_SERVER, true),
    'ipv6' => buildProbeUrl($probeConfig['ipv6'], $_SERVER, true),
] : null;

if ($outputFormat !== 'html' && $hasProbeConfiguration) {
    $expectedFamily = $requestedNonHtmlFamily === '4' ? 'ipv4' : 'ipv6';

    if ($currentConnectionFamily !== $expectedFamily) {
        $targetHost = $probeConfig[$expectedFamily];
        $targetDirectory = rtrim(str_replace('\\', '/', dirname($_SERVER['SCRIPT_NAME'] ?? '/')), '/');
        $targetPath = ($targetDirectory === '' ? '' : $targetDirectory) . '/index.php';
        $targetUrl = requestScheme($_SERVER) . '://' . $targetHost . $targetPath;

        if (!empty($_GET)) {
            $targetUrl .= '?' . http_build_query($_GET);
        }

        header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
        header('Location: ' . $targetUrl, true, 307);
        exit;
    }
}

$displayIps = $currentRequestIps;
$outputPayload = $outputFormat === 'html'
    ? null
    : [
        'ipv4' => $currentRequestIps['ipv4'],
        'ipv6' => $currentRequestIps['ipv6'],
        'details' => buildLocalDetails($currentRequestIps),
    ];
$outputPayload = $outputPayload !== null ? filterPayloadByFamily($outputPayload, $requestedNonHtmlFamily) : null;
$displayConnectionIp = $displayIps['ipv4'] ?? $displayIps['ipv6'];
$displayConnectionFamily = connectionFamily($displayConnectionIp);
$showIpv4InHtml = $requestedHtmlFamily === null || $requestedHtmlFamily === '4';
$showIpv6InHtml = $requestedHtmlFamily === null || $requestedHtmlFamily === '6';

if ($outputFormat === 'json') {
    jsonResponse($outputPayload ?? [
        'ipv4' => $displayIps['ipv4'],
        'ipv6' => $displayIps['ipv6'],
        'details' => emptyDetails(),
    ]);
}

if ($outputFormat === 'text') {
    textResponse($outputPayload ?? [
        'ipv4' => $displayIps['ipv4'],
        'ipv6' => $displayIps['ipv6'],
        'details' => emptyDetails(),
    ]);
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>What’s My IP?</title>
    <link rel="stylesheet" href="style.css">
</head>
<body>
    <main class="card">
        <h1>Your IP Addresses</h1>
        <p class="intro">
            This page checks your browser through separate IPv4-only and IPv6-only hostnames so it can show both addresses when your network supports them.
        </p>

        <section class="ip-grid" aria-label="Detected IP addresses">
            <?php if ($showIpv4InHtml): ?>
                <article class="ip-box">
                    <span class="label">IPv4</span>
                    <p class="value" id="ipv4-value">
                        <?= $currentConnectionFamily === 'ipv4' ? htmlspecialchars((string) $currentConnectionIp, ENT_QUOTES, 'UTF-8') : '<span class="missing">Checking from IPv4 endpoint...</span>' ?>
                    </p>
                </article>
            <?php endif; ?>

            <?php if ($showIpv6InHtml): ?>
                <article class="ip-box">
                    <span class="label">IPv6</span>
                    <p class="value" id="ipv6-value">
                        <?= $currentConnectionFamily === 'ipv6' ? htmlspecialchars((string) $currentConnectionIp, ENT_QUOTES, 'UTF-8') : '<span class="missing">Checking from IPv6 endpoint...</span>' ?>
                    </p>
                </article>
            <?php endif; ?>
        </section>

        <p class="footer" id="status-message">
            Loading IPv4 and IPv6 results now.
        </p>

        <section class="details-panel" aria-label="DNS and WHOIS details">
            <div class="details-header">
                <h2>DNS And WHOIS</h2>
                <p class="details-intro">Reverse DNS and WHOIS results are loaded for each detected address.</p>
            </div>

            <div class="details-grid">
                <?php if ($showIpv4InHtml): ?>
                    <article class="detail-box">
                        <span class="label">IPv4 Details</span>
                        <div class="detail-block">
                            <span class="detail-label">Reverse DNS</span>
                            <p class="detail-value" id="ipv4-dns"><span class="missing">Waiting for IPv4 result...</span></p>
                        </div>
                        <div class="detail-block">
                            <span class="detail-label">WHOIS</span>
                            <pre class="whois-value" id="ipv4-whois"><span class="missing">Waiting for IPv4 result...</span></pre>
                        </div>
                    </article>
                <?php endif; ?>

                <?php if ($showIpv6InHtml): ?>
                    <article class="detail-box">
                        <span class="label">IPv6 Details</span>
                        <div class="detail-block">
                            <span class="detail-label">Reverse DNS</span>
                            <p class="detail-value" id="ipv6-dns"><span class="missing">Waiting for IPv6 result...</span></p>
                        </div>
                        <div class="detail-block">
                            <span class="detail-label">WHOIS</span>
                            <pre class="whois-value" id="ipv6-whois"><span class="missing">Waiting for IPv6 result...</span></pre>
                        </div>
                    </article>
                <?php endif; ?>
            </div>
        </section>

        <section class="usage-panel" aria-label="Request variables help">
            <div class="details-header">
                <h2>How To Use This Service</h2>
                <p class="details-intro">Use the request variables below to control the response format and selected IP family.</p>
            </div>

            <div class="usage-grid">
                <article class="detail-box">
                    <span class="label">Request Variables</span>
                    <div class="detail-block">
                        <span class="detail-label">output</span>
                        <p class="detail-value"><code>html</code>, <code>json</code>, or <code>text</code>. If missing or invalid, HTML is returned.</p>
                    </div>
                    <div class="detail-block">
                        <span class="detail-label">family</span>
                        <p class="detail-value"><code>4</code> or <code>6</code>. In HTML, a missing or invalid value shows both families. In JSON or text, a missing or invalid value defaults to IPv4.</p>
                    </div>
                </article>

                <article class="detail-box">
                    <span class="label">Examples</span>
                    <div class="detail-block">
                        <pre class="usage-code">?output=html
?output=html&amp;family=4
?output=html&amp;family=6
?output=json&amp;family=4
?output=json&amp;family=6
?output=text&amp;family=4
?output=text&amp;family=6</pre>
                    </div>
                </article>
            </div>
        </section>

        <footer class="service-footer">
            This service is provided free of charge and free of adverts by
            <a href="https://www.comgw.uk" target="_blank" rel="noopener noreferrer">The Communication Gateway Ltd</a>.
        </footer>
    </main>

    <?php if ($hasProbeConfiguration): ?>
        <script nonce="<?= htmlspecialchars(SECURITY_NONCE, ENT_QUOTES) ?>">
            const probeUrls = <?= json_encode($probeDetailUrls, JSON_HEX_TAG | JSON_HEX_APOS | JSON_HEX_AMP | JSON_HEX_QUOT) ?>;
            const familiesToLoad = <?= json_encode(array_values(array_filter([
                $showIpv4InHtml ? 'ipv4' : null,
                $showIpv6InHtml ? 'ipv6' : null,
            ])), JSON_HEX_TAG | JSON_HEX_APOS | JSON_HEX_AMP | JSON_HEX_QUOT) ?>;

            function setTextContent(id, value, fallbackMessage) {
                const node = document.getElementById(id);

                if (!node) {
                    return;
                }

                if (typeof value === 'string' && value !== '') {
                    node.textContent = value;
                    return;
                }

                node.innerHTML = '<span class="missing">' + fallbackMessage + '</span>';
            }

            function setWhoisContent(id, value, fallbackMessage) {
                const node = document.getElementById(id);

                if (!node) {
                    return;
                }

                if (typeof value === 'string' && value !== '') {
                    node.textContent = value;
                    return;
                }

                node.innerHTML = '<span class="missing">' + fallbackMessage + '</span>';
            }

            async function loadProbe(family) {
                const valueNode = document.getElementById(family + '-value');

                if (!valueNode) {
                    return false;
                }

                try {
                    const response = await fetch(probeUrls[family], {
                        cache: 'no-store',
                        mode: 'cors',
                    });

                    if (!response.ok) {
                        throw new Error('HTTP ' + response.status);
                    }

                    const payload = await response.json();
                    const detectedIp = payload ? payload[family] : null;
                    const detailPayload = payload && payload.details && payload.details[family] ? payload.details[family] : null;

                    if (typeof detectedIp === 'string' && detectedIp !== '') {
                        valueNode.textContent = detectedIp;
                        valueNode.classList.remove('missing');
                        setTextContent(family + '-dns', detailPayload ? detailPayload.dns : null, 'No reverse DNS record found');
                        setWhoisContent(family + '-whois', detailPayload ? detailPayload.whois : null, 'No WHOIS data available');
                        return true;
                    }

                    valueNode.innerHTML = '<span class="missing">Not available on this connection</span>';
                    setTextContent(family + '-dns', null, 'No address detected');
                    setWhoisContent(family + '-whois', null, 'No address detected');
                    return false;
                } catch (error) {
                    valueNode.innerHTML = '<span class="missing">Not reachable from this browser</span>';
                    setTextContent(family + '-dns', null, 'Lookup failed');
                    setWhoisContent(family + '-whois', null, 'Lookup failed');
                    return false;
                }
            }

            async function loadAllProbes() {
                const statusNode = document.getElementById('status-message');
                const results = await Promise.all(familiesToLoad.map(loadProbe));

                if (results.length === 0) {
                    statusNode.textContent = 'No address family was selected for display.';
                    return;
                }

                if (results.every(Boolean)) {
                    statusNode.textContent = familiesToLoad.length === 2
                        ? 'Both IPv4 and IPv6 were detected for this visitor.'
                        : 'The selected address family was detected for this visitor.';
                    return;
                }

                if (results.some(Boolean)) {
                    statusNode.textContent = familiesToLoad.length === 2
                        ? 'Only one protocol completed successfully. The other may not be available from this client, network, or DNS setup.'
                        : 'The selected address family could not be fully resolved.';
                    return;
                }

                statusNode.textContent = 'Neither probe completed. Check that your web browser has full access to the internet and your firewall is not blocking the probes.';
            }

            loadAllProbes();
        </script>
    <?php endif; ?>
</body>
</html>
