<?php
declare(strict_types=1);
require_once __DIR__ . '/security.php';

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

function wantsDetails(array $request): bool
{
    $details = $request['details'] ?? '';

    if (is_string($details)) {
        $details = strtolower(trim($details));
        return $details === '1' || $details === 'true' || $details === 'yes';
    }

    return $details === 1 || $details === true;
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

function buildDetails(array $ipAddresses): array
{
    $details = [
        'ipv4' => [
            'dns' => null,
            'whois' => null,
        ],
        'ipv6' => [
            'dns' => null,
            'whois' => null,
        ],
    ];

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

$ipAddresses = detectIpAddresses($_SERVER);
$payload = $ipAddresses;

if (wantsDetails($_GET)) {
    $payload['details'] = buildDetails($ipAddresses);
}

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
sendCorsHeader();

echo json_encode($payload, JSON_THROW_ON_ERROR | JSON_INVALID_UTF8_SUBSTITUTE);
