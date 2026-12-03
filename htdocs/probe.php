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
            ...lookupDetails($ipAddress),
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
