<?php
declare(strict_types=1);

const SERVICE_ORIGINS = ['https://myip.gw2.uk', 'https://v4.myip.gw2.uk', 'https://v6.myip.gw2.uk'];
define('SECURITY_NONCE', base64_encode(random_bytes(24)));
ini_set('display_errors', '0');
header('Cache-Control: private, no-store');
header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: no-referrer');
header('X-Frame-Options: DENY');
header('Strict-Transport-Security: max-age=31536000');
require_once __DIR__ . '/lookups.php';
header("Content-Security-Policy: default-src 'none'; script-src 'nonce-" . SECURITY_NONCE . "'; style-src 'self'; connect-src 'self' https://v4.myip.gw2.uk https://v6.myip.gw2.uk; base-uri 'none'; frame-ancestors 'none'; form-action 'none'");
if (!in_array($_SERVER['REQUEST_METHOD'] ?? 'GET', ['GET', 'HEAD'], true)) {
    header('Allow: GET, HEAD');
    http_response_code(405);
    exit;
}

function sendCorsHeader(): void
{
    header('Vary: Origin');
    $origin = $_SERVER['HTTP_ORIGIN'] ?? '';
    if (in_array($origin, SERVICE_ORIGINS, true)) {
        header('Access-Control-Allow-Origin: ' . $origin);
    }
}

function publicIp(string $ip): bool
{
    $bytes = @inet_pton($ip);
    if ($bytes === false) { return false; }
    if (strlen($bytes) === 16) {
        // Only native global unicast; mapped IPv4 and transition ranges are excluded.
        if ((ord($bytes[0]) & 0xe0) !== 0x20) { return false; }
        foreach (['2001::/23', '2001:db8::/32', '2002::/16', '3fff::/20'] as $range) {
            if (inNetwork($bytes, $range)) { return false; }
        }
        return true;
    }
    foreach (['0.0.0.0/8','10.0.0.0/8','100.64.0.0/10','127.0.0.0/8','169.254.0.0/16','172.16.0.0/12','192.0.0.0/24','192.0.2.0/24','192.88.99.0/24','192.168.0.0/16','198.18.0.0/15','198.51.100.0/24','203.0.113.0/24','224.0.0.0/3'] as $range) {
        if (inNetwork($bytes, $range)) { return false; }
    }
    return true;
}

function inNetwork(string $bytes, string $range): bool
{
    [$network, $bits] = explode('/', $range);
    $network = inet_pton($network);
    $whole = intdiv((int) $bits, 8);
    $rest = (int) $bits % 8;
    return substr($bytes, 0, $whole) === substr($network, 0, $whole)
        && (!$rest || ((ord($bytes[$whole]) ^ ord($network[$whole])) & (255 << (8 - $rest))) === 0);
}
