<?php
declare(strict_types=1);

const SERVICE_ORIGINS = ['https://myip.gw2.uk', 'https://v4.myip.gw2.uk', 'https://v6.myip.gw2.uk'];
define('SECURITY_NONCE', base64_encode(random_bytes(24)));
ini_set('display_errors', '0');
header('Cache-Control: private, no-store');
header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: no-referrer');
header('X-Frame-Options: DENY');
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
    return filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) !== false;
}
