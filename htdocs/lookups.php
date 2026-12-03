<?php
declare(strict_types=1);

// Fixed HTTPS services only. Redirects are deliberately disabled.
function boundedJson(string $url, float $deadline): ?array
{
    if (!function_exists('curl_init') || microtime(true) >= $deadline) { return null; }
    if (!(curl_version()['features'] & CURL_VERSION_ASYNCHDNS)) { return null; }
    $body = '';
    $curl = curl_init($url);
    curl_setopt_array($curl, [
        CURLOPT_PROTOCOLS => CURLPROTO_HTTPS,
        CURLOPT_FOLLOWLOCATION => false,
        CURLOPT_PROXY => '',
        CURLOPT_SSL_VERIFYPEER => true,
        CURLOPT_SSL_VERIFYHOST => 2,
        CURLOPT_TIMEOUT_MS => max(1, (int)(($deadline - microtime(true)) * 1000)),
        CURLOPT_CONNECTTIMEOUT_MS => 1500,
        CURLOPT_HTTPHEADER => ['Accept: application/rdap+json, application/dns-json, application/json'],
        CURLOPT_WRITEFUNCTION => static function ($handle, string $chunk) use (&$body): int {
            if (strlen($body) + strlen($chunk) > 65536) { return 0; }
            $body .= $chunk;
            return strlen($chunk);
        },
    ]);
    $ok = curl_exec($curl);
    $status = curl_getinfo($curl, CURLINFO_RESPONSE_CODE);
    curl_close($curl);
    if ($ok === false || $status !== 200) { return null; }
    $data = json_decode($body, true, 64);
    return is_array($data) ? $data : null;
}

function lookupDetails(string $ip): array
{
    $empty = ['dns' => null, 'whois' => null];
    if (!publicIp($ip)) { return $empty; }
    // One bounded state file, outside the document root, shared by all workers.
    $path = getenv('MYIP_STATE_FILE') ?: dirname(__DIR__) . '/var/lookups.json';
    $handle = @fopen($path, 'c+');
    if (!$handle) { return $empty; }
    if (!flock($handle, LOCK_EX | LOCK_NB)) { fclose($handle); return $empty; }
    try {
        $state = json_decode(stream_get_contents($handle, 1048576), true) ?: [];
        $now = time();
        $entries = array_filter($state['entries'] ?? [], static fn($entry) => ($entry['expires'] ?? 0) > $now);
        if (isset($entries[$ip])) { return $entries[$ip]['data']; }
        // Global limit also prevents attackers rotating source addresses from bypassing it.
        $recent = array_values(array_filter($state['recent'] ?? [], static fn($t) => $t > $now - 60));
        if (count($recent) >= 10) { return $empty; }
        $recent[] = $now;
        $deadline = microtime(true) + 5;
        $packed = inet_pton($ip);
        $ptr = strlen($packed) === 4 ? implode('.', array_reverse(explode('.', $ip))) . '.in-addr.arpa'
            : implode('.', str_split(strrev(bin2hex($packed)))) . '.ip6.arpa';
        $dns = boundedJson('https://cloudflare-dns.com/dns-query?type=PTR&name=' . rawurlencode($ptr), min($deadline, microtime(true) + 1.5));
        $data = $empty;
        foreach ($dns['Answer'] ?? [] as $answer) {
            if (($answer['type'] ?? 0) === 12 && is_string($answer['data'] ?? null)) { $data['dns'] = rtrim($answer['data'], '.'); break; }
        }
        foreach (['https://rdap.arin.net/registry/ip/', 'https://rdap.db.ripe.net/ip/', 'https://rdap.apnic.net/ip/', 'https://rdap.lacnic.net/rdap/ip/', 'https://rdap.afrinic.net/rdap/ip/'] as $base) {
            $rdap = boundedJson($base . rawurlencode($ip), $deadline);
            if (($rdap['objectClassName'] ?? '') !== 'ip network') { continue; }
            $lines = [];
            foreach (['handle','name','startAddress','endAddress','ipVersion','type','country','parentHandle'] as $key) {
                if (isset($rdap[$key]) && is_string($rdap[$key])) { $lines[] = $key . ': ' . str_replace(["\r", "\n"], ' ', $rdap[$key]); }
            }
            $data['whois'] = implode("\n", $lines);
            break;
        }
        if (count($entries) >= 256) { array_shift($entries); }
        $entries[$ip] = ['expires' => $now + 300, 'data' => $data];
        rewind($handle);
        ftruncate($handle, 0);
        fwrite($handle, json_encode(['entries' => $entries, 'recent' => $recent], JSON_INVALID_UTF8_SUBSTITUTE));
        fflush($handle);
        return $data;
    } finally { flock($handle, LOCK_UN); fclose($handle); }
}
