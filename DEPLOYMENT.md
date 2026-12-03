# Deployment practices

Use a supported PHP release with cURL, OpenSSL and asynchronous DNS support in
libcurl. Set the document root to `htdocs`. Deploy all files in that directory
together. Keep Git metadata and documentation outside the document root.

## Lookup state

Create `var` in the repository root, owned by the PHP worker account, mode 0700.
Pre-create `var/lookups.json` with contents `{}` and mode 0600. Alternatively set
MYIP_STATE_FILE to an absolute file path in a private writable directory. Only that
directory should be writable by PHP; application code should remain read-only.
Missing state storage disables details safely; address detection still works.
Do not put this state file under htdocs or commit it. It contains queried addresses
and cached public registration data. Expired entries are removed on cache misses.

The shared state lock permits one lookup at a time, with at most ten new lookups per
minute and five-minute caching (256 entries maximum). Busy or throttled requests
return unavailable details without waiting. For multiple application servers,
apply shared edge limits too; local state only coordinates workers on one host.

## Network and HTTPS

Configure IPv4-only A and IPv6-only AAAA probe hostnames with valid HTTPS certificates.
Redirect HTTP to HTTPS. The application sends one-year HSTS; configure the same header
at the web server so static files and error responses receive it too.
Behind a proxy, configure trusted proxy CIDRs in the web-server real-IP module and
ensure PHP sees the original client REMOTE_ADDR and correct HTTPS state. Do not trust
arbitrary forwarded headers. Disable PATH_INFO and directory listings.

Keep SERVICE_ORIGINS, CSP connect-src and probe hostname configuration aligned.
Outbound lookups use HTTPS to Cloudflare DNS and the five RIR RDAP services. Redirects
are disabled, certificates verified, and responses capped at 64 KiB. A five-second
budget covers DNS and registration requests. Builds without asynchronous curl DNS
disable lookups. Deny private-network egress at the firewall as defense in depth.

## Operations and privacy

Apply edge request and connection limits to all PHP endpoints, including HEAD.
Configure PHP memory_limit=64M, display_errors=Off, log_errors=On and PHP-FPM
request_terminate_timeout=15s. Keep PHP, curl, CA certificates and the server patched.
Publish a privacy notice covering Cloudflare DNS, registry queries and logs. HTTPS
protects transport but these providers still receive the queried public IP.

The legacy `whois` field now contains core RDAP network fields, not complete WHOIS
contact records. No TCP port 43 access is required. There is no deployment ZIP.

## Verification

Lint every PHP file. Verify both IP families, all output formats, approved and rejected
CORS origins, HTTP redirects, HSTS and proxy trust from outside the network. Check
state-file permissions and throttling in staging. Verify firewall and worker limits
separately; source changes alone cannot configure infrastructure.
