# Deployment practices

Set the web server document root to the repository's `htdocs` directory, which contains
index.php, probe.php, security.php and style.css. Public URLs do not include `/htdocs`.
Keep this document,
Git metadata, backups and any archives outside the public document root. Deploy
from the repository; no deployment ZIP is maintained.

## Network and TLS

Use a supported PHP release and patched web server. Provide valid HTTPS certificates
for both probe hostnames. Redirect HTTP to HTTPS at the web server and enable HSTS
after verifying HTTPS. Configure the IPv4 hostname with A records only and the IPv6
hostname with AAAA records only. Disable PATH_INFO for these PHP endpoints.

Behind a proxy, configure the web server real-IP module with explicit trusted proxy
CIDRs and the appropriate single client-IP header. Block direct origin access where
appropriate. PHP deliberately uses REMOTE_ADDR only; do not restore indiscriminate
forwarded-header trust. Ensure SCRIPT_NAME is the actual script path.

Update SERVICE_ORIGINS and the CSP connect-src list in security.php if adding a main
site hostname. CORS permits only configured HTTPS origins. CORS is not rate limiting.

## Resource controls (required before public deployment)

Apply edge limits to both scripts: start with 10 requests per minute per actual client
IP, a small burst, and a global concurrent PHP request limit sized to your server.
Return 429 on excess requests. Verify proxy configuration before using IP-based limits.
Set PHP memory_limit to 64M, max_execution_time to 15, display_errors=Off and
log_errors=On. Set a web-server upstream timeout and PHP-FPM request_terminate_timeout
as well: PHP execution timers alone do not reliably bound blocking network calls.
Configure resolver timeouts. WHOIS responses are capped at 64 KiB and referrals are
restricted to named registries with public IPv4 destinations. Allow outbound TCP 43
only as needed; deny private-network egress at the firewall. DNS uses your resolver.
There is no application-wide rate limiter or lookup cache: edge limits are essential.

## Privacy and operations

The details feature automatically sends public addresses to the configured DNS resolver
and WHOIS registries. Publish a privacy notice explaining this, log retention and the
service operator. WHOIS uses unencrypted TCP; consider a future HTTPS RDAP migration.
Do not log full request headers. Restrict filesystem permissions and run PHP as an
unprivileged account without write access to application files. Disable directory
listing and deny access to dotfiles, archives and backups.

## Release checks

Run php -l on all PHP files. Test IPv4/IPv6, HTML/JSON/text, missing and invalid family
values, and failed WHOIS lookups. Confirm a forged X-Forwarded-For or CF-Connecting-IP
does not change the address on direct requests. Check CSP, CORS, cache headers, HTTPS
redirects and rate limits from outside the network. Confirm the PHP runtime and TLS
configuration independently; source changes do not configure infrastructure.
