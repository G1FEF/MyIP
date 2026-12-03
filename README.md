# What's My IP?

A small PHP application that shows visitors their public IPv4 and IPv6 addresses,
with reverse DNS and WHOIS information. It provides a readable HTML page and JSON
or plain-text responses for command-line tools and integrations.

## How it works

The browser contacts separate IPv4-only and IPv6-only hostnames running `probe.php`.
Each connection reveals the visitor's address for that protocol, when supported by
their network. The application cannot discover a client PC's private LAN address
behind NAT. A VPN or proxy can change the public address seen by the service.

JSON and text requests select one address family and may redirect to the corresponding
hostname. Clients must follow redirects and have connectivity for that family.

## Request parameters

| Parameter | Values | Default |
| --- | --- | --- |
| `output` | `html`, `json`, `text` | Missing or invalid values return HTML. |
| `family` | `4`, `6` | HTML shows both when missing or invalid; JSON/text default to IPv4. |

Examples:

```text
/index.php
/index.php?output=html&family=6
/index.php?output=json&family=4
/index.php?output=text&family=6
```

For command-line requests, use a redirect-aware client, for example:

```sh
curl -L 'https://v4.myip.gw2.uk/index.php?output=json&family=4'
```

JSON includes the selected IP address and its DNS/WHOIS details. WHOIS records are
represented as separate objects, with arrays for repeated fields. Lookup failures
or unavailable address families are reported without inventing an address.

## Files and setup

- `index.php`: HTML page, format selection, redirects and structured output.
- `probe.php`: browser-facing address detection and optional `details=1` lookups.
- `security.php`: response headers, permitted origins and public-address filtering.
- `style.css`: page styling.
- `DEPLOYMENT.md`: production configuration and security guidance.

Use a supported PHP release (the syntax requires PHP 8.1 or newer) and a PHP-capable
web server. No database or Composer dependencies are needed. Deploy the four runtime
files together. Configure `IPV4_PROBE_HOST` and `IPV6_PROBE_HOST` in `index.php`, using
A-only and AAAA-only DNS respectively, and update the allowed origins and CSP in
`security.php` to match your HTTPS hostnames.

Read [DEPLOYMENT.md](DEPLOYMENT.md) before publishing. Trusted proxy configuration,
rate limits and HTTPS enforcement belong at the web-server or edge layer. DNS/WHOIS
lookups disclose the queried public address to external services; WHOIS uses TCP 43.

The HTML footer credits The Communication Gateway Ltd for providing the service
free of charge and free of adverts which can be found at [https://myip.gw2.uk](https://myip.gw2.uk).
