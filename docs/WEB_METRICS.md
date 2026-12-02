# Web metrics panel

When a machine has web server access logs (Apache, nginx, lighttpd), its folder
gets `web_metrics.html` next to `report.txt`. It answers the first questions of
a web intrusion without writing a query: who sent the most requests, who
scanned, who failed to log in, who sent attack payloads, and on which days.

![web_metrics.html over a synthetic access log](img/web_metrics.png)

*Three days of a synthetic shop: a directory scan, a login brute force and a SQL
injection among the customers.*

It is one HTML file with everything inside: it opens offline, from a share, with
nothing to install.

## Where the logs come from

- **A Linux collection (UAC)**: the access logs under `/var/log` (apache2,
  httpd, nginx, lighttpd), rotated and compressed ones included, plus any other
  access log the server's own configuration names. Error logs are left out.
- **A `weblogs-<label>` folder** at the case root: put the logs there with any
  names, rotated or zipped. Each file is checked to really be an access log, so a
  whole `/var/log` export can go in as it is.

The same requests feed two tables in the machine's `.db`: `art_web_access` (every
request, one row each) and `alert_web` (the detections). The panel is the summary
over them.

**Behind a proxy or load balancer** the address in the log is the proxy's. When
the log has an `X-Forwarded-For` field, the client address in it is used instead
(the proxy's is kept as `edge_ip` in `art_web_access`). A client can write that
header itself, so treat it as a claim.

## What it shows

- Totals, and a timeline of requests per day.
- A world map of where requests came from (country, offline lookup).
- Methods, most requested paths, user agents and query strings.
- **The IP table**: one row per source address with its requests, status codes,
  distinct paths, MB served, first and last seen, country, ASN and flags.
- **404s**: the missing paths asked for most often.
- **401/403 clusters**: an address and a path that kept being refused.
- **Per IP**: its daily activity, captured attack payloads, its 404s and its
  refused requests.

### Flags

| Flag | When |
|---|---|
| `attack` | At least one request carried an attack payload (SQL injection, traversal, command injection, ...), whatever the answer was. |
| `auth-fail` | 20 or more 401/403, and at least 10% of its requests. |
| `scan` | 50 or more 404 and at least 25% of its requests, or 30 or more requests with over half of them 404. |
| `odd-method` | A method other than GET, HEAD, POST or OPTIONS (PUT, PROPFIND, TRACE, ...). |

The percentage conditions keep a busy legitimate client (a corporate proxy, a
NAT) out of the flags: a scanner's requests are mostly errors, a proxy's are not.

404s and refused requests on paths attackers look for (`wp-login.php`, `/.env`,
`/.git`, `phpmyadmin`, backup files, ...) are marked `sensitive`.

### Origin

Each address gets a country, an ASN and an origin: `private`, `local`, `foreign`,
`tor` (a Tor exit node), `hosting` (a cloud, hosting or VPN provider) or
`unknown`. The data is downloaded by `aeng setup`; without it the country is `?`.

## Using it

Every panel shares one filter. Narrow by:

- IP, ASN or country (search box, or click a country);
- a path or query (it searches each address's top paths, queries and 404s);
- status class, method, flag or origin (chips);
- days, in the calendar (click, drag, ctrl-click to add days);
- a user agent (click it).

Every panel recalculates for what is left, and **reset** clears it. The play
button walks the selected days in order. The IP table sorts by any column and
exports as CSV with the current filter applied.

The panel counts per day, so it has no hours. For the exact time of a request,
query `art_web_access` in the `.db`.

## Limits

- Very large logs are counted in parts and merged; the result is the same.
- Memory is bounded: past one million distinct source addresses (and similar
  limits on 404 paths, user agents and refused pairs) new values are no longer
  tracked. The run log says how many requests were left out.
- Paths, user agents and queries are written by whoever sent the request. The
  page escapes them all.

## For contributors

The counting is `handlers/lin_web_metrics.py` (thresholds at the top), the page
`handlers/_web_report.py`, the attack signatures `handlers/_webrules.py`, and the
log discovery and geolocation `handlers/_webcommon.py`. A new flag goes next to
the existing thresholds and keeps the percentage guard. Editing `_web_report.py`
re-runs only this parser.
