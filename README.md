# Elrond

Finds the web and API endpoints your organisation exposes, starting from domains and IP addresses. It needs Python 3.9 or newer and nothing else.

Scan only systems you are authorised to test.

## Quick start

```bash
python3 elrond.py myip                               # IP to allowlist in the WAF/firewall
python3 elrond.py scan example.com 203.0.113.0/28 --label external --out external
```

Open `external/report.html`. To use a file of targets, copy `scope.example.txt` and run `scan --scope scope.txt`.

With Docker (the `data` folder must be writable by the container user, uid 10001):

```bash
docker build -t elrond .
mkdir -p data && sudo chown 10001 data
docker run --rm -v "$PWD/data:/data" elrond scan example.com --label external --out external --yes
```

## External and internal scans

What is *publicly* exposed can only be seen from outside, so run the external scan from a machine outside your network, such as a small cloud VM. Then run it inside and compare:

```bash
python3 elrond.py scan --scope scope.txt --label internal --out internal
python3 elrond.py compare external/elrond.json internal/elrond.json --out difference.csv
```

"Only in internal" means the endpoint was not seen from outside.

## If a WAF or firewall blocks it

Elrond does not try to evade blocking. It stops scanning that service, marks it **BLOCKED** and exits with code 3.

1. Run `python3 elrond.py myip` on the scanning machine.
2. Add a temporary **allow rule for that IP only**. Do not switch the WAF off, because that removes protection from everyone.
3. Run `python3 elrond.py retry external/elrond.json`. This rescans only affected hosts and updates the report.
4. Remove the rule.

Keep a copy of the first result. With the allow rule on, you see what is behind the WAF, not what the public can reach.

For your SOC: every request has the user agent `Elrond/<version>` and an `X-Elrond-Run` header, and is listed in `requests.log`.

## Where endpoints come from

- **Hosts:** certificate transparency logs, DNS guessing, names in TLS certificates, links between your sites
- **Endpoints:** page links and forms, JavaScript and source maps, OpenAPI/Swagger, WSDL, OData, GraphQL, `robots.txt`, sitemaps, the web archive, and a list of common paths

`crt.sh` and `web.archive.org` receive your domain names. Use `--offline` to prevent that.

## Getting closer to a complete list

No scanner can see an endpoint that nothing links to, documents or logs. Feed it what you already have:

```bash
python3 elrond.py scan example.com \
  --access-log api.example.com /var/log/nginx/access.log \
  --seeds known-urls.txt \
  --header app.example.com "Authorization: Bearer <test token>"
```

- `--access-log HOST FILE` reads nginx, Apache or IIS logs. This is the best source for old, undocumented APIs.
- `--header HOST "Name: value"` sends a token to that one host only. Use a low-privilege test account. The token appears in your shell history.

## What it will not do

- Send anything except GET, HEAD and OPTIONS. POST, PUT, PATCH and DELETE operations are listed, not called.
- Request paths whose names suggest a change, such as `logout` or `delete`.
- Contact hosts outside the scope. They are listed in the report only.
- Save response contents.

A badly written application can still change data on a GET. For fragile or critical systems, scan in a quiet period with `--rate 2`, or exclude them. If the report says a host is run by a third party, check that provider's testing rules or exclude it.

TLS certificates are not verified, so that old servers can be reached.

## Output

| File | Use |
|---|---|
| `report.html` | Searchable report |
| `endpoints.csv` | Opens in Excel |
| `elrond.json` | Full data, used by `retry` and `compare` |
| `requests.log` | Every request sent |

These files describe your attack surface. Store them accordingly.

## Checking for new endpoints on a schedule

```bash
python3 elrond.py scan --scope scope.txt --yes --out today
python3 elrond.py compare baseline/elrond.json today/elrond.json --fail-on-new
```

`compare` exits with code 2 when the second run contains something new.

## Tests

`python3 test_elrond.py` runs the tool against a mock application on your own machine.
