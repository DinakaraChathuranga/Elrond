#!/usr/bin/env python3
"""Elrond - find the web and API endpoints your organisation exposes.

Standard library only (Python 3.9+). Run `python3 elrond.py -h`.

Safety properties, kept on purpose:
  * Connects only to hosts/IPs that match the scope you supply.
  * Sends only GET, HEAD and OPTIONS. Never submits forms or calls
    POST/PUT/PATCH/DELETE operations; those are listed, not executed.
  * Identifies itself in every request and does not evade WAFs. When it is
    blocked it stops, tells you, and `retry` finishes the job after you
    have allowlisted the scanner.
  * Does not store response bodies.
"""
import argparse
import concurrent.futures as cf
import csv
import datetime as dt
import hashlib
import heapq
import html
import http.client
import ipaddress
import json
import os
import random
import re
import socket
import ssl
import string
import sys
import threading
import time
import urllib.parse as up
import urllib.request
import warnings
import zlib
from html.parser import HTMLParser

VERSION = "1.0.0"
MAX_BODY = 3_000_000
DEFAULT_PORTS = (
    "80,443,3000,4443,5000,5001,7001,7002,8000,8001,8008,8080,8081,8082,8088,"
    "8090,8181,8243,8280,8443,8888,9000,9090,9443,9763,10443"
)
TLS_FIRST = {443, 4443, 5001, 7002, 8243, 8443, 9443, 10443}
HTTP_METHODS = {"get", "post", "put", "patch", "delete", "head", "options"}

SUBDOMAINS = """www api api1 api2 apis app apps mobile m web portal admin login auth
sso id identity accounts account my secure gateway gw apigw apim developer
developers dev test testing uat sit qa stage staging preprod prod demo sandbox
beta old legacy new v1 v2 backend services service ws webservice soap rest graphql
internal intranet extranet partner partners vendor supplier customer customers
client clients crm erp hr payroll finance billing pay payment payments pos shop
store orders booking tickets support help helpdesk desk status monitor grafana
kibana jenkins git gitlab ci jira confluence wiki docs doc cms blog media static
assets cdn img files upload uploads download ftp mail webmail owa autodiscover
remote vpn rdp citrix proxy edge lb web1 web2 app1 app2 server reports report
dashboard analytics data bi search notify push sms callback webhook webhooks
integration esb wso2 iis tomcat weblogic oracle sap mdm eservices online ebanking
track tracking eport""".split()

PATHS = """/api /api/ /api/v1 /api/v2 /api/v3 /v1 /v2 /v3 /rest /rest/v1 /rest/api
/services /service /ws /soap /webservice /webservices /gateway /graphql
/api/graphql /graphiql /playground /odata /odata/$metadata /api/odata
/swagger.json /swagger.yaml /swagger/ /swagger/index.html /swagger/v1/swagger.json
/swagger/v2/swagger.json /swagger/docs/v1 /swagger-ui.html /swagger-ui/
/swagger-ui/index.html /swagger-resources /swagger-ui/swagger-initializer.js
/api/swagger.json /api/swagger /api-docs /api/docs /api/api-docs /api/openapi.json
/openapi.json /openapi.yaml /openapi.yml /openapi /docs /docs/ /redoc /v2/api-docs
/v3/api-docs /v3/api-docs/swagger-config /api/v1/swagger.json /api/v1/openapi.json
/api/v1/docs /api/schema /help /Help /api/help /application.wadl
/.well-known/openid-configuration /.well-known/oauth-authorization-server
/.well-known/security.txt /.well-known/api-catalog /oauth/token /oauth2/token
/connect/token /auth /auth/login /login /signin /account/login /api/login
/api/auth/login /api/token /admin /admin/ /admin/login /administrator /manage
/management /console /dashboard /portal /health /healthz /healthcheck /health/live
/health/ready /livez /readyz /status /ping /version /info /metrics /api/health
/api/status /api/version /api/ping /api/info /api/metrics /actuator
/actuator/health /actuator/info /actuator/env /actuator/mappings /actuator/beans
/actuator/metrics /actuator/prometheus /manage/health /api/users /api/user
/api/v1/users /api/customers /api/accounts /api/orders /api/products /api/config
/api/settings /config.json /config.js /env.js /appsettings.json /assets/config.json
/assets/env.js /runtime-config.js /manifest.json /asset-manifest.json /.env
/.git/HEAD /phpinfo.php /info.php /server-status /server-info /elmah.axd
/trace.axd /web.config /WEB-INF/web.xml /jolokia /jolokia/list /hystrix.stream
/solr/ /jenkins/ /manager/html /carbon /store /publisher /devportal
/wp-json /wp-json/wp/v2 /wp-login.php /xmlrpc.php /_api /_vti_bin/lists.asmx
/upload /uploads /files /download /reports /report /search /callback /webhook
/webhooks /notify /notifications /socket.io/ /signalr/hubs /hub""".split()

# path regex, severity, label, body regex that must match (None = status only)
SENSITIVE = [
    (r"/\.env$", "high", "Environment file is downloadable", r"(?m)^[A-Z][A-Z0-9_]+="),
    (r"/\.git/HEAD$", "high", "Git repository is exposed", r"^(ref:|[0-9a-f]{40})"),
    (r"/actuator/(env|beans|mappings)$", "high", "Spring actuator internals are public", r"\{"),
    (r"/(phpinfo|info)\.php$", "high", "phpinfo() is public", r"PHP Version"),
    (r"/(web\.config|WEB-INF/web\.xml)$", "high", "Server configuration is downloadable", r"<(configuration|web-app)"),
    (r"/appsettings\.json$", "high", "Application settings are downloadable", r"\{"),
    (r"/(elmah|trace)\.axd$", "high", "ASP.NET error/trace log is public", r"(?i)error log|application trace"),
    (r"/jolokia(/list)?$", "high", "Jolokia (JMX over HTTP) is public", r"\{"),
    (r"/server-(status|info)$", "medium", "Apache status page is public", r"(?i)apache"),
    (r"/(metrics|actuator/(metrics|prometheus))$", "medium", "Metrics are public", r"# (HELP|TYPE)|\{"),
    (r"/(manager/html|carbon|console|jenkins)/?$", "medium", "Management console is reachable", None),
]

WAF_SIGS = [
    ("F5 BIG-IP ASM", r"The requested URL was rejected\. Please consult"),
    ("Imperva", r"Incapsula incident ID|_Incapsula_Resource"),
    ("Cloudflare", r"Attention Required! \| Cloudflare|cf-error-details|cf-chl-"),
    ("Akamai", r"Access Denied[\s\S]{0,400}Reference&?#?"),
    ("FortiWeb/FortiGate", r"Web Page Blocked|FortiGuard Intrusion|fortinet[\s\S]{0,200}blocked|The transfer has triggered"),
    ("AWS CloudFront/WAF", r"Request blocked\.[\s\S]{0,400}cloudfront"),
    ("Azure WAF", r"Azure (Front Door|Application Gateway|WAF)[\s\S]{0,300}block|The request is blocked\."),
    ("ModSecurity", r"Mod_?Security|This error was generated by Mod"),
    ("Sucuri", r"Sucuri WebSite Firewall"),
    ("Barracuda", r"Barracuda[\s\S]{0,200}(blocked|denied)"),
    ("Palo Alto", r"Web Page Blocked[\s\S]{0,300}Palo Alto"),
    ("Sophos", r"Sophos[\s\S]{0,200}blocked"),
]
WAF_SIGS = [(n, re.compile(p, re.I)) for n, p in WAF_SIGS]

# Never requested, even with GET: old applications often change data on GET.
DANGER = re.compile(
    r"(log|sign)[-_]?(out|off)|delete|remove|destroy|purge|truncate|reset|revoke|"
    r"shutdown|restart|reboot|disable|deactivate|unsubscribe|cancel|approve|reject", re.I)
STATIC = re.compile(r"\.(css|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|eot|otf|mp[34]|webm|pdf|zip|gz|docx?|xlsx?|pptx?)$", re.I)
LOGIN = re.compile(r"log-?in|sign-?in|sso|oauth|saml|adfs|/auth|openid|account/log", re.I)
APIISH = re.compile(r"/(api|apis|rest|graphql|odata|services?|ws|v\d+)(/|$)|\.(asmx|svc|ashx)(/|$)|/wp-json", re.I)
NONPROD = re.compile(r"(^|[.-])(dev|test|testing|uat|sit|qa|stage|staging|preprod|demo|sandbox|beta|old|legacy)\d*([.-]|$)", re.I)
PUBLIC_SUFFIX = re.compile(r"^((com|co|org|net|gov|edu|ac|gen|ltd|web)\.[a-z]{2}|com|net|org|io|lk|co|app|dev|cloud|info|biz|uk|in|sg|au|ai|me|azurewebsites\.net|cloudfront\.net|amazonaws\.com|herokuapp\.com|github\.io)$")
GUESS = {"wordlist", "version-guess"}
HOST_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?)(\.[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?)*$")


def now():
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


_print_lock = threading.Lock()


def log(msg):
    # Scanned hosts control some of this text: strip terminal escapes.
    msg = "".join(c if c.isprintable() else "?" for c in str(msg))
    with _print_lock:
        print(time.strftime("[%H:%M:%S] ") + msg, file=sys.stderr, flush=True)


def as_ip(s):
    try:
        return ipaddress.ip_address(s)
    except ValueError:
        return None


# --------------------------------------------------------------------- scope
class Scope:
    def __init__(self, entries):
        self.entries = []
        self.domains, self.nets, self.no_domains, self.no_nets = set(), [], set(), []
        self.ports = set()
        for raw in entries:
            e = raw.split("#")[0].strip().lower()
            if not e:
                continue
            self.entries.append(e)
            neg = e.startswith("!")
            e = e.lstrip("!").strip()
            if "://" in e:
                u = up.urlsplit(e)
                e = u.hostname or ""
                if u.port and not neg:
                    self.ports.add(u.port)
            if e.startswith("*."):
                e = e[2:]
            try:
                net = ipaddress.ip_network(e, strict=False)
                (self.no_nets if neg else self.nets).append(net)
                continue
            except ValueError:
                pass
            e = e.rstrip(".")
            if not HOST_RE.match(e):
                raise SystemExit(f"Not a domain, IP or CIDR: {raw!r}")
            if not neg and PUBLIC_SUFFIX.match(e):
                raise SystemExit(f"{e!r} is a public suffix, not a domain you can own. Give the full domain.")
            (self.no_domains if neg else self.domains).add(e)
        if not self.domains and not self.nets:
            raise SystemExit("Scope is empty. Give at least one domain, IP or CIDR.")

    @staticmethod
    def _under(host, doms):
        return any(host == d or host.endswith("." + d) for d in doms)

    def ip_excluded(self, ip):
        ip = as_ip(ip)
        return any(ip in n for n in self.no_nets if n.version == ip.version)

    def allows(self, host):
        host = host.lower().rstrip(".")
        ip = as_ip(host)
        if ip:
            return not self.ip_excluded(host) and any(ip in n for n in self.nets if n.version == ip.version)
        return self._under(host, self.domains) and not self._under(host, self.no_domains)

    def expand(self, limit):
        total = sum(n.num_addresses for n in self.nets)
        if total > limit:
            raise SystemExit(f"Scope covers {total} IP addresses; the limit is {limit}. Raise it with --max-ips if intended.")
        out = []
        for n in self.nets:
            for ip in (n.hosts() if n.num_addresses > 2 else n):
                if not self.ip_excluded(str(ip)):
                    out.append(str(ip))
        return sorted(set(out), key=lambda s: (as_ip(s).version, int(as_ip(s))))


# ---------------------------------------------------------------------- http
def tls_context():
    # Inventory tool: must reach old servers with expired certs and old TLS.
    c = ssl.create_default_context()
    c.check_hostname = False
    c.verify_mode = ssl.CERT_NONE
    try:
        c.set_ciphers("DEFAULT:@SECLEVEL=0")
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            c.minimum_version = ssl.TLSVersion.TLSv1
    except (ssl.SSLError, ValueError):
        pass
    return c


TLS = tls_context()


def der_sans(der):
    """dNSName entries of the subjectAltName extension."""
    i = der.find(b"\x06\x03\x55\x1d\x11")
    if i < 0:
        return []

    def tlv(p):
        tag, ln, p = der[p], der[p + 1], p + 2
        if ln & 0x80:
            k = ln & 0x7F
            ln = int.from_bytes(der[p:p + k], "big")
            p += k
        return tag, p, ln
    names = []
    try:
        p = i + 5
        tag, s, ln = tlv(p)
        if tag == 0x01:                       # critical flag
            tag, s, ln = tlv(s + ln)
        _, s, ln = tlv(s)                     # SEQUENCE inside OCTET STRING
        end = s + ln
        while s < end:
            tag, v, ln = tlv(s)
            if tag == 0x82:
                names.append(der[v:v + ln].decode("ascii", "ignore").lower())
            s = v + ln
    except IndexError:
        pass
    return names


class Resp:
    def __init__(self, status, headers, body):
        self.status, self.headers, self.raw_len = status, headers, len(body)
        self.ctype = (headers.get("content-type") or "").split(";")[0].strip().lower()
        self.location = headers.get("location") or ""
        self.text = body.decode("utf-8", "replace")
        m = re.search(r"<title[^>]*>([^<]{0,200})", self.text[:20000], re.I)
        self.title = html.unescape(m.group(1)).strip() if m else ""

    def json(self):
        t = self.text.lstrip("\ufeff \r\n\t")
        if t[:1] in "{[" and t:
            try:
                return json.loads(t)
            except (ValueError, RecursionError):
                pass
        return None


class Client:
    """One keep-alive connection to a fixed ip:port."""

    def __init__(self, host, ip, port, tls, opts):
        self.host, self.ip, self.port, self.tls, self.o = host, ip, port, tls, opts
        self.conn, self.sans, self.last = None, [], 0.0
        default = (443 if tls else 80) == port
        h = f"[{host}]" if ":" in host else host
        self.hosthdr = h if default else f"{h}:{port}"
        self.base = f"{'https' if tls else 'http'}://{self.hosthdr}"
        self.extra = opts.host_headers.get(host, {})

    def close(self):
        if self.conn:
            self.conn.close()
            self.conn = None

    def _open(self):
        s = socket.create_connection((self.ip, self.port), timeout=self.o.timeout)
        if self.tls:
            try:
                s = TLS.wrap_socket(s, server_hostname=None if as_ip(self.host) else self.host)
            except BaseException:
                s.close()
                raise
            if not self.sans:
                self.sans = der_sans(s.getpeercert(True) or b"")
        self.conn = http.client.HTTPConnection(self.host, self.port, timeout=self.o.timeout)
        self.conn.sock = s

    def request(self, method, path):
        wait = self.last + 1.0 / self.o.rate - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        reused = self.conn is not None
        try:
            r = self._once(method, path)
        except (OSError, http.client.HTTPException) as e:
            self.close()
            if not reused:
                self.o.audit(method, self.base + path, type(e).__name__)
                raise
            try:                              # idle keep-alive may have closed
                r = self._once(method, path)
            except (OSError, http.client.HTTPException) as e2:
                self.close()
                self.o.audit(method, self.base + path, type(e2).__name__)
                raise
        finally:
            self.last = time.monotonic()
        self.o.audit(method, self.base + path, r.status)
        return r

    def _once(self, method, path):
        if self.conn is None:
            self._open()
        hdr = {"Host": self.hosthdr, "User-Agent": self.o.agent, "Accept": "*/*",
               "Accept-Encoding": "identity", "X-Elrond-Run": self.o.run_id}
        hdr.update(self.extra)
        self.conn.request(method, path, headers=hdr)
        resp = self.conn.getresponse()
        headers = {k.lower(): v for k, v in resp.getheaders()}
        ct = headers.get("content-type", "").lower()
        body, whole = b"", True
        if method != "HEAD":
            if re.match(r"(image|audio|video|font)/|application/(octet-stream|zip|pdf|x-gzip)", ct):
                whole = False
            else:
                end = time.monotonic() + max(20, self.o.timeout * 2)
                parts, n = [], 0
                while True:
                    chunk = resp.read1(65536)
                    if not chunk:
                        break
                    parts.append(chunk)
                    n += len(chunk)
                    if n > MAX_BODY or time.monotonic() > end:
                        whole = False
                        break
                body = b"".join(parts)
        else:
            resp.read()
        if not whole or resp.will_close:
            self.close()
        if headers.get("content-encoding", "").lower() in ("gzip", "deflate"):
            try:
                body = zlib.decompressobj(47).decompress(body, MAX_BODY)
            except zlib.error:
                pass
        return Resp(resp.status, headers, body)


def waf_vendor(r):
    if r.status in (200, 400, 403, 405, 406, 419, 429, 501, 503):
        # Real 200 pages are big; block pages are small.
        if r.status == 200 and r.raw_len > 8000:
            return None
        for name, rx in WAF_SIGS:
            if rx.search(r.text[:12000]):
                return name
    return None


# ---------------------------------------------------------------- extraction
class PageParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links, self.forms, self.scripts, self.base = [], [], [], None
        self._js = False

    def handle_starttag(self, tag, attrs):
        a = {k: v for k, v in attrs if v}
        if tag == "base" and a.get("href") and not self.base:
            self.base = a["href"]
        if tag == "form":
            self.forms.append((a.get("action", ""), a.get("method", "get").upper()))
        for k in ("href", "src", "data-url", "data-href", "data-src", "formaction"):
            if k in a and tag != "base":
                self.links.append(a[k])
        self._js = tag == "script" and "src" not in a

    def handle_endtag(self, tag):
        if tag == "script":
            self._js = False

    def handle_data(self, data):
        if self._js:
            self.scripts.append(data)


_P = r"[A-Za-z0-9_\-./{}$:~%@]"
JS_CALL = re.compile(r"""\.(get|post|put|patch|delete)\s*(?:<[^>()]{0,80}>)?\(\s*["'`]([^"'`\s]{2,300})["'`]""", re.I)
JS_FETCH = re.compile(r"""(?:fetch|ajax|request)\(\s*["'`]([^"'`\s]{2,300})["'`]\s*,\s*\{[^}]{0,300}?method\s*:\s*["'`](\w+)["'`]""", re.I)
JS_OBJ = re.compile(r"""url\s*:\s*["'`]([^"'`\s]{2,300})["'`][^{}]{0,120}?(?:method|type)\s*:\s*["'`](GET|POST|PUT|PATCH|DELETE)["'`]""", re.I)
JS_STR = re.compile(r"""["'`]((?:https?:)?//[^"'`\s<>\\]{4,300}|/""" + _P + r"""{2,250}(?:\?[^"'`\s<>]{0,200})?|(?:api|apis|rest|services?|graphql|odata|v\d)/""" + _P + r"""{1,250}|\$\{[^}]{1,60}\}/""" + _P + r"""{2,250})["'`]""")


def js_refs(text):
    """Yield (url-or-path, method or None) found in JavaScript."""
    out = {}
    for rx, u, m in ((JS_CALL, 2, 1), (JS_FETCH, 1, 2), (JS_OBJ, 1, 2)):
        for x in rx.finditer(text):
            url, meth = x.group(u), x.group(m).upper()
            if "/" in url and meth.lower() in HTTP_METHODS:
                out.setdefault(url, set()).add(meth)
    for x in JS_STR.finditer(text):
        out.setdefault(x.group(1), set())
    for url, meths in out.items():
        u = re.sub(r"^\$\{[^}]*\}(?=/)", "", url)
        u = re.sub(r"\$\{([^}]*)\}", lambda g: "{" + (re.sub(r"\W", "", g.group(1).split(".")[-1]) or "x") + "}", u)
        path = re.sub(r"^https?://[^/]*", "", u)
        if re.search(r"^/[/*]|[$\\^|()\[\]]|\.\.\.", path) and not path.startswith("//"):
            continue
        if not re.search(r"[A-Za-z]{2}", path) or re.match(r"^/(text|application|image)/", path):
            continue
        for m in meths or {None}:
            yield (u if "://" in u or u.startswith("/") else "/" + u), m


def yaml_paths(text):
    """Tiny reader for the parts of an OpenAPI YAML file we need."""
    try:
        import yaml                            # used when installed
        d = yaml.safe_load(text)
        return d if isinstance(d, dict) else None
    except ImportError:
        pass
    except Exception:
        return None
    if not re.search(r"(?m)^(openapi|swagger)\s*:", text):
        return None
    spec, cur, pind = {"openapi": "3", "paths": {}}, None, None
    m = re.search(r"(?m)^basePath\s*:\s*[\"']?([^\s\"']+)", text)
    if m:
        spec["basePath"] = m.group(1)
    m = re.search(r"(?m)^servers\s*:\s*\n\s*-\s*url\s*:\s*[\"']?([^\s\"']+)", text)
    if m:
        spec["servers"] = [{"url": m.group(1)}]
    inside = False
    for line in text.splitlines():
        if re.match(r"^\S", line):
            inside = line.startswith("paths:")
            continue
        if not inside:
            continue
        m = re.match(r"^(\s+)[\"']?(/[^\"']*?)[\"']?\s*:\s*$", line)
        if m and (pind is None or len(m.group(1)) == pind):
            pind, cur = len(m.group(1)), m.group(2)
            spec["paths"][cur] = {}
            continue
        m = re.match(r"^(\s+)(\w+)\s*:", line)
        if m and cur and m.group(2) in HTTP_METHODS and len(m.group(1)) > pind:
            spec["paths"][cur].setdefault(m.group(2), {})
    return spec


def load_spec(r):
    d = r.json()
    if d is None and r.raw_len and re.search(r"(?m)^[\"']?(openapi|swagger)[\"']?\s*:", r.text[:5000]):
        d = yaml_paths(r.text)
    if isinstance(d, dict) and isinstance(d.get("paths"), dict) and ("openapi" in d or "swagger" in d):
        return d
    return None


def template(path):
    out = []
    for s in path.split("/"):
        if re.fullmatch(r"\d+", s):
            s = "{id}"
        elif re.fullmatch(r"[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}", s):
            s = "{uuid}"
        elif re.fullmatch(r"[0-9a-fA-F]{16,}", s):
            s = "{hash}"
        elif re.fullmatch(r":[A-Za-z_]\w*", s):
            s = "{" + s[1:] + "}"
        out.append(s)
    return "/".join(out)


def tkey(path):
    return re.sub(r"\{[^}]*\}", "{}", template(path)).rstrip("/") or "/"


def clean_path(p):
    p = up.quote(p or "/", safe="/%:@!$&'()*+,;=~-._{}")
    return "/" + p.lstrip("/") if p else "/"


# ------------------------------------------------------------ per-service scan
class Blocked(Exception):
    pass


class Service:
    def __init__(self, engine, client, root, cname):
        self.e, self.c, self.root, self.o = engine, client, root, engine.o
        self.host, self.ip, self.port = client.host, client.ip, client.port
        self.cname = cname
        self.eps, self.queue, self.seen, self.tcount = {}, [], set(), {}
        self.seq = self.requests = self.errors = self.statics = 0
        self.base_fp, self.dir_fp, self.api_bases = [], {}, set()
        self.blocked, self.note, self.started, self.capped = None, "", False, False
        self.waf_paths = 0
        self.vendor = None
        self.findings = {}

    # -- bookkeeping
    def finding(self, sev, label, path):
        self.findings.setdefault((sev, label, tkey(path)), path)

    def record(self, path, method, state, source, r=None, kind=None, params=(), **kw):
        key = (method, tkey(path))
        ep = self.eps.get(key)
        rank = {"open": 5, "protected": 5, "exists": 5, "redirect": 5, "error": 4,
                "waf-blocked": 3, "documented": 2, "not requested": 2, "unconfirmed": 1, "not found": 0}
        if not ep:
            ep = self.eps[key] = {
                "url": self.c.base + template(path), "host": self.host, "port": self.port,
                "method": method, "path": template(path), "example": path, "state": state,
                "status": None, "type": "", "size": None, "title": "", "kind": "",
                "sources": [], "params": [], "allow": "", "auth_declared": None, "note": ""}
        elif rank[state] > rank[ep["state"]]:
            ep["state"], ep["example"] = state, path
        if r is not None and ep["state"] == state:
            ep.update(status=r.status, type=r.ctype, size=r.raw_len, title=r.title[:120])
        if source not in ep["sources"]:
            ep["sources"].append(source)
        ep["params"] = sorted(set(ep["params"]) | set(params))[:40]
        ep["kind"] = kind or ep["kind"] or ("api" if APIISH.search(path) else "page")
        for k, v in kw.items():
            if v not in (None, ""):
                ep[k] = v
        return ep

    PRIO = {"wordlist": 5, "version-guess": 6, "openapi": 2, "script": 1, "seed": 2,
            "access-log": 3, "javascript": 3, "robots": 3, "link": 4, "sitemap": 6, "wayback": 7}

    def add(self, url, source, method=None, base="/"):
        """Queue a URL/path. Off-host URLs go to the engine (scope-checked there)."""
        url = (url or "").strip()
        if not url or len(url) > 1000 or re.match(r"(?i)(javascript|mailto|tel|data|blob|about):", url) or url.startswith("#"):
            return
        try:
            u = up.urlsplit(up.urljoin(self.c.base + base, url))
            host, port = (u.hostname or "").lower(), u.port
        except ValueError:
            return
        if u.scheme not in ("http", "https"):
            return
        port = port or (443 if u.scheme == "https" else 80)
        if (host, port) != (self.host, self.port):
            self.e.reference(host, port, u.path, u.query, source, method, self.host)
            return
        self.add_local(u.path, u.query, source, method)

    def add_local(self, path, query, source, method=None):
        path = clean_path(path)
        params = sorted({k for k, _ in up.parse_qsl(query, keep_blank_values=True)})[:40]
        if source in ("wordlist",) or not STATIC.search(path):
            pass
        else:
            self.statics += 1
            return
        if method and method != "GET":
            self.record(path, method, "not requested", source, params=params)
            return
        if "{" in path or re.search(r"/:[A-Za-z_]", path):
            self.record(path, "GET", "not requested", source, params=params, note="needs a real ID")
            return
        if DANGER.search(path):
            self.record(path, method or "GET", "not requested", source, params=params, note="name suggests it changes data")
            return
        if path in self.seen:
            key = ("GET", tkey(path))
            if key in self.eps and source not in GUESS:
                self.record(path, "GET", self.eps[key]["state"], source, params=params)
            return
        if source not in GUESS and source != "script":
            t = tkey(path)
            self.tcount[t] = self.tcount.get(t, 0) + 1
            if self.tcount[t] > 3:             # /product/1, /product/2, ...
                return
        self.seen.add(path)
        self.seq += 1
        heapq.heappush(self.queue, (self.PRIO.get(source, 4), self.seq, path, source, params))

    # -- requests with block handling
    def fetch(self, method, path):
        """Resp, or None for an unanswered/blocked single path. Raises Blocked."""
        if self.requests >= self.o.max_requests:
            self.capped = True
            return None
        self.requests += 1
        try:
            r = self.c.request(method, path)
        except (OSError, http.client.HTTPException, ValueError) as e:
            self.errors += 1
            if self.errors >= 3:
                self._still_alive(f"connection failures ({type(e).__name__})")
            return None
        self.errors = 0
        if r.status == 429:
            try:
                pause = min(30, int(r.headers.get("retry-after", "10")))
            except ValueError:
                pause = 10
            log(f"{self.c.base}: rate limited, waiting {pause}s")
            time.sleep(pause)
            r = self.c.request(method, path)
            if r.status == 429:
                raise Blocked("rate limited (HTTP 429)")
        v = waf_vendor(r)
        if v:
            self.vendor = v
            self._still_alive(f"{v} block page")
            self.waf_paths += 1
            r.waf = v
        return r

    def _still_alive(self, why):
        """Is only that path blocked, or are we banned? Ask for a known-good page."""
        for pause in (0, self.o.block_wait):
            time.sleep(pause)
            try:
                r = self.c.request("GET", "/")
                if r.status != 429 and not waf_vendor(r):
                    self.errors = 0
                    return
            except (OSError, http.client.HTTPException):
                pass
        raise Blocked(why)

    # -- "does this server answer everything the same way?"
    def fp(self, r, path):
        t = r.text
        for p in {path, up.unquote(path), html.escape(path), path.strip("/").split("/")[-1]}:
            if len(p) > 2:
                t = t.replace(p, "")
        t = re.sub(r"[0-9a-fA-F-]{8,}|\d+", "#", t)
        loc = up.urlsplit(r.location).path.replace(path, "") if r.location else ""
        # Second hash is untouched text: a segment such as "html" also occurs in markup.
        return (r.status, loc, hashlib.sha1(t.encode()).hexdigest(), len(r.text), r.title,
                hashlib.sha1(r.text.encode()).hexdigest())

    @staticmethod
    def same(a, b):
        if a[0] != b[0] or a[1] != b[1]:
            return False
        if 300 <= a[0] < 400 or a[2] == b[2] or a[5] == b[5]:
            return True
        return a[4] == b[4] and min(a[3], b[3]) > 1000 and abs(a[3] - b[3]) <= 0.02 * a[3]

    def _random_fp(self, prefix, suffix=""):
        p = prefix + "elrond" + "".join(random.choices(string.ascii_lowercase, k=12)) + suffix
        r = self.fetch("GET", p)
        return self.fp(r, p) if r is not None and r.status not in (404, 410) and not getattr(r, "waf", None) else None

    def masked(self, r, path):
        f = self.fp(r, path)
        if any(self.same(f, b) for b in self.base_fp):
            return True
        d = path.rstrip("/").rsplit("/", 1)[0] + "/"
        if d == "/":
            return False
        if d not in self.dir_fp:
            self.dir_fp[d] = self._random_fp(d)
        b = self.dir_fp[d]
        return bool(b and self.same(f, b))

    # -- main loop
    def run(self):
        if self.blocked:
            return
        try:
            if not self.started:
                self.started = True
                self._start()
            while self.queue and not self.e.stop.is_set():
                _, _, path, source, params = item = heapq.heappop(self.queue)
                self.handle(path, source, params)
                if self.capped:
                    heapq.heappush(self.queue, item)
                    break
        except (Blocked, OSError, http.client.HTTPException) as x:
            why = str(x) or type(x).__name__
            self.blocked = {"reason": why, "vendor": self.vendor, "at": now(), "unchecked": len(self.queue) + 1}
            log(f"BLOCKED {self.c.base}: {why}; {len(self.queue)} paths left unchecked")
        except Exception as x:                 # one odd server must not end the run
            self.note = f"stopped early: {type(x).__name__}: {x}"
            log(f"{self.c.base}: {self.note}")
        finally:
            self.c.close()

    def _start(self):
        v = waf_vendor(self.root)
        if v:
            self.vendor = v
            self._still_alive(f"{v} block page")
        for args in (("/",), ("/", ".json"), ("/api/",)):
            f = self._random_fp(*args)
            if f:
                self.base_fp.append(f)
        loc = up.urlsplit(up.urljoin(self.c.base + "/", self.root.location or "/"))
        if (not self.c.tls and self.root.status in (301, 302, 307, 308) and loc.scheme == "https"
                and self.base_fp and all(300 <= b[0] < 400 for b in self.base_fp)):
            self.note = "only redirects to HTTPS"
            self.add(self.root.location, "link")
            return
        self.seen.add("/")
        self.process("/", "link", self.root, ())
        r = self.fetch("GET", "/robots.txt")
        maps = ["/sitemap.xml"]
        if r is not None and r.status == 200 and "<html" not in r.text[:500].lower():
            for m in re.finditer(r"(?im)^\s*(allow|disallow|sitemap)\s*:\s*(\S+)", r.text):
                if m.group(1).lower() == "sitemap":
                    maps.append(m.group(2))
                else:
                    self.add(re.split(r"[*$?]", m.group(2))[0], "robots")
        self.sitemaps(maps)
        for p in self.o.paths:
            self.add_local(p, "", "wordlist")

    def sitemaps(self, todo):
        done = set()
        while todo and len(done) < 10:
            u = up.urlsplit(up.urljoin(self.c.base, todo.pop(0)))
            if u.netloc.lower() != self.c.hosthdr.lower() or u.path in done:
                continue
            done.add(u.path)
            r = self.fetch("GET", clean_path(u.path))
            if r is None or r.status != 200:
                continue
            for loc in re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", r.text)[:5000]:
                loc = html.unescape(loc)
                (todo.append(loc) if "<sitemapindex" in r.text else self.add(loc, "sitemap"))

    def handle(self, path, source, params):
        r = self.fetch("GET", path)
        if r is None:
            if not self.capped and source not in GUESS:
                self.record(path, "GET", "unconfirmed", source, params=params, note="no response")
            return
        if getattr(r, "waf", None):
            if source not in GUESS:
                self.record(path, "GET", "waf-blocked", source, r, params=params, note=r.waf)
            return
        if r.status in (404, 410):
            self.try_bases(path, source)
            if source not in GUESS and source != "link":
                self.record(path, "GET", "not found", source, r, params=params)
            return
        self.process(path, source, r, params)

    def try_bases(self, path, source):
        """axios.create({baseURL: "/api/v2"}) + get("/users") means /api/v2/users."""
        if source == "javascript" and not APIISH.search(path):
            for b in sorted(self.api_bases)[:3]:
                self.add_local(b + path, "", "javascript")

    def process(self, path, source, r, params):
        is_js = "javascript" in r.ctype or path.endswith((".js", ".mjs"))
        if path != "/" and self.masked(r, path):
            self.try_bases(path, source)
            if source not in GUESS and not is_js:
                self.record(path, "GET", "unconfirmed", source, r, params=params,
                            note="server gives the same answer for any path here")
            return
        if path.startswith("/.") and r.status == 403 and source in GUESS:
            return
        if r.location:
            self.add(r.location, "link", base=path)
        if is_js:
            if r.status == 200 and "<html" not in r.text[:300].lower():
                self.statics += 1
                self.javascript(path, r)
            return
        spec = load_spec(r) if r.status == 200 else None
        s = r.status
        if s in (401, 403, 407):
            state = "protected"
        elif 300 <= s < 400:
            state = "protected" if LOGIN.search(r.location) and not LOGIN.search(path) else "redirect"
        elif s < 300:
            state = "open"
        elif s < 500:
            state = "exists"
        else:
            state = "error"
        is_json = "json" in r.ctype or r.json() is not None
        kind = ("api-docs" if spec else "auth" if LOGIN.search(path) else
                "api" if is_json or APIISH.search(path) or "xml" in r.ctype and "html" not in r.ctype else "page")
        ep = self.record(path, "GET", state, source, r, kind, params)
        if state == "protected" and 300 <= s < 400:
            ep["note"] = "redirects to login"
        if s == 405 or (kind == "api" and s < 500):
            allow = r.headers.get("allow")
            if not allow and s != 405:
                q = self.fetch("OPTIONS", path)
                if q is not None and q.status < 400:
                    allow = q.headers.get("allow") or q.headers.get("access-control-allow-methods")
            if allow:
                ep["allow"] = ", ".join(sorted({x.strip().upper() for x in allow.split(",") if x.strip().isalpha()}))
        self.assess(path, r, kind, state, is_json)
        m = re.match(r"(.*?/v)(\d{1,2})(/.*)?$", path)
        if m and s < 500 and not self.o.no_wordlist:
            for n in range(1, 5):
                if n != int(m.group(2)):
                    self.add_local(f"{m.group(1)}{n}{m.group(3) or ''}", "", "version-guess")
        if spec:
            self.openapi(path, spec)
        elif s < 400:
            self.follow(path, r)

    def assess(self, path, r, kind, state, is_json):
        if state != "open":
            return
        hit = False
        for rx, sev, label, body in SENSITIVE:
            if re.search(rx, path) and (body is None or re.search(body, r.text[:200000])):
                self.finding(sev, label, path)
                hit = True
        if kind == "api-docs":
            self.finding("medium", "API documentation is public", path)
        elif (kind == "api" and is_json and not hit and not self.c.extra
              and not re.search(r"graphql|/\.well-known/|health|status|ping|version|live|ready|manifest|/wp-json$", path)):
            self.finding("medium", "API returns data without authentication", path)

    # -- content parsers
    def follow(self, path, r):
        if re.search(r"graphql", path, re.I):
            self.graphql(path)
        if re.search(r"\.(asmx|svc)$", path, re.I):
            self.wsdl(path)
        if path.endswith("$metadata"):
            for n in sorted(set(re.findall(r'<EntitySet[^>]+Name="([\w.]+)"', r.text)))[:500]:
                self.add_local(path[:-len("$metadata")] + n, "", "odata")
        d = r.json()
        if d is not None:
            self.walk_json(d, path)
            return
        if "html" not in r.ctype and "<html" not in r.text[:1000].lower() and "<script" not in r.text[:5000].lower():
            return
        p = PageParser()
        try:
            p.feed(r.text)
        except Exception:
            pass
        base = up.urlsplit(up.urljoin(self.c.base + path, p.base or "")).path or "/"
        for u in p.links:
            script = re.search(r"\.m?js(\?|$)", u)
            self.add(u, "script" if script else "link", base=base)
        for action, method in p.forms:
            self.add(action or path, "form", method if method in ("GET", "POST") else "GET", base)
        for s in p.scripts:
            self.js_text(s)

    def javascript(self, path, r):
        self.js_text(r.text)
        m = re.search(r"//[#@]\s*sourceMappingURL=([^\s'\"]+)\s*$", r.text[-2000:])
        if m and not m.group(1).startswith("data:"):
            u = up.urlsplit(up.urljoin(self.c.base + path, m.group(1)))
            if u.netloc.lower() == self.c.hosthdr.lower() and u.path not in self.seen:
                self.seen.add(u.path)
                q = self.fetch("GET", clean_path(u.path))
                d = q.json() if q is not None and q.status == 200 else None
                if isinstance(d, dict) and "mappings" in d:
                    self.finding("low", "JavaScript source map is public", u.path)
                    for src in d.get("sourcesContent") or []:
                        if isinstance(src, str):
                            self.js_text(src)

    def js_text(self, text):
        refs = list(js_refs(text))
        for u, _ in refs:
            p = up.urlsplit(u).path if "://" in u else u
            m = re.fullmatch(r"(/(?:[\w-]+/)?(?:api|rest|services?)(?:/v\d+)?|/v\d+)/?", p)
            if m:
                self.api_bases.add(m.group(1))
        for u, m in refs:
            if m and m != "GET" and u.startswith("/") and self.api_bases and not APIISH.search(u):
                for b in sorted(self.api_bases)[:1]:
                    self.add(b + u, "javascript", m)
            else:
                self.add(u, "javascript", m)

    def walk_json(self, d, path):
        n, todo = 0, [d]
        while todo and n < 300:
            x = todo.pop()
            if isinstance(x, dict):
                todo.extend(list(x.values())[:300])
            elif isinstance(x, list):
                todo.extend(x[:300])
            elif isinstance(x, str) and re.match(r"(https?://|/)[\w][^\s<>\"]*$", x):
                n += 1
                self.add(re.sub(r"\{\?.*?\}$", "", x), "json-link")

    def openapi(self, path, spec):
        bases = []
        for s in spec.get("servers") or []:
            if isinstance(s, dict) and isinstance(s.get("url"), str) and "{" not in s["url"]:
                bases.append(up.urljoin(self.c.base + path, s["url"]))
        if not bases and isinstance(spec.get("basePath"), str):
            h = str(spec.get("host") or self.c.hosthdr)
            sch = "https" if self.c.tls else "http"
            bases.append(f"{sch}://{h}/{spec['basePath'].strip('/')}")
        if not bases:
            bases = [self.c.base]
        targets = set()
        for b in bases[:5]:
            try:
                u = up.urlsplit(b)
                inscope = self.e.scope.allows(u.hostname or "")
            except ValueError:
                continue
            # Specs often name localhost or a private server; use this host then.
            targets.add((f"{u.scheme}://{u.netloc}" if inscope else self.c.base) + u.path.rstrip("/"))
        gsec, n = spec.get("security"), 0
        for p, item in list(spec["paths"].items())[:5000]:
            if not isinstance(item, dict) or not str(p).startswith("/"):
                continue
            shared = item.get("parameters") if isinstance(item.get("parameters"), list) else []
            for meth, op in item.items():
                if str(meth).lower() not in HTTP_METHODS:
                    continue
                op, n = op if isinstance(op, dict) else {}, n + 1
                sec = op.get("security", gsec)
                own = op.get("parameters") if isinstance(op.get("parameters"), list) else []
                params = [str(x["name"]) for x in shared + own if isinstance(x, dict) and x.get("name")]
                for b in targets:
                    u = up.urlsplit(b + str(p))
                    if u.netloc.lower() == self.c.hosthdr.lower():
                        fp = clean_path(u.path)
                        self.record(fp, meth.upper(), "documented", "openapi", kind="api", params=params,
                                    auth_declared=bool(sec) if sec is not None else None)
                        if meth.lower() == "get":
                            self.add_local(fp, "", "openapi")
                    else:
                        self.add(b + str(p), "openapi", meth.upper())
                        if meth.lower() == "get":    # the host serving the spec often serves the API too
                            self.add_local(clean_path(u.path), "", "openapi")
        log(f"{self.c.base}{path}: API spec with {n} operations")

    def graphql(self, path):
        r = self.fetch("GET", path + "?query=" + up.quote("{__typename}"))
        d = r.json() if r is not None else None
        if not isinstance(d, dict) or not ("data" in d or "errors" in d):
            return
        ep = self.record(path, "GET", self.eps[("GET", tkey(path))]["state"], "graphql", kind="graphql")
        q = "{__schema{queryType{fields{name}} mutationType{fields{name}}}}"
        r = self.fetch("GET", path + "?query=" + up.quote(q))
        try:
            s = r.json()["data"]["__schema"]
            ops = [f["name"] for k in ("queryType", "mutationType") for f in ((s.get(k) or {}).get("fields") or [])]
        except (AttributeError, KeyError, TypeError):
            return
        self.finding("medium", "GraphQL introspection is public", path)
        ep["note"] = f"{len(ops)} operations: " + ", ".join(ops[:60])

    def wsdl(self, path):
        r = self.fetch("GET", path + "?wsdl")
        if r is None or r.status != 200 or "definitions" not in r.text[:5000]:
            return
        ops = sorted(set(re.findall(r'<(?:\w+:)?operation\s+name="([\w.-]+)"', r.text)))
        self.finding("medium", "SOAP service description (WSDL) is public", path)
        self.record(path, "POST", "documented", "wsdl", kind="soap", note=f"{len(ops)} operations: " + ", ".join(ops[:80]))

    def result(self):
        live = [e for e in self.eps.values() if e["state"] in ("open", "protected", "exists", "error")]
        vers = {}
        for e in live:
            m = re.match(r"(.*?/v)(\d{1,2})(/|$)", e["path"])
            if m:
                vers.setdefault(m.group(1), set()).add(int(m.group(2)))
        for b, vs in vers.items():
            for v in sorted(vs)[:-1]:
                self.finding("low", f"Older API version still live (newest is v{max(vs)})", f"{b}{v}")
        if NONPROD.search(self.host) and live:
            self.finding("medium", "Host name suggests a non-production or legacy system", "/")
        if not self.c.tls and any(e["kind"] in ("api", "auth", "graphql", "soap") for e in live):
            self.finding("medium", "API or login served over plain HTTP", "/")
        return {
            "host": self.host, "ip": self.ip, "port": self.port, "url": self.c.base, "tls": self.c.tls,
            "server": self.root.headers.get("server", "")[:100], "title": self.root.title[:120],
            "root_status": self.root.status, "cname": self.cname,
            "hosted_elsewhere": bool(self.cname and not self.e.scope.allows(self.cname)),
            "requests": self.requests, "static_files": self.statics, "blocked": self.blocked,
            "waf": self.vendor, "waf_blocked_paths": self.waf_paths,
            "incomplete": self.capped or (bool(self.queue) and not self.blocked), "note": self.note,
            "endpoints": sorted(self.eps.values(), key=lambda e: (e["path"], e["method"])),
            "findings": [{"severity": s, "label": l, "url": self.c.base + p} for (s, l, _), p in self.findings.items()],
        }


# -------------------------------------------------------------------- engine
class Engine:
    def __init__(self, scope, opts):
        self.scope, self.o, self.stop = scope, opts, threading.Event()
        self.lock = threading.Lock()
        self.hosts, self.services, self.open_ports = {}, {}, {}
        self.refs, self.mentions, self.nonhttp, self.warnings = [], {}, set(), []
        self.probed, self.unreached = set(), {}

    def pool(self, fn, items, n):
        items = list(items)
        if not items or self.stop.is_set():
            return []
        with cf.ThreadPoolExecutor(max_workers=min(n, len(items))) as ex:
            futs = [ex.submit(fn, i) for i in items]
            try:
                return [f.result() for f in futs]
            except KeyboardInterrupt:
                log("Stopping; partial results will be saved")
                self.stop.set()
                for f in futs:
                    f.cancel()
                return [f.result() for f in futs if not f.cancelled()]

    def warn(self, m):
        self.warnings.append(m)
        log("WARNING " + m)

    def reference(self, host, port, path, query, source, method, seen_on):
        with self.lock:
            if self.scope.allows(host):
                self.refs.append((host, port, path, query, source, method))
            elif self.scope._under(host, self.scope.no_domains):
                return
            elif len(self.mentions) < 2000:
                self.mentions.setdefault(host, set()).add(seen_on)

    # -- name discovery
    def web_json(self, url, what):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": self.o.agent})
            with urllib.request.urlopen(req, timeout=60) as r:
                return json.loads(r.read(60_000_000) or b"[]")
        except Exception as e:
            self.warn(f"{what} lookup failed ({type(e).__name__}); names or paths known only there are missing")
            return []

    def enumerate(self):
        names = set(self.scope.domains)
        for d in sorted(self.scope.domains):
            if self.stop.is_set():
                break
            if not self.o.offline:
                log(f"{d}: checking certificate transparency logs (crt.sh)")
                rows = self.web_json(f"https://crt.sh/?q=%25.{d}&output=json", f"crt.sh ({d})")
                ct = {n.strip().lower().lstrip("*.") for r in rows if isinstance(r, dict)
                      for n in str(r.get("name_value", "")).split("\n")}
                ct = {n for n in ct if HOST_RE.match(n) and self.scope.allows(n)}
                names |= ct
                log(f"{d}: {len(ct)} names in certificates; checking web archive")
                rows = self.web_json(
                    f"https://web.archive.org/cdx/search/cdx?url={d}&matchType=domain&output=json&fl=original"
                    "&collapse=urlkey&filter=!mimetype:image/.*&limit=20000", f"web archive ({d})")
                for row in rows[1:]:
                    self.seed(row[0], "wayback")
            if not self.o.no_brute:
                rnd = "".join(random.choices(string.ascii_lowercase, k=16)) + "." + d
                wild = set(self.resolve(rnd)[0])
                if wild:
                    self.warn(f"{d} has wildcard DNS; guessed names that resolve to the wildcard address are ignored")
                cand = [f"{s}.{d}" for s in SUBDOMAINS if self.scope.allows(f"{s}.{d}")]
                res = self.pool(lambda h: (h, self.resolve(h)[0]), cand, 40)
                found = {h for h, ips in res if ips and not set(ips) <= wild}
                names |= found
                log(f"{d}: {len(found)} names from DNS guessing")
        return names

    def seed(self, line, source, method=None):
        line = line.strip()
        if not line or line.startswith("#"):
            return
        try:
            u = up.urlsplit(line if "://" in line else "https://" + line)
            host, port = (u.hostname or "").lower(), u.port
        except ValueError:
            return
        if u.scheme not in ("http", "https") or not host:
            return
        # Archived/seeded URLs: port 0 means "any service on this host".
        self.reference(host, port if port not in (None, 80, 443) else 0, u.path, u.query, source, method, source)

    def access_log(self, host, file):
        if not self.scope.allows(host):
            raise SystemExit(f"--access-log host {host!r} is not in scope")
        rx = re.compile(r'"?\b(GET|POST|PUT|PATCH|DELETE|HEAD)\s+(\S+)\s+HTTP/[\d.]+"?\s*(\d{3})?')
        seen, fields = {}, []
        with open(file, encoding="utf-8", errors="replace") as f:
            for line in f:
                if line.startswith("#Fields:"):          # IIS W3C format
                    fields = line.split()[1:]
                    continue
                if fields and not line.startswith("#"):
                    d = dict(zip(fields, line.split()))
                    m, p, s = d.get("cs-method"), d.get("cs-uri-stem"), d.get("sc-status")
                else:
                    x = rx.search(line)
                    m, p, s = x.groups() if x else (None, None, None)
                if not m or not p or s in ("400", "404", "410"):
                    continue
                q = up.urlsplit(p)
                seen.setdefault((m, tkey(q.path)), (q.path, q.query))
        for (m, _), (p, q) in seen.items():
            self.refs.append((host, 0, p, q, "access-log", "GET" if m == "HEAD" else m))
        log(f"{file}: {len(seen)} distinct endpoints for {host}")

    def resolve(self, host):
        if as_ip(host):
            return [host], None
        try:
            ips = sorted({a[4][0].split("%")[0] for a in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)},
                         key=lambda i: (as_ip(i).version, i))
        except (OSError, UnicodeError):
            return [], None
        cname = None
        try:
            c = socket.gethostbyname_ex(host)[0].lower().rstrip(".")
            cname = c if c != host else None
        except (OSError, UnicodeError):
            pass
        return [i for i in ips if not self.scope.ip_excluded(i)], cname

    # -- ports and probing
    def check_port(self, ipport):
        if self.stop.is_set():
            return ipport, False
        try:
            socket.create_connection(ipport, timeout=self.o.connect_timeout).close()
            return ipport, True
        except OSError:
            return ipport, False

    def probe(self, item):
        host, ip, port, cname = item
        order = (True, False) if port in TLS_FIRST else (False, True)
        fallback = None
        for tls in order:
            c = Client(host, ip, port, tls, self.o)
            try:
                r = c.request("GET", "/")
            except (OSError, http.client.HTTPException, ValueError):
                c.close()
                continue
            if not tls and r.status == 400 and order[0] is False:
                fallback = Service(self, c, r, cname)     # maybe HTTPS spoken to in HTTP
                continue
            return Service(self, c, r, cname)
        return fallback

    def add_hosts(self, names, extra_ports=None):
        """Resolve, port-scan and probe hosts. Returns new Service objects."""
        extra_ports = extra_ports or {}
        fresh = [h for h in sorted(names) if h not in self.hosts]
        for h, (ips, cname) in zip(fresh, self.pool(self.resolve, fresh, 40)):
            self.hosts[h] = {"ips": ips, "cname": cname, "open": []}
        want = set()
        for h in set(fresh) | set(extra_ports):
            for ip in self.hosts.get(h, {}).get("ips", []):
                for p in (set(self.o.ports) if h in fresh else set()) | extra_ports.get(h, set()):
                    if (ip, p) not in self.open_ports:
                        want.add((ip, p))
        if want:
            log(f"Checking {len(want)} ip:port pairs")
        for k, ok in self.pool(self.check_port, sorted(want), 150):
            self.open_ports[k] = ok
        todo = []
        for h in set(fresh) | set(extra_ports):
            info = self.hosts.get(h)
            if not info:
                continue
            for p in sorted(set(self.o.ports) | extra_ports.get(h, set())):
                ip = next((i for i in info["ips"] if self.open_ports.get((i, p))), None)
                if ip and (h, p) not in self.probed:
                    self.probed.add((h, p))
                    info["open"].append(p)
                    todo.append((h, ip, p, info["cname"]))
        new = []
        for item, s in zip(todo, self.pool(self.probe, todo, 30)):
            if s:
                self.services[(s.host, s.port)] = s
                new.append(s)
                log(f"Found {s.c.base} [{s.root.status}] {s.root.title[:60]}")
            else:
                self.nonhttp.add((item[0], item[1], item[2]))
        # A bare IP that serves the same site as a named host is not a second product.
        for s in new:
            if as_ip(s.host):
                for n in self.services.values():
                    if not as_ip(n.host) and (n.ip, n.port) == (s.ip, s.port) and s.same(s.fp(s.root, "/"), n.fp(n.root, "/")):
                        s.started, s.note = True, f"same site as {n.host}"
        return new

    def run(self, only=None):
        if only:
            names, ports = {h for h, _ in only}, {}
            for h, p in only:
                if p:
                    ports.setdefault(h, set()).add(p)
        else:
            names, ports = self.enumerate(), {}
            names |= set(self.scope.expand(self.o.max_ips))
        for rnd in range(5):
            if self.stop.is_set():
                break
            new = self.add_hosts(names, ports)
            self.dispatch()
            sans = {n.lstrip("*.") for s in new for n in s.c.sans}
            active = [s for s in self.services.values() if (s.queue or not s.started) and not s.blocked]
            if active:
                log(f"Round {rnd + 1}: mapping {len(active)} service(s)")
            self.pool(lambda s: s.run(), active, self.o.workers)
            sans |= {n.lstrip("*.") for s in new for n in s.c.sans}
            if only:
                self.dispatch()
                names, ports = set(), {}
                continue
            for n in sans:
                if HOST_RE.match(n) and not self.scope.allows(n):
                    self.mentions.setdefault(n, set()).add("certificate")
            names = {n for n in sans if HOST_RE.match(n) and self.scope.allows(n) and n not in self.hosts}
            ports = {}
            for host, port, *_ in self.refs:
                if host not in self.hosts:
                    names.add(host)
                if port and (host, port) not in self.probed:
                    ports.setdefault(host, set()).add(port)
            self.dispatch()
            if not names and not ports and not any(s.queue and not s.blocked and not s.capped for s in self.services.values()):
                break

    def dispatch(self):
        """Hand cross-host references to the services they point at."""
        keep = []
        with self.lock:
            refs, self.refs = self.refs, []
        for host, port, path, query, source, method in refs:
            hit = [s for (h, p), s in list(self.services.items()) if h == host and (p == port or not port)
                   and not s.note.startswith(("only redirects", "same site"))]
            for s in hit:
                s.add_local(path, query, source, method)
            if not hit and host not in self.hosts:
                keep.append((host, port, path, query, source, method))
            elif not hit and port and (host, port) not in self.probed:
                keep.append((host, port, path, query, source, method))
            elif not hit and not any(h == host and (p == port or not port) for h, p in self.services):
                self.lost(host, port, path, source, method)
        self.refs = keep

    def lost(self, host, port, path, source, method):
        """Known endpoint on an in-scope host we could not reach: report, never drop."""
        if source != "wayback" and len(self.unreached) < 5000:
            key = (host, port, method or "GET", tkey(clean_path(path)))
            self.unreached.setdefault(key, {
                "host": host, "port": port or None, "method": method or "GET",
                "path": template(clean_path(path)), "source": source})

    def result(self):
        for host, port, path, _, source, method in self.refs:
            self.lost(host, port, path, source, method)
        svcs = [s.result() for s in self.services.values()]
        silent = [{"host": h, "ips": i["ips"], "cname": i["cname"]} for h, i in sorted(self.hosts.items())
                  if i["ips"] and not i["open"] and not as_ip(h)]
        return {
            "tool": "Elrond", "version": VERSION, "run_id": self.o.run_id, "label": self.o.label,
            "started": self.o.started, "finished": now(), "interrupted": self.stop.is_set(),
            "scope": self.scope.entries, "ports": self.o.ports,
            "services": sorted(svcs, key=lambda s: (s["host"], s["port"])),
            "no_web_ports": silent,
            "unresolved": sorted(h for h, i in self.hosts.items() if not i["ips"]),
            "non_http_ports": [{"host": h, "ip": i, "port": p} for h, i, p in sorted(self.nonhttp)],
            "out_of_scope_hosts": [{"host": h, "seen_on": sorted(s)[:5]} for h, s in sorted(self.mentions.items())],
            "unreachable_endpoints": sorted(self.unreached.values(), key=lambda e: (e["host"], e["path"], e["method"])),
            "warnings": self.warnings,
        }


# ------------------------------------------------------------------- outputs
def cell(v):
    v = ", ".join(map(str, v)) if isinstance(v, (list, tuple)) else "" if v is None else str(v)
    return "'" + v if v[:1] in "=+-@\t\r" else v          # spreadsheet formula injection


COLS = ["url", "method", "state", "status", "kind", "sources", "params", "allow", "auth_declared", "type", "size", "title", "note"]


def write_outputs(res, out):
    os.makedirs(out, exist_ok=True)
    with open(os.path.join(out, "elrond.json"), "w", encoding="utf-8") as f:
        json.dump(res, f, indent=1)
    with open(os.path.join(out, "endpoints.csv"), "w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f)
        w.writerow(["host", "port"] + COLS)
        for s in res["services"]:
            for e in s["endpoints"]:
                w.writerow([cell(e["host"]), e["port"]] + [cell(e[c]) for c in COLS])
    here = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(here, "report_template.html"), encoding="utf-8") as f:
        page = f.read()
    data = json.dumps(res).replace("<", "\\u003c").replace("\u2028", "\\u2028").replace("\u2029", "\\u2029")
    with open(os.path.join(out, "report.html"), "w", encoding="utf-8") as f:
        f.write(page.replace("__ELROND_DATA__", data))


def summary(res, out):
    eps = [e for s in res["services"] for e in s["endpoints"]]
    n = {}
    for e in eps:
        n[e["state"]] = n.get(e["state"], 0) + 1
    print(f"\nElrond finished: {len(res['services'])} services, {len(eps)} endpoints")
    for k in ("open", "protected", "exists", "redirect", "error", "documented", "not requested", "waf-blocked", "unconfirmed", "not found"):
        if n.get(k):
            print(f"  {k:<14}{n[k]}")
    fs = [f for s in res["services"] for f in s["findings"]]
    order = {"high": 0, "medium": 1, "low": 2}
    if fs:
        print("\nReview first:")
        for f in sorted(fs, key=lambda f: order[f["severity"]])[:15]:
            print(f"  [{f['severity']}] {f['label']}: {f['url']}".encode("ascii", "replace").decode())
        if len(fs) > 15:
            print(f"  ... and {len(fs) - 15} more in the report")
    bl = [s for s in res["services"] if s["blocked"]]
    if bl:
        print("\nBLOCKED - results for these are incomplete:")
        for s in bl:
            print(f"  {s['url']}: {s['blocked']['reason']}")
        print("Allowlist the scanner's IP (elrond.py myip) in the WAF/firewall, then run:")
        print(f"  python3 elrond.py retry {os.path.join(out, 'elrond.json')}")
    if res["no_web_ports"]:
        print(f"\n{len(res['no_web_ports'])} host(s) resolve but had no open web port (down, or dropped by a firewall).")
    if res["unreachable_endpoints"]:
        print(f"\n{len(res['unreachable_endpoints'])} known endpoint(s) are on hosts or ports that could not be reached (listed in the report).")
    print(f"\nReport: {os.path.join(out, 'report.html')}")


def inventory(path):
    with open(path, encoding="utf-8") as f:
        d = json.load(f)
    inv = {}
    for s in d["services"]:
        for e in s["endpoints"]:
            if e["state"] in ("not found", "unconfirmed"):
                continue
            inv.setdefault((e["host"], e["method"], tkey(e["path"])), e)
    return d, inv


def cmd_compare(a):
    da, ia = inventory(a.first)
    db, ib = inventory(a.second)
    la, lb = da.get("label") or "first", db.get("label") or "second"
    if la == lb:
        la, lb = la + " (first)", lb + " (second)"
    rows = []
    for k in sorted(set(ia) | set(ib)):
        x, y = ia.get(k), ib.get(k)
        change = f"only in {la}" if not y else f"only in {lb}" if not x else "state changed" if x["state"] != y["state"] else None
        if change:
            rows.append([change, k[0], k[1], (y or x)["path"], x["state"] if x else "", y["state"] if y else ""])
    with open(a.out, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f)
        w.writerow(["change", "host", "method", "path", la, lb])
        w.writerows([[cell(c) for c in r] for r in rows])
    counts = {}
    for r in rows:
        counts[r[0]] = counts.get(r[0], 0) + 1
    print(f"{la}: {len(ia)} endpoints | {lb}: {len(ib)} endpoints")
    for k, v in counts.items():
        print(f"  {k}: {v}")
    for d, l in ((da, la), (db, lb)):
        if any(s["blocked"] for s in d["services"]):
            print(f"  Note: {l} was blocked on some hosts, so differences there may not be real.")
    print(f"Written to {a.out}")
    return 2 if a.fail_on_new and any(k not in ia for k in ib) else 0


# ----------------------------------------------------------------------- cli
def finish_opts(a):
    a.run_id = "".join(random.choices("0123456789abcdef", k=8))
    a.agent = f"Elrond/{VERSION} (authorised endpoint inventory; run {a.run_id})"
    a.started = now()
    a.connect_timeout = min(a.timeout, 4)
    if a.rate <= 0 or a.workers < 1 or a.max_requests < 1:
        raise SystemExit("--rate, --workers and --max-requests must be above zero")
    a.host_headers = {}
    for host, h in a.header or []:
        if ":" not in h:
            raise SystemExit("--header needs: HOST 'Name: value'")
        k, v = h.split(":", 1)
        a.host_headers.setdefault(host.lower(), {})[k.strip()] = v.strip()
    a.paths = [] if a.no_wordlist else list(PATHS)
    if a.wordlist:
        with open(a.wordlist, encoding="utf-8") as f:
            a.paths += ["/" + x.strip().lstrip("/") for x in f if x.strip() and not x.startswith("#")]
    os.makedirs(a.out, exist_ok=True)
    lf, lock = open(os.path.join(a.out, "requests.log"), "a", encoding="utf-8"), threading.Lock()

    def audit(method, url, status):
        with lock:
            lf.write(f"{now()} {a.run_id} {method} {url} {status}\n")
            lf.flush()
    a.audit = audit


def parse_ports(s):
    try:
        out = set()
        for part in str(s).split(","):
            lo, _, hi = part.strip().partition("-")
            out |= set(range(int(lo), int(hi or lo) + 1))
        if not out or min(out) < 1 or max(out) > 65535:
            raise ValueError
        return sorted(out)
    except ValueError:
        raise SystemExit(f"Bad port list: {s!r}")


def confirm(a, scope):
    print("Elrond will send GET/HEAD/OPTIONS requests to:", file=sys.stderr)
    for e in scope.entries:
        print("   " + e, file=sys.stderr)
    if a.yes:
        return
    if not sys.stdin.isatty():
        raise SystemExit("No terminal to confirm on. Add --yes if you are authorised to scan this scope.")
    if input("Are you authorised to scan all of these? Type yes: ").strip().lower() != "yes":
        raise SystemExit("Cancelled.")


def execute(engine, only=None):
    try:
        engine.run(only)
    except KeyboardInterrupt:
        engine.stop.set()
        log("Stopped; saving partial results")
    return engine.result()


def cmd_scan(a):
    entries = list(a.target)
    if a.scope:
        with open(a.scope, encoding="utf-8-sig") as f:
            entries += f.read().splitlines()
    entries += ["!" + x for x in a.exclude]
    scope = Scope(entries)
    a.ports = sorted(set(parse_ports(a.ports)) | scope.ports)
    confirm(a, scope)
    finish_opts(a)
    for h in a.host_headers:
        if not scope.allows(h):
            raise SystemExit(f"--header host {h!r} is not in scope")
    eng = Engine(scope, a)
    for host, file in a.access_log or []:
        eng.access_log(host.lower(), file)
    if a.seeds:
        with open(a.seeds, encoding="utf-8-sig") as f:
            for line in f:
                eng.seed(line, "seed")
    res = execute(eng)
    write_outputs(res, a.out)
    summary(res, a.out)
    return 3 if any(s["blocked"] for s in res["services"]) else 0


def cmd_retry(a):
    with open(a.previous, encoding="utf-8") as f:
        old = json.load(f)
    a.out = a.out or os.path.dirname(os.path.abspath(a.previous))
    a.label, a.ports = old.get("label"), old["ports"]
    scope = Scope(old["scope"])
    again = [s for s in old["services"] if s["blocked"] or s["waf_blocked_paths"] or s["incomplete"]]
    only = {(s["host"], s["port"]) for s in again} | {(h["host"], 0) for h in old["no_web_ports"]}
    if not only:
        print("Nothing was blocked or incomplete in that run.")
        return 0
    confirm(a, scope)
    finish_opts(a)
    eng = Engine(scope, a)
    hosts = {h for h, _ in only}
    for s in (s for s in old["services"] if s["host"] in hosts):   # everything already known about these hosts
        for e in s["endpoints"]:
            for src in e["sources"]:
                if src not in GUESS:
                    eng.refs.append((s["host"], s["port"], e["example"], "", src, e["method"]))
    res = execute(eng, only)
    got = {(s["host"], s["port"]) for s in res["services"]}
    kept = [s for s in old["services"] if (s["host"], s["port"]) not in got]
    res["services"] = sorted(kept + res["services"], key=lambda s: (s["host"], s["port"]))
    for k in ("unresolved", "warnings"):
        res[k] = old[k] + [x for x in res[k] if x not in old[k]]
    for k in ("non_http_ports", "out_of_scope_hosts"):
        res[k] = old[k] + [x for x in res[k] if x not in old[k]]
    write_outputs(res, a.out)
    summary(res, a.out)
    return 3 if any(s["blocked"] for s in res["services"]) else 0


def cmd_myip(a):
    try:
        with urllib.request.urlopen("https://api.ipify.org", timeout=10) as r:
            print("Public IP (allowlist this for an external scan):", ipaddress.ip_address(r.read(64).decode().strip()))
    except Exception as e:
        print(f"Could not find the public IP ({type(e).__name__})")
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("192.0.2.1", 9))
        print("Local IP (allowlist this for an internal scan): ", s.getsockname()[0])
    except OSError:
        pass
    finally:
        s.close()
    return 0


def main():
    p = argparse.ArgumentParser(prog="elrond", description="Find the web and API endpoints your organisation exposes.")
    p.add_argument("--version", action="version", version=VERSION)
    sub = p.add_subparsers(dest="cmd", required=True)
    tune = argparse.ArgumentParser(add_help=False)
    g = tune.add_argument_group("speed and limits")
    g.add_argument("--rate", type=float, default=10, help="max requests/second per service (default 10)")
    g.add_argument("--workers", type=int, default=10, help="services scanned at once (default 10)")
    g.add_argument("--timeout", type=float, default=10, help="seconds to wait for a response (default 10)")
    g.add_argument("--max-requests", type=int, default=2000, help="request limit per service (default 2000)")
    g.add_argument("--block-wait", type=float, default=15, help=argparse.SUPPRESS)
    g = tune.add_argument_group("coverage")
    g.add_argument("--header", nargs=2, action="append", metavar=("HOST", "'Name: value'"), help="send a header (e.g. a test token) to one host only")
    g.add_argument("--wordlist", help="file of extra paths to try")
    g.add_argument("--no-wordlist", action="store_true", help="do not guess common paths")
    g.add_argument("--max-ips", type=int, default=1024, help="largest number of IPs accepted (default 1024)")
    tune.add_argument("--yes", action="store_true", help="skip the authorisation question (for scheduled runs)")

    s = sub.add_parser("scan", parents=[tune], help="scan domains and IPs")
    s.add_argument("target", nargs="*", help="domain (subdomains included), IP or CIDR")
    s.add_argument("--scope", help="file with one target per line; start a line with ! to exclude")
    s.add_argument("--exclude", action="append", default=[], help="domain, IP or CIDR never to touch")
    s.add_argument("--ports", default=DEFAULT_PORTS, help="ports, e.g. 80,443,8000-8100")
    s.add_argument("--label", default="scan", help="name of this viewpoint, e.g. external or internal")
    s.add_argument("--out", default="elrond-results", help="output folder")
    s.add_argument("--seeds", help="file of known URLs or hostnames, one per line")
    s.add_argument("--access-log", nargs=2, action="append", metavar=("HOST", "FILE"), help="learn endpoints from an nginx/Apache/IIS log")
    s.add_argument("--offline", action="store_true", help="do not query crt.sh or the web archive")
    s.add_argument("--no-brute", action="store_true", help="do not guess subdomain names")
    s.set_defaults(fn=cmd_scan)

    r = sub.add_parser("retry", parents=[tune], help="rescan only the hosts that were blocked or incomplete")
    r.add_argument("previous", help="elrond.json from the earlier run")
    r.add_argument("--out", help="output folder (default: update the same one)")
    r.set_defaults(fn=cmd_retry)

    c = sub.add_parser("compare", help="compare two runs (external/internal, or last month/this month)")
    c.add_argument("first")
    c.add_argument("second")
    c.add_argument("--out", default="compare.csv")
    c.add_argument("--fail-on-new", action="store_true", help="exit with code 2 if the second run has new endpoints")
    c.set_defaults(fn=cmd_compare)

    m = sub.add_parser("myip", help="show the IP to allowlist in your WAF/firewall")
    m.set_defaults(fn=cmd_myip)
    a = p.parse_args()
    sys.exit(a.fn(a))


if __name__ == "__main__":
    main()
