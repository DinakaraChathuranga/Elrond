"""Runs Elrond against a mock product on 127.0.0.1.  python3 test_elrond.py"""
import csv
import json
import os
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
SPEC = {"openapi": "3.0.0", "servers": [{"url": "http://localhost:1/api/v2"}], "paths": {
    "/orders": {"get": {}, "post": {"security": [{"b": []}]}},
    "/orders/{orderId}": {"get": {}, "delete": {}},
    "/public": {"get": {"security": [], "parameters": [{"name": "lang", "in": "query"}]}}}}
PAGES = {
    "/": ("text/html", '<title>Shop</title><a href="/about">a</a><a href="/logout">x</a><a href="/item/1">1</a>'
          '<a href="/item/2">2</a><a href="https://evil.example/x">e</a><script src="/app.js"></script>'
          '<form action="/contact" method="post"></form><a href="/legacy/Stock.asmx">s</a>'),
    "/about": ("text/html", "<title>About</title><p>about</p>"),
    "/item/1": ("text/html", "<title>Item</title>one"), "/item/2": ("text/html", "<title>Item</title>two two"),
    "/app.js": ("application/javascript", 'const c=axios.create({baseURL:"/api/v2"});c.get("/profile");'
                'c.post("/cart/add");fetch(`/api/v2/users/${user.id}`);fetch("/hidden/export?type=csv")'
                '\n//# sourceMappingURL=app.js.map'),
    "/app.js.map": ("application/json", json.dumps({"mappings": "", "sourcesContent": ['http.get("/api/v2/from-map")']})),
    "/api/v2/from-map": ("application/json", '{"map":1}'),
    "/api/v2/profile": ("application/json", '{"name":"x"}'),
    "/hidden/export": ("text/csv", "a,b"),
    "/robots.txt": ("text/plain", "User-agent: *\nDisallow: /secret-area/\n"),
    "/secret-area/": ("text/html", "<title>Secret</title>s"),
    "/sitemap.xml": ("application/xml", "<urlset><url><loc>/from-sitemap</loc></url></urlset>"),
    "/from-sitemap": ("text/html", "<title>Map</title>m"),
    "/v3/api-docs": ("application/json", json.dumps(SPEC)),
    "/api/v2/public": ("application/json", '{"ok":true}'),
    "/api/v1/public": ("application/json", '{"ok":"old"}'),
    "/legacy/Stock.asmx": ("text/html", "<title>Stock Web Service</title>"),
    "/legacy/Stock.asmx?wsdl": ("text/xml", '<wsdl:definitions><wsdl:operation name="GetStock"/></wsdl:definitions>'),
    "/.env": ("text/plain", "DB_PASSWORD=supersecretvalue\n"),
    "/graphql": ("application/json", '{"errors":[{"message":"no query"}]}'),
}


class App(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True

    def reply(self, status, ctype, body, **h):
        b = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        for k, v in h.items():
            self.send_header(k.replace("_", "-"), v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(b)

    def any(self):
        s = self.server
        s.calls.append((self.command, self.path))
        s.agents.add(self.headers["User-Agent"])
        if s.waf and len(s.calls) > 25:
            return self.reply(403, "text/html", "The requested URL was rejected. Please consult with your administrator.")
        if self.command == "OPTIONS":
            return self.reply(204, "text/plain", "", Allow="GET, POST")
        if self.path == "/api/v2/orders":
            return self.reply(401, "application/json", '{"error":"login"}')
        if s.mode == "spa" and self.path not in ("/app.js", "/api/v2/profile"):
            return self.reply(200, "text/html", '<html><title>SPA</title><script src="/app.js"></script></html>')
        if self.path.startswith("/graphql?"):
            body = '{"data":{"__schema":{"queryType":{"fields":[{"name":"users"}]},"mutationType":null}}}' if "schema" in self.path else '{"data":{"__typename":"Query"}}'
            return self.reply(200, "application/json", body)
        page = PAGES.get(self.path)
        return self.reply(200, *page) if page else self.reply(404, "text/html", "nope")
    do_GET = do_HEAD = do_OPTIONS = do_POST = do_PUT = do_DELETE = any

    def log_message(self, *a):
        pass


def serve(mode="site", waf=False):
    s = ThreadingHTTPServer(("127.0.0.1", 0), App)
    s.calls, s.agents, s.mode, s.waf = [], set(), mode, waf
    s.daemon_threads = True
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return s


def elrond(*a):
    return subprocess.run([sys.executable, os.path.join(HERE, "elrond.py"), *a], capture_output=True, text=True, timeout=120)


def scan(s, out, *extra, targets=()):
    p = elrond("scan", "127.0.0.1", *targets, "--ports", str(s.server_port), "--out", out, "--offline", "--yes",
               "--rate", "2000", "--block-wait", "0.1", *extra)
    if p.returncode not in (0, 3):
        raise AssertionError(p.stdout + p.stderr)
    with open(os.path.join(out, "elrond.json")) as f:
        return p, json.load(f)


def table(res):
    return {(e["method"], e["path"]): e for s in res["services"] for e in s["endpoints"]}


class T(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()

    def test_finds_everything_safely(self):
        s = serve()
        p, res = scan(s, self.d)
        t = table(res)
        for path in ("/", "/about", "/item/{id}", "/secret-area/", "/from-sitemap", "/hidden/export",
                     "/api/v2/profile", "/api/v2/from-map", "/api/v2/public", "/api/v1/public", "/v3/api-docs", "/.env"):
            self.assertEqual(t[("GET", path)]["state"], "open", path)
        self.assertEqual(t[("GET", "/api/v2/orders")]["state"], "protected")
        self.assertEqual(t[("POST", "/api/v2/orders")]["state"], "documented")
        self.assertEqual(t[("POST", "/api/v2/orders")]["auth_declared"], True)
        self.assertIn(("DELETE", "/api/v2/orders/{orderId}"), t)
        self.assertIn(("POST", "/api/v2/cart/add"), t)
        self.assertIn(("GET", "/api/v2/users/{id}"), t)
        self.assertEqual(t[("GET", "/hidden/export")]["params"], ["type"])
        self.assertEqual(t[("GET", "/logout")]["state"], "not requested")
        self.assertIn("GetStock", t[("POST", "/legacy/Stock.asmx")]["note"])
        self.assertIn("users", t[("GET", "/graphql")]["note"])
        labels = {f["label"] for f in res["services"][0]["findings"]}
        self.assertIn("Environment file is downloadable", labels)
        self.assertIn("API returns data without authentication", labels)
        self.assertTrue(any("Older API version" in x for x in labels))
        # safety
        self.assertLessEqual({m for m, _ in s.calls}, {"GET", "HEAD", "OPTIONS"})
        self.assertNotIn("/logout", {u for _, u in s.calls})
        self.assertTrue(all(a.startswith("Elrond/") for a in s.agents))
        self.assertIn("evil.example", {h["host"] for h in res["out_of_scope_hosts"]})
        for f in os.listdir(self.d):
            with open(os.path.join(self.d, f), encoding="utf-8-sig") as fh:
                self.assertNotIn("supersecretvalue", fh.read())

    def test_single_page_app_gives_no_false_hits(self):
        _, res = scan(serve("spa"), self.d)
        ok = {k for k, e in table(res).items() if e["state"] in ("open", "protected", "exists")}
        self.assertEqual(ok, {("GET", "/"), ("GET", "/api/v2/profile")})

    def test_waf_block_then_retry(self):
        s = serve(waf=True)
        p, res = scan(s, self.d)
        self.assertEqual(p.returncode, 3)
        self.assertIn("F5", res["services"][0]["blocked"]["reason"])
        self.assertLess(len(s.calls), 40)          # stops, does not hammer
        s.waf = False
        p = elrond("retry", os.path.join(self.d, "elrond.json"), "--yes", "--rate", "2000", "--block-wait", "0.1")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        with open(os.path.join(self.d, "elrond.json")) as f:
            res = json.load(f)
        self.assertIsNone(res["services"][0]["blocked"])
        self.assertEqual(table(res)[("GET", "/api/v2/public")]["state"], "open")

    def test_https_and_certificate_names(self):
        crt, key = self.d + "/c.pem", self.d + "/k.pem"
        try:
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key, "-out", crt, "-days", "2",
                            "-subj", "/CN=x", "-addext", "subjectAltName=DNS:localhost,DNS:other.example,IP:127.0.0.1"],
                           check=True, capture_output=True)
        except (OSError, subprocess.CalledProcessError):
            self.skipTest("openssl not available")
        s = serve()
        c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        c.load_cert_chain(crt, key)
        s.socket = c.wrap_socket(s.socket, server_side=True)
        _, res = scan(s, self.d + "/o", "--no-brute", targets=["localhost"])
        by = {x["host"]: x for x in res["services"]}
        self.assertTrue(by["localhost"]["tls"])
        self.assertEqual(by["127.0.0.1"]["note"], "same site as localhost")
        self.assertEqual(table(res)[("GET", "/api/v2/public")]["state"], "open")
        self.assertIn(("POST", 1, "/api/v2/orders"), {(e["method"], e["port"], e["path"]) for e in res["unreachable_endpoints"]})
        self.assertIn("other.example", {h["host"] for h in res["out_of_scope_hosts"]})

    def test_logs_and_seeds(self):
        s = serve()
        lg, sd = os.path.join(self.d, "a.log"), os.path.join(self.d, "s.txt")
        with open(lg, "w") as f:
            f.write('1.1.1.1 - - [x] "POST /batch/upload?k=1 HTTP/1.1" 200 5\n1.1.1.1 - - [x] "GET /scan.php HTTP/1.1" 404 5\n')
        with open(sd, "w") as f:
            f.write(f"http://127.0.0.1:{s.server_port}/only-seeded\n")
        PAGES["/only-seeded"] = ("text/html", "<title>Seed</title>")
        _, res = scan(s, self.d + "/o", "--access-log", "127.0.0.1", lg, "--seeds", sd)
        t = table(res)
        self.assertIn(("POST", "/batch/upload"), t)
        self.assertNotIn(("GET", "/scan.php"), t)
        self.assertEqual(t[("GET", "/only-seeded")]["state"], "open")

    def test_compare(self):
        a, b = self.d + "/a", self.d + "/b"
        s = serve()
        scan(s, a, "--label", "external")
        PAGES["/api/v2/brand-new"] = ("application/json", '{"n":1}')
        PAGES["/about"] = ("text/html", '<title>About</title><a href="/api/v2/brand-new">n</a>')
        scan(s, b, "--label", "internal")
        out = self.d + "/c.csv"
        p = elrond("compare", a + "/elrond.json", b + "/elrond.json", "--out", out, "--fail-on-new")
        self.assertEqual(p.returncode, 2, p.stdout + p.stderr)
        with open(out, encoding="utf-8-sig") as f:
            self.assertIn(("only in internal", "/api/v2/brand-new"), {(r["change"], r["path"]) for r in csv.DictReader(f)})

    def test_scope(self):
        sys.path.insert(0, HERE)
        import elrond as E
        sc = E.Scope(["example.com", "10.0.0.0/30", "!hr.example.com", "!10.0.0.2"])
        self.assertTrue(sc.allows("a.example.com"))
        for bad in ("example.com.evil.net", "notexample.com", "x.hr.example.com", "10.0.0.2", "10.0.0.9"):
            self.assertFalse(sc.allows(bad), bad)
        self.assertEqual(sc.expand(10), ["10.0.0.1"])
        for bad in ("com.lk", "com"):
            with self.assertRaises(SystemExit):
                E.Scope([bad])
        y = "openapi: 3.0.0\npaths:\n  /a:\n    get:\n      x: 1\n    post:\n      x: 1\n  /b/{id}:\n    get: {}\n"
        self.assertEqual({k: set(v) for k, v in E.yaml_paths(y)["paths"].items()}, {"/a": {"get", "post"}, "/b/{id}": {"get"}})


if __name__ == "__main__":
    unittest.main()
