#!/usr/bin/env python3
"""
Local test console for awgment-app-account v2.

Serves ui/index.html on http://localhost:3000 and proxies:
  /app/<path>        -> http://localhost:8081/<path>   (the app; same-origin, so no CORS needed)
  POST /local/token  -> Keycloak password / client-credentials grant (secrets stay server-side)
  GET  /local/status -> health of app, Keycloak, Mailpit
  POST /local/run/<seed|repro> -> runs ../seed-personas.sh or ../repro-findings.sh

Python stdlib only. Local development use only: it holds dev secrets and binds to 127.0.0.1.
"""
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
STACK = os.path.dirname(HERE)
APP = os.environ.get("APP_URL", "http://localhost:8081")
KC = os.environ.get("KC_URL", "http://localhost:8080")
MAILPIT = os.environ.get("MAILPIT_URL", "http://localhost:8025")
PORT = int(os.environ.get("UI_PORT", "3000"))

# Dev personas from the PR's realm blueprints (src/test/resources/keycloak/*.json)
PERSONAS = {
    "platform-admin": ("platform", "awgment-platform-cli", "platform-cli-dev-secret", "platform-admin", "PlatformAdminDev!"),
    "approver": ("acme", "awgment-web", "awgment-web-dev-secret", "acme-approver", "ApproverDev!"),
    "operator": ("acme", "awgment-web", "awgment-web-dev-secret", "acme-operator", "OperatorDev!"),
    "acl-admin": ("acme", "awgment-web", "awgment-web-dev-secret", "acme-acl-admin", "AclAdminDev!"),
    "user": ("acme", "awgment-web", "awgment-web-dev-secret", "acme-user", "MemberDev!"),
}
WEB_CLIENT = ("awgment-web", "awgment-web-dev-secret")
SERVICE = ("acme", "awgment-service-client", "awgment-service-dev-secret")
SCRIPTS = {"seed": "seed-personas.sh", "repro": "repro-findings.sh"}

# Snowflake IDs exceed JavaScript's 2^53 limit; quote any bare integer of 16+ digits so the browser keeps it exact.
BIG_INT = re.compile(r'(?<=[:\[,])(\s*)(-?\d{16,})(?=\s*[,}\]])')


def protect_big_ints(text):
    return BIG_INT.sub(r'\1"\2"', text)


def http(method, url, body=None, headers=None, timeout=30):
    req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, dict(resp.headers), resp.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read()
    except (urllib.error.URLError, TimeoutError, ConnectionError) as e:
        return 0, {}, json.dumps({"proxyError": str(e)}).encode()


def token_grant(realm, form):
    status, _, raw = http("POST", f"{KC}/realms/{realm}/protocol/openid-connect/token",
                          urllib.parse.urlencode(form).encode(),
                          {"Content-Type": "application/x-www-form-urlencoded"})
    try:
        data = json.loads(raw or b"{}")
    except ValueError:
        data = {"error": raw.decode(errors="replace")}
    return status, data


class Handler(BaseHTTPRequestHandler):
    server_version = "AwgmentLocalConsole/1.0"

    def log_message(self, fmt, *args):
        sys.stderr.write("[ui] " + (fmt % args) + "\n")

    # ---------- helpers ----------
    def send(self, status, body, ctype="application/json"):
        if isinstance(body, (dict, list)):
            body = json.dumps(body).encode()
        elif isinstance(body, str):
            body = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def read_body(self):
        length = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(length) if length else None

    # ---------- routing ----------
    def do_GET(self):
        if self.path in ("/", "/index.html"):
            with open(os.path.join(HERE, "index.html"), "rb") as f:
                return self.send(200, f.read(), "text/html; charset=utf-8")
        if self.path == "/local/status":
            return self.status()
        if self.path.startswith("/app/"):
            return self.proxy("GET")
        self.send(404, {"error": "not found"})

    def do_POST(self):
        if self.path == "/local/token":
            return self.token()
        if self.path.startswith("/local/run/"):
            return self.run_script(self.path.rsplit("/", 1)[-1])
        if self.path.startswith("/app/"):
            return self.proxy("POST")
        self.send(404, {"error": "not found"})

    def do_PUT(self):
        self.proxy("PUT") if self.path.startswith("/app/") else self.send(404, {})

    def do_PATCH(self):
        self.proxy("PATCH") if self.path.startswith("/app/") else self.send(404, {})

    def do_DELETE(self):
        self.proxy("DELETE") if self.path.startswith("/app/") else self.send(404, {})

    # ---------- endpoints ----------
    def proxy(self, method):
        target = APP + self.path[len("/app"):]
        headers = {}
        for h in ("Authorization", "Content-Type", "Accept"):
            if self.headers.get(h):
                headers[h] = self.headers[h]
        status, resp_headers, raw = http(method, target, self.read_body(), headers)
        ctype = resp_headers.get("Content-Type", "application/json")
        text = raw.decode("utf-8", errors="replace")
        if "json" in ctype:
            text = protect_big_ints(text)
        envelope = {
            "status": status,
            "contentType": ctype,
            "retryAfter": resp_headers.get("Retry-After"),
            "body": text,
        }
        self.send(200, envelope)

    def token(self):
        try:
            req = json.loads(self.read_body() or b"{}")
        except ValueError:
            return self.send(400, {"error": "invalid json"})
        persona = req.get("persona")
        if persona == "service":
            realm, cid, secret = SERVICE
            status, data = token_grant(realm, {"grant_type": "client_credentials", "client_id": cid, "client_secret": secret})
        elif persona in PERSONAS:
            realm, cid, secret, user, pw = PERSONAS[persona]
            status, data = token_grant(realm, {"grant_type": "password", "client_id": cid, "client_secret": secret,
                                               "username": user, "password": pw, "scope": "openid"})
        elif req.get("username"):
            realm = req.get("realm") or "acme"
            cid, secret = (PERSONAS["platform-admin"][1:3] if realm == "platform" else WEB_CLIENT)
            status, data = token_grant(realm, {"grant_type": "password", "client_id": cid, "client_secret": secret,
                                               "username": req["username"], "password": req.get("password", ""),
                                               "scope": "openid"})
        else:
            return self.send(400, {"error": "persona or username required"})
        if status != 200 or "access_token" not in data:
            return self.send(401, {"error": data.get("error_description") or data.get("error") or f"HTTP {status}"})
        self.send(200, {"access_token": data["access_token"], "expires_in": data.get("expires_in")})

    def status(self):
        def up(url):
            s, _, raw = http("GET", url, timeout=3)
            return s == 200
        self.send(200, {
            "app": up(APP + "/actuator/health/readiness"),
            "keycloak": up(KC + "/realms/acme/.well-known/openid-configuration"),
            "mailpit": up(MAILPIT + "/api/v1/info"),
            "links": {"keycloak": KC + "/admin/master/console/#/acme", "mailpit": MAILPIT,
                      "swagger": APP + "/swagger-ui.html"},
        })

    def run_script(self, name):
        script = SCRIPTS.get(name)
        if not script:
            return self.send(404, {"error": "unknown script"})
        try:
            out = subprocess.run(["bash", os.path.join(STACK, script)], cwd=STACK,
                                 capture_output=True, text=True, timeout=300)
            self.send(200, {"exitCode": out.returncode, "output": out.stdout + out.stderr})
        except subprocess.TimeoutExpired:
            self.send(504, {"exitCode": -1, "output": "timed out after 300s"})


if __name__ == "__main__":
    srv = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    print(f"Awgment local console: http://localhost:{PORT}  (app={APP}, keycloak={KC})", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
