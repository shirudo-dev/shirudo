#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
"""A stand-in for a backend service that `shirudo backend` calls.

Usage: backend-mock.py <port-file> <log-file> <cert.pem> <key.pem>

Listens on an ephemeral port of 127.0.0.1, written to <port-file>, and
speaks HTTPS until it is killed. Every request is appended to <log-file>
as one JSON line with its method, its path with the query string, its
Authorization header, its Shirudo-Tenant header and its body. The
answer follows from the path:

  /healthz        status 200 and the text ok
  /v1/session     under a token that is a JWT, the session of its
                  claims, unchecked: status 401 for the audience
                  "refused", another tenant's for the audience
                  "another". A token without a tenant gets the tenant
                  the Shirudo-Tenant header names among those of its
                  account, or its only one, and status 403 as the
                  services give it otherwise
  POST /v1/login  the tenants of the token's account: none for a token
                  with a tenant, github-1001 and status 201 for the
                  subject sub-new, acme and umbrella for sub-two
  .../missing     status 404 and two lines of text
  .../in-use      status 409 and a line of text
  .../binary      status 200 and a body with a control character
  .../large       status 200 and a body past 2 MiB
  POST /v1/tenant-tokens
                  status 201 and a tenant token with its digest; with
                  the file tenant-mode beside <log-file>, status 409
                  for its content "full", a document without a
                  token for "empty" and one without either for
                  "bare"
  GET /v1/certificate
                  the certificate of a tenant as the upatch service
                  answers it; with the file tenant-mode beside
                  <log-file>, another certificate's digest for
                  "digest", no certificate for "empty" and one that is
                  not base64 for "text"
  anything else   status 200 and a JSON document that repeats the
                  method, the path and the body

A call other than /healthz without a bearer token is status 401.

Under /idp it also stands in for an OpenID Connect provider with the
device authorization grant of RFC 8628, whose issuer is the service's
URL and /idp, and which takes no token:

  /idp/.well-known/openid-configuration
                  the configuration, with both endpoints
  /idp/device     a device code for the client of the form's client_id,
                  to be polled every second: status 400 for "unknown"
  /idp/token      for a device code, authorization_pending once and
                  then tokens, or access_denied for the client
                  "denied"; for the refresh token the device code got,
                  tokens with the next refresh token, once, and
                  invalid_grant for any other; with the file idp-mode
                  beside <log-file> and its content "refused", the
                  refreshed access token has the audience refused,
                  which /v1/session answers with status 401

Its access token is a JWT nobody signed, of the tenant acme, the
subject alice@example.com and the audience shirudo, that lasts an hour,
or 30 seconds when the client is "short" and no refresh got it. For the
clients "new" and "two" it names no tenant and the subject sub-new or
sub-two, as a provider's token does that names an account alone.
"""

import base64
import hashlib
import http.server
import json
import pathlib
import ssl
import sys
import time
import urllib.parse

port_file, log_file, cert, key = sys.argv[1:5]

# The certificate the stand-in answers: no test reads it as one.
CERTIFICATE = b"\x30\x82\x01\x0a the certificate of acme \x00\xff"

# The tenant token the stand-in makes, every time.
TENANT_TOKEN = "dGVuYW50LXRva2VuLW9mLXQxMDE0LWZvci1hY21lLW5vZGVz"


def claims_of(header):
    """The claims of the JWT in an Authorization header, unchecked."""
    try:
        part = header.split()[1].split(".")[1]
        return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
    except (IndexError, ValueError):
        return None


def encoded(document):
    text = json.dumps(document, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(text).rstrip(b"=").decode()


def idp_mode():
    """The content of the file idp-mode beside the log, or nothing."""
    mode = pathlib.Path(log_file).with_name("idp-mode")
    return mode.read_text().strip() if mode.exists() else ""


def provider_tokens(client, refresh, seconds, refused=False):
    """What the token endpoint answers a grant it takes with."""
    claims = {"iss": "idp", "aud": "refused" if refused else "shirudo",
              "sub": "alice@example.com",
              "tenant": "acme", "client": client,
              "iat": int(time.time()), "exp": int(time.time()) + seconds}
    if client in ("new", "two"):
        del claims["tenant"]
        claims["sub"] = "sub-" + client
    access = ".".join([encoded({"alg": "none"}), encoded(claims), "c2ln"])
    refreshes[refresh] = client
    return {"access_token": access, "token_type": "Bearer",
            "expires_in": seconds, "refresh_token": refresh}


# The polls each device code has seen, and the client of each refresh
# token still good.
polls = {}
refreshes = {}

# The tenants of each account whose token names none.
TENANTS = {"sub-new": ["github-1001"], "sub-two": ["acme", "umbrella"]}


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def reply(self, status, body, kind="text/plain"):
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def document(self, status, document):
        self.reply(status, json.dumps(document).encode(), "application/json")

    def provide(self, body):
        """Answer as the identity provider."""
        issuer = f"https://127.0.0.1:{self.server.server_address[1]}/idp"
        form = dict(urllib.parse.parse_qsl(body))
        client = form.get("client_id", "")
        if self.path == "/idp/.well-known/openid-configuration":
            self.document(200, {
                "issuer": issuer,
                "device_authorization_endpoint": issuer + "/device",
                "token_endpoint": issuer + "/token",
                "grant_types_supported": ["refresh_token", {"more": [1]}],
                "jwks_uri": issuer + "/keys"})
        elif self.path == "/idp/device" and client != "unknown":
            self.document(200, {
                "device_code": "device-" + client, "user_code": "WDJB-MJHT",
                "verification_uri": issuer + "/activate",
                "verification_uri_complete":
                    issuer + "/activate?user_code=WDJB-MJHT",
                "expires_in": 600, "interval": 1})
        elif self.path == "/idp/device":
            self.document(400, {"error": "invalid_client"})
        elif self.path != "/idp/token":
            self.reply(404, b"not found\n")
        elif form.get("grant_type") == "refresh_token":
            client = refreshes.pop(form.get("refresh_token"), None)
            if client is None:
                self.document(400, {"error": "invalid_grant"})
            else:
                self.document(200, provider_tokens(
                    client, form["refresh_token"] + "+", 3600,
                    idp_mode() == "refused"))
        elif client == "denied":
            self.document(400, {"error": "access_denied"})
        elif polls.setdefault(form.get("device_code"), 0) == 0:
            polls[form.get("device_code")] = 1
            self.document(400, {"error": "authorization_pending"})
        else:
            del polls[form.get("device_code")]
            self.document(200, provider_tokens(
                client, "refresh-" + client,
                30 if client == "short" else 3600))

    def mint(self):
        """Answer as the tree service does a call for a tenant token."""
        mode = pathlib.Path(log_file).with_name("tenant-mode")
        mode = mode.read_text().strip() if mode.exists() else ""
        made = {"schema": "shirudo.tree.tenant-token/1",
                "token_sha256": hashlib.sha256(TENANT_TOKEN.encode()).hexdigest(),
                "source": "operator", "put_by": "alice",
                "token": TENANT_TOKEN}
        if mode == "full":
            self.reply(409, b"too many tokens\n")
            return
        if mode in ("empty", "bare"):
            del made["token"]
        if mode == "bare":
            del made["token_sha256"]
        self.document(201, made)

    def tenant_of(self, claims):
        """The tenant a call acts in, or None once it is refused."""
        chosen = self.headers.get("Shirudo-Tenant")
        if "tenant" in claims:
            return claims["tenant"]
        tenants = TENANTS.get(claims["sub"], [])
        if chosen in tenants or (not chosen and len(tenants) == 1):
            return chosen or tenants[0]
        if not tenants:
            self.reply(403, b"no tenant: log in first\n")
        elif chosen:
            self.reply(403, b"not a member of the tenant\n")
        else:
            self.reply(403, b"several tenants: name one\n")
        return None

    def login(self, claims):
        """Answer as the tree service does a login."""
        tenants = [] if "tenant" in claims else TENANTS.get(claims["sub"], [])
        made = claims["sub"] == "sub-new"
        self.document(201 if made else 200,
                      {"schema": "shirudo.tree.login/1",
                       "operator": claims["sub"],
                       "tenants": [{"tenant": tenant, "role": "owner"}
                                   for tenant in tenants]})

    def certificate(self):
        """Answer as the upatch service does a call for the certificate."""
        mode = pathlib.Path(log_file).with_name("tenant-mode")
        mode = mode.read_text().strip() if mode.exists() else ""
        held = {"schema": "shirudo.upatch.certificate/1",
                "cert_der": base64.b64encode(CERTIFICATE).decode(),
                "cert_sha256": hashlib.sha256(CERTIFICATE).hexdigest()}
        if mode == "digest":
            held["cert_sha256"] = hashlib.sha256(b"another").hexdigest()
        if mode == "empty":
            held["cert_der"] = ""
        if mode == "text":
            held["cert_der"] = "not base64!"
        self.document(200, held)

    def answer(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode()
        token = self.headers.get("Authorization")
        with open(log_file, "a") as log:
            log.write(json.dumps({"method": self.command, "path": self.path,
                                  "authorization": token, "body": body,
                                  "tenant": self.headers.get("Shirudo-Tenant")},
                                 sort_keys=True) + "\n")
        name = self.path.split("?")[0].rsplit("/", 1)[-1]
        # As a proxy in front of a service does: a body of no bytes
        # still has a length.
        if (self.command in ("POST", "PUT")
                and self.headers.get("Content-Length") is None):
            self.reply(411, b"length required\n")
        elif self.path.startswith("/idp/"):
            self.provide(body)
        elif self.path == "/healthz":
            self.reply(200, b"ok\n")
        elif not (token or "").startswith("Bearer "):
            self.reply(401, b"no token\n")
        elif (self.command == "POST" and self.path == "/v1/login"
              and claims_of(token)):
            self.login(claims_of(token))
        elif self.path == "/v1/session" and claims_of(token):
            claims = claims_of(token)
            if claims["aud"] == "refused":
                self.reply(401, b"unauthorized\n")
                return
            tenant = self.tenant_of(claims)
            if tenant is None:
                return
            session = {"schema": "shirudo.session/1",
                       "tenant": tenant, "operator": claims["sub"],
                       "audience": claims["aud"], "expires": claims["exp"]}
            if claims["aud"] == "another":
                session["tenant"] = "another"
            self.reply(200, json.dumps(session).encode(), "application/json")
        elif self.command == "POST" and self.path == "/v1/tenant-tokens":
            self.mint()
        elif self.command == "GET" and self.path == "/v1/certificate":
            self.certificate()
        elif name == "missing":
            self.reply(404, b"the tenant has no such record\nsecond line\n")
        elif name == "in-use":
            self.reply(409, b"the record is in use\n")
        elif name == "binary":
            self.reply(200, b"{\"a\":\"\x1b[2J\"}\n")
        elif name == "large":
            self.reply(200, b"x" * (2 * 1024 * 1024 + 1))
        else:
            document = {"method": self.command, "path": self.path,
                        "body": json.loads(body) if body else None}
            self.reply(200, json.dumps(document, sort_keys=True,
                                       separators=(",", ":")).encode(),
                       "application/json")

    do_GET = do_PUT = do_POST = do_DELETE = answer


server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
# shirudo speaks TLS 1.3 alone, as the services it stands in for do.
context.minimum_version = ssl.TLSVersion.TLSv1_3
context.load_cert_chain(cert, key)
server.socket = context.wrap_socket(server.socket, server_side=True)
pathlib.Path(port_file).write_text(f"{server.server_address[1]}\n")
server.serve_forever()
