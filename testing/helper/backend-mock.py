#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
"""A stand-in for a backend service that `shirudo backend` calls.

Usage: backend-mock.py <port-file> <log-file> <cert.pem> <key.pem>

Listens on an ephemeral port of 127.0.0.1, written to <port-file>, and
speaks HTTPS until it is killed. Every request is appended to <log-file>
as one JSON line with its method, its path with the query string, its
Authorization header and its body. The answer follows from the path:

  /healthz        status 200 and the text ok
  /v1/session     under a token that is a JWT, the session of its
                  claims, unchecked: status 401 for the audience
                  "refused", another tenant's for the audience "another"
  .../missing     status 404 and two lines of text
  .../in-use      status 409 and a line of text
  .../binary      status 200 and a body with a control character
  .../large       status 200 and a body past 2 MiB
  anything else   status 200 and a JSON document that repeats the
                  method, the path and the body

A call other than /healthz without a bearer token is status 401.
"""

import base64
import http.server
import json
import pathlib
import ssl
import sys

port_file, log_file, cert, key = sys.argv[1:5]


def claims_of(header):
    """The claims of the JWT in an Authorization header, unchecked."""
    try:
        part = header.split()[1].split(".")[1]
        return json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
    except (IndexError, ValueError):
        return None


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

    def answer(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode()
        token = self.headers.get("Authorization")
        with open(log_file, "a") as log:
            log.write(json.dumps({"method": self.command, "path": self.path,
                                  "authorization": token, "body": body},
                                 sort_keys=True) + "\n")
        name = self.path.split("?")[0].rsplit("/", 1)[-1]
        if self.path == "/healthz":
            self.reply(200, b"ok\n")
        elif not (token or "").startswith("Bearer "):
            self.reply(401, b"no token\n")
        elif self.path == "/v1/session" and claims_of(token):
            claims = claims_of(token)
            if claims["aud"] == "refused":
                self.reply(401, b"unauthorized\n")
                return
            session = {"schema": "shirudo.session/1",
                       "tenant": claims["tenant"], "operator": claims["sub"],
                       "audience": claims["aud"], "expires": claims["exp"]}
            if claims["aud"] == "another":
                session["tenant"] = "another"
            self.reply(200, json.dumps(session).encode(), "application/json")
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
context.load_cert_chain(cert, key)
server.socket = context.wrap_socket(server.socket, server_side=True)
pathlib.Path(port_file).write_text(f"{server.server_address[1]}\n")
server.serve_forever()
