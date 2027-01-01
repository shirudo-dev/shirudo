#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Authors of shirudo
"""Services that know a node by its node token, for the tests.

usage: node-mock.py <port> <port-file> <log-dir> <tenant-token-file>
                    <node-id> <tree-id> <endpoint> <reference>
                    <cert.pem> <key.pem>

One process speaks for three services over HTTPS on 127.0.0.1:<port>:
the enrollment service of the token provider (/v1/node/enroll, renew and
answer), a tree service (/v1/tree) that assigns the tree <tree-id> at
<reference> of the repository <endpoint>, and a collector (/v1/logs).
The last two answer a request only with a token the first one issued
that has not expired, and 401 without. It writes <port-file> once bound
and serves until killed.

A signature is verified with the openssl command, not with shirudo, over
the message Documentation/reference/formats/node-token.rst gives, and the
one of a keepalive over the message of keepalive.rst.

The test changes what it does through files in <log-dir>/control, read
for each request:

  life         the seconds a token lives, 600 without the file
  unavailable  answer every request for a token with status 503
  broken       answer every request for a token with the status in the file
               and a page that is no message, as a proxy does
  blocked      refuse every key as blocked
  revoke       refuse the tokens issued so far, then remove the file
  forget       forget the enrolled keys, then remove the file
  page         answer a refused token with a page of as many bytes as the
               file says, as a proxy does

In <log-dir> it keeps the nth request as <n>-request, the bearer token
it came with as <n>-bearer, and a line per request in log. A keepalive a
node key signed gets a line before that one, with its place and whether
the signature is the one of an enrolled key:

  keepalive: boot=<boot> seq=<seq> verified|refused
"""

import base64
import binascii
import hashlib
import http.server
import json
import os
import pathlib
import secrets
import ssl
import subprocess
import sys
import tempfile
import time


NONCE_TAGS = {"enroll": b"shirudo-node-enroll/1\0",
              "renew": b"shirudo-node-renew/1\0"}
KEEPALIVE_TAG = b"shirudo-node-keepalive/1\0"
# A keepalive is the largest request.
BODY_MAX = 64 * 1024
LIFE = 600

if len(sys.argv) != 11:
    sys.exit(__doc__.split("\n\n")[1])
(port, port_file, log_dir, tenant_file, node_id, tree_id, endpoint, reference,
 cert, key) = sys.argv[1:]
log = pathlib.Path(log_dir)
control = log / "control"
control.mkdir(exist_ok=True)
tenant_token = pathlib.Path(tenant_file).read_text().strip()
# The public key of each enrolled key ID, and when each token expires.
keys = {}
tokens = {}
# The purpose, the public key and the nonce of each session handed out.
sessions = {}
requests = 0


def note(line):
    with open(log / "log", "a") as f:
        f.write(line + "\n")


def once(name):
    try:
        (control / name).unlink()
    except FileNotFoundError:
        return False
    return True


def life():
    try:
        return int((control / "life").read_text())
    except FileNotFoundError:
        return LIFE


def refused(status, reason):
    return status, {"schema": "shirudo.node.result/1", "status": "refused",
                    "reason": reason}


def challenge(purpose, public):
    nonce = secrets.token_bytes(32)
    session = secrets.token_urlsafe(48)
    sessions[session] = (purpose, public, nonce)
    return 200, {"schema": "shirudo.node.challenge/1", "nonce": nonce.hex(),
                 "session": session}


def enroll(doc):
    if set(doc) != {"schema", "public_key", "tenant_token"}:
        return 400, b"malformed request"
    if (control / "blocked").exists():
        return refused(403, "blocked")
    if doc["tenant_token"] != tenant_token:
        return refused(403, "policy")
    return challenge("enroll", base64.b64decode(doc["public_key"],
                                                validate=True))


def renew(doc):
    if set(doc) != {"schema", "node_key"}:
        return 400, b"malformed request"
    if (control / "blocked").exists():
        return refused(403, "blocked")
    if doc["node_key"] not in keys:
        return refused(403, "unknown")
    return challenge("renew", keys[doc["node_key"]])


def verifies(purpose, public, nonce, signature):
    return signed(public, NONCE_TAGS[purpose] +
                  hashlib.sha256(public).digest() + nonce, signature)


def signed(public, message, signature):
    with tempfile.TemporaryDirectory() as directory:
        work = pathlib.Path(directory)
        (work / "key").write_bytes(public)
        (work / "message").write_bytes(message)
        (work / "signature").write_bytes(signature)
        return subprocess.run(
            ["openssl", "pkeyutl", "-verify", "-rawin", "-pubin",
             "-keyform", "DER", "-inkey", work / "key",
             "-in", work / "message", "-sigfile", work / "signature"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            check=False).returncode == 0


def answer(doc):
    if set(doc) != {"schema", "session", "signature"}:
        return 400, b"malformed request"
    held = sessions.pop(doc["session"], None)
    if held is None:
        return refused(410, "expired")
    purpose, public, nonce = held
    if not verifies(purpose, public, nonce,
                    base64.b64decode(doc["signature"], validate=True)):
        return refused(403, "verify")
    keys[hashlib.sha256(public).hexdigest()] = public
    # As long as a signed token of a backend, and past a tenant token.
    token = secrets.token_urlsafe(600)
    lives = life()
    tokens[token] = time.monotonic() + lives
    return 200, {"schema": "shirudo.node.result/1", "status": "issued",
                 "token": token, "expires_in": lives, "node_id": node_id}


ENROLLMENT = {"/v1/node/enroll": ("shirudo.node.enroll/1", enroll),
              "/v1/node/renew": ("shirudo.node.renew/1", renew),
              "/v1/node/answer": ("shirudo.node.answer/1", answer)}


def enrollment(path, raw):
    schema, handler = ENROLLMENT[path]
    if (control / "unavailable").exists():
        return 503, b"try again later"
    if (control / "broken").exists():
        return int((control / "broken").read_text()), b"<html></html>"
    try:
        doc = json.loads(raw)
        if (not isinstance(doc, dict) or doc.get("schema") != schema or
                not all(isinstance(value, str) for value in doc.values())):
            return 400, b"malformed request"
        return handler(doc)
    except (ValueError, binascii.Error):
        return 400, b"malformed request"


def authorized(bearer):
    if once("revoke"):
        tokens.clear()
    return tokens.get(bearer, 0) > time.monotonic()


def unauthorized():
    try:
        return b"x" * int((control / "page").read_text())
    except FileNotFoundError:
        return b"unauthorized"


def keepalive(raw):
    """Note a keepalive that carries a node key's signature."""
    try:
        record = json.loads(raw)["resourceLogs"][0]["scopeLogs"][0][
            "logRecords"][0]
        proof = {a["key"]: a["value"]["stringValue"]
                 for a in record["attributes"]}["shirudo.signature"]
        field = dict(part.split("=", 1) for part in proof.split(";"))
        boot, seq = int(field["boot"]), int(field["seq"])
        message = (KEEPALIVE_TAG + bytes.fromhex(field["key"]) +
                   boot.to_bytes(4, "big") + seq.to_bytes(8, "big") +
                   hashlib.sha256(
                       record["body"]["stringValue"].encode()).digest())
        signature = base64.b64decode(field["sig"], validate=True)
    except (KeyError, IndexError, TypeError, ValueError, OverflowError):
        return
    public = keys.get(field["key"])
    ok = public is not None and signed(public, message, signature)
    note(f"keepalive: boot={boot} seq={seq} {'verified' if ok else 'refused'}")


def service(path, raw):
    if path == "/v1/logs":
        keepalive(raw)
        return 200, {}
    if json.loads(raw) != {"schema": "shirudo.tree.query/1"}:
        return 400, b"malformed query"
    return 200, {"schema": "shirudo.tree.assignment/1", "status": "assigned",
                 "tree_id": tree_id, "endpoint": endpoint,
                 "reference": reference}


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 30

    def log_message(self, *_args):
        pass

    def reply(self, status, body):
        payload = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.close_connection = True
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Connection", "close")
        self.end_headers()
        try:
            self.wfile.write(payload)
        except OSError:
            pass  # a client that stops reading at its limit

    def do_POST(self):
        global requests
        requests += 1
        raw = self.rfile.read(min(int(self.headers.get("Content-Length", "0")),
                                  BODY_MAX))
        scheme, _, bearer = self.headers.get("Authorization", "").partition(" ")
        (log / f"{requests}-request").write_bytes(raw)
        (log / f"{requests}-bearer").write_text(bearer)
        if once("forget"):
            keys.clear()
        if self.path in ENROLLMENT:
            status, body = enrollment(self.path, raw)
        elif self.path not in ("/v1/tree", "/v1/logs"):
            status, body = 404, b"no such route"
        elif scheme != "Bearer" or not authorized(bearer):
            status, body = 401, unauthorized()
        else:
            status, body = service(self.path, raw)
        note(f"{self.path}: {status}")
        self.reply(status, body)


class Server(http.server.HTTPServer):
    # A client that refuses the certificate ends its handshake here.
    def handle_error(self, request, client_address):
        note(f"connection: {sys.exc_info()[1]}")


server = Server(("127.0.0.1", int(port)), Handler)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.minimum_version = ssl.TLSVersion.TLSv1_3
context.load_cert_chain(cert, key)
server.socket = context.wrap_socket(server.socket, server_side=True)
# Whole or not at all: the test polls for the file.
pathlib.Path(port_file + ".partial").write_text(f"{server.server_address[1]}\n")
os.replace(port_file + ".partial", port_file)
server.serve_forever()
