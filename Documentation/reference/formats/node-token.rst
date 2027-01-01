..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Reference
:audience: Operators

Node token messages
===================

The JSON documents a target and an enrollment service exchange with
``enroll.provider = token``: the target enrolls a key of its own, the
node key, and gets a node token, a secret with a short life that it
shows the backend's services in place of the tenant token. Each new
token takes another signature of the node key.
:doc:`/reference/cli/attest-enroll` describes the command that enrolls
the key, and :doc:`enroll` the messages of the ``aws`` and ``tpm``
providers.

Transport
---------

Each exchange is one HTTPS ``POST`` with the body as
``application/json``, under TLS 1.3 with a hybrid ML-KEM key exchange
and the authority ``enroll.ca_file`` names. The target follows no
redirect.

.. list-table::
   :header-rows: 1
   :widths: 24 40 36

   * - Request
     - Path under ``enroll.url``
     - Reply with status 200
   * - Enrollment
     - ``/v1/node/enroll``
     - Challenge
   * - Renewal
     - ``/v1/node/renew``
     - Challenge
   * - Answer
     - ``/v1/node/answer``
     - Result

.. list-table::
   :header-rows: 1
   :widths: 16 84

   * - Status
     - Meaning
   * - 200
     - The challenge, or a result whose ``status`` is ``issued``.
   * - 400, 413
     - The body is not the message it should be, or is larger than its
       limit.
   * - 403, 409, 410
     - A result whose ``status`` is ``refused``, with its reason.
   * - 429, 5xx
     - No decision. The target tries again at the next command that
       needs a token.

A request is at most 8 KiB, a challenge 2 KiB and a result 8 KiB. A
member a reader does not know is ignored.

Node key
--------

The node key is an ML-DSA-87 key that ``shirudo attest enroll`` makes on
its first run and keeps in ``/var/lib/shirudo/node.key``
(:doc:`/reference/files`). Its ID is the SHA-256 of the public key as a
DER ``SubjectPublicKeyInfo``, 64 lowercase hex digits. On a target with
``tpm.mode = none`` it signs the keepalive as well, over the bytes
:doc:`keepalive` gives.

A signature is over these bytes, with an empty context string:

.. list-table::
   :header-rows: 1
   :widths: 16 84

   * - Bytes
     - Value
   * - 21 or 20
     - ``shirudo-node-enroll/1`` for an enrollment,
       ``shirudo-node-renew/1`` for a renewal
   * - 1
     - Zero
   * - 32
     - The ID of the node key
   * - 32
     - The nonce of the challenge

OpenSSL 3.5 verifies one, with the public key, the message and the
signature in files:

.. code-block:: console

   operator$ openssl pkeyutl -verify -rawin -pubin -keyform DER \
       -inkey <key.der> -in <message> -sigfile <signature>

Enrollment
----------

.. code-block:: json

   {"schema": "shirudo.node.enroll/1",
    "public_key": "MIIK...",
    "tenant_token": "YWNtZS10ZW5hbnQtdG9rZW4tMDE"}

.. list-table::
   :header-rows: 1
   :widths: 26 74

   * - Member
     - Value
   * - ``schema``
     - ``shirudo.node.enroll/1``
   * - ``public_key``
     - The public node key, DER in standard base64 with padding.
   * - ``tenant_token``
     - The token of the tenant the target enrolls into, from the file
       ``tenant.token_file`` names. No other message carries it.

Renewal
-------

.. code-block:: json

   {"schema": "shirudo.node.renew/1",
    "node_key": "07e5..."}

.. list-table::
   :header-rows: 1
   :widths: 26 74

   * - Member
     - Value
   * - ``schema``
     - ``shirudo.node.renew/1``
   * - ``node_key``
     - The ID of the node key.

Challenge
---------

.. code-block:: json

   {"schema": "shirudo.node.challenge/1",
    "nonce": "5f1c...",
    "session": "AbC_d-9..."}

.. list-table::
   :header-rows: 1
   :widths: 26 74

   * - Member
     - Value
   * - ``schema``
     - ``shirudo.node.challenge/1``
   * - ``nonce``
     - 64 hex digits.
   * - ``session``
     - 1 to 1024 characters of ``A-Z``, ``a-z``, ``0-9``, ``-`` and
       ``_``. The target cannot read it and sends it back unchanged.

Answer
------

.. code-block:: json

   {"schema": "shirudo.node.answer/1",
    "session": "AbC_d-9...",
    "signature": "q83v..."}

.. list-table::
   :header-rows: 1
   :widths: 26 74

   * - Member
     - Value
   * - ``schema``
     - ``shirudo.node.answer/1``
   * - ``session``
     - The session of the challenge.
   * - ``signature``
     - The signature of the node key, 4627 bytes in standard base64 with
       padding.

Result
------

.. code-block:: json

   {"schema": "shirudo.node.result/1",
    "status": "issued",
    "token": "eyJhbGciOiJFZERTQSJ9...",
    "expires_in": 3600,
    "node_id": "rack3-node07"}

.. code-block:: json

   {"schema": "shirudo.node.result/1",
    "status": "refused",
    "reason": "blocked"}

.. list-table::
   :header-rows: 1
   :widths: 26 74

   * - Member
     - Value
   * - ``schema``
     - ``shirudo.node.result/1``
   * - ``status``
     - ``issued`` or ``refused``.
   * - ``token``
     - With ``issued`` only. The node token, 1 to 4096 characters of the
       token68 alphabet of RFC 9110. The target does not read it.
   * - ``expires_in``
     - With ``issued`` only. The seconds the token lives, 60 to 86400.
   * - ``node_id``
     - With ``issued`` only. The name the service knows the node under,
       1 to 255 bytes without a control character.
   * - ``reason``
     - With ``refused`` only, one of the reasons below.

.. list-table::
   :header-rows: 1
   :widths: 18 82

   * - Reason
     - Meaning
   * - ``policy``
     - The service does not enroll the key into the tenant, or knows no
       tenant by the token.
   * - ``verify``
     - The signature does not verify for the key and the nonce.
   * - ``expired``
     - The session is over or unknown. The target starts over once in
       the same run.
   * - ``unknown``
     - The key of a renewal is not enrolled. The target enrolls the same
       key again with the tenant token.
   * - ``blocked``
     - An operator blocked the key. The target does not enroll again,
       and a service refuses the enrollment of a blocked key the same
       way.

Use and renewal of a token
--------------------------

The target keeps its token in ``/run/shirudo/node-token``, so the first
command after a boot gets a new one. ``bpm tree sync``, ``status
--otel`` and ``upatch map --otel`` send it as ``Authorization: Bearer``.
No timer renews it. Each of these commands looks at its age first:

.. list-table::
   :header-rows: 1
   :widths: 34 66

   * - Token
     - What the command does
   * - In the first half of its life
     - Uses it.
   * - Past half of its life
     - Renews it. When that fails, it prints why and uses the old one,
       unless the enrollment service refused the node key.
   * - Expired, or of another key or ``enroll.url``
     - Renews it, and fails when it gets none.
   * - Refused with status 401 by the service it was sent to
     - Renews it and sends the request again, once, whatever the body of
       the refusal.

The target counts a token's life from before it asked for it, on a clock
that a change of the time of day does not move.
