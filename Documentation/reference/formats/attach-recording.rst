..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Reference
:audience: upatch authors, security reviewers

Attach recording format
=======================

An attach recording holds what one run of an attach script read of a
node: the answers the kernel gave to its netlink dumps, and the build
IDs of the files it asked about
(:doc:`/upatches/write/attach-scripts`). A later run of a script reads
them in the node's stead and opens no socket and no file. The structures are
defined in :src:`util/attach_recording.h`, and the writer and the reader
are :src:`util/attach_recording.c`.

``shirudo upatch plan --record`` writes one on a target, from the run
of the script of a loaded upatch (:doc:`/reference/cli/upatch-plan`).
``shirudo upatch replay`` runs the script of a ``.upatch`` file over one
on the operator host (:doc:`/reference/cli/upatch-replay`).

A recording is not signed. It says what one node answered at one time,
and a plan made from it is a plan for those answers.

Conventions
-----------

- Every integer is 4 bytes, little-endian on every architecture.
- A recording has no padding and one form: the same dumps and build
  IDs always make the same bytes.
- A file is at most 32 MiB (``ATTACH_RECORDING_BYTES_MAX``).

Layout
------

A recording is a 12-byte header and then ``nr_records`` records: the
dump records in the order the run made its dumps, then the build ID
records in the order the run asked for them. The last record ends the
file.

.. list-table:: ``struct attach_recording_header``
   :header-rows: 1
   :widths: 10 10 20 60

   * - Offset
     - Size
     - Field
     - Meaning
   * - 0
     - 4
     - ``magic``
     - ``0x43525441``, the bytes ``ATRC``.
   * - 4
     - 4
     - ``version``
     - 1.
   * - 8
     - 4
     - ``nr_records``
     - Number of records that follow, at most 16 of each kind.

Each record starts with 8 bytes that give its kind and the length of
what follows them.

.. list-table:: ``struct attach_record_header``
   :header-rows: 1
   :widths: 10 10 20 60

   * - Offset
     - Size
     - Field
     - Meaning
   * - +0
     - 4
     - ``kind``
     - 1, a dump (``ATTACH_RECORD_DUMP``), or 2, a build ID
       (``ATTACH_RECORD_BUILD_ID``).
   * - +4
     - 4
     - ``len``
     - Length of the record behind this header.

Dump record
~~~~~~~~~~~

A dump record holds one call of ``shirudo.nl_dump()`` that the kernel
answered: the request the script sent and every answer, in the order the
kernel gave them.

.. list-table:: ``struct attach_record_dump``
   :header-rows: 1
   :widths: 10 10 20 60

   * - Offset
     - Size
     - Field
     - Meaning
   * - +0
     - 4
     - ``protocol``
     - The netlink protocol of the request, the first argument of
       ``shirudo.nl_dump()``.
   * - +4
     - 4
     - ``type``
     - The message type of the request, its second argument.
   * - +8
     - 4
     - ``request_len``
     - Length of the request, at most 512.
   * - +12
     - 4
     - ``nr_answers``
     - Number of answers.

The ``request_len`` bytes of the request follow, the third argument of
``shirudo.nl_dump()`` without the netlink header shirudo puts before it.
Then come the answers, each a 4-byte length and that many bytes: the
payload of one netlink message without its header, as the script reads
it. The last answer ends the record.

A run records a dump once the kernel has answered it whole. A dump the
kernel refused is not in the recording, and neither are the answers of
an attempt the kernel asked to start over. The dumps of a run whose
script fails later are.

Build ID record
~~~~~~~~~~~~~~~

A build ID record holds one call of ``shirudo.build_id()`` that read a
file or found none: the path the script named and the answer it got.

.. list-table:: ``struct attach_record_build_id``
   :header-rows: 1
   :widths: 10 10 20 60

   * - Offset
     - Size
     - Field
     - Meaning
   * - +0
     - 4
     - ``path_len``
     - Length of the path, 1 to 4095.
   * - +4
     - 4
     - ``id_len``
     - Length of the build ID, at most 64, and 0 when the script got
       ``nil``.

The ``path_len`` bytes of the path follow, as the script gave them:
absolute, without a NUL byte and without a terminator. Then come the
``id_len`` bytes of the GNU build ID, which end the record.

A call that raised an error is not in the recording: a path that is not
absolute, a file that is no regular file, a file shirudo could not open.

What a reader refuses
---------------------

The reader refuses a file as a whole when

- it is shorter than its header or longer than 32 MiB,
- ``magic`` or ``version`` is not the value above,
- ``nr_records`` is more than 32, or the file holds more than 16
  records of one kind,
- a record does not fit in what is left of the file, or bytes follow the
  last record,
- a record has a ``kind`` other than 1 and 2,
- a dump record follows a build ID record,
- a dump record is shorter than its 16 bytes and its request, or its
  ``request_len`` is more than 512,
- an answer ends behind its record, or bytes follow the last answer,
- a build ID record is not its 8 bytes, its path and its build ID and
  nothing else, its ``path_len`` is 0 or more than 4095, or its
  ``id_len`` is more than 64,
- a path does not start with ``/`` or holds a NUL byte.

The reader checks the form of a recording and nothing of what the
answers say. A script parses the answers of a dump as it parses the
kernel's, and takes a build ID as the bytes the record holds.

How a run reads a recording
---------------------------

A run that replays a recording matches each call of
``shirudo.nl_dump()`` with the dump records of the same ``protocol``,
``type`` and request bytes:

- The first call with a request gets the first record of that request,
  the next call the next record, and every call after the last record
  gets the last one again.
- A call whose request no record holds fails the script with ``nl_dump:
  the recording holds no answer to this request``.
- The answers count toward the limits of a run as the kernel's do: the
  16 dumps, the 16 MiB of answers, each counted with the 16 bytes of its
  netlink header, and the 1000 instructions each answer grants
  (:doc:`/upatches/write/attach-scripts`).

It matches each call of ``shirudo.build_id()`` with the build ID
records of the same path, byte for byte:

- The first call with a path gets the first record of that path, the
  next call the next record, and every call after the last record gets
  the last one again.
- A call whose path no record holds fails the script with ``build_id:
  the recording holds no build ID of <path>``.
- A call counts toward the 16 build IDs of a run as one that reads a
  file does. The run opens no file.

A rule that asks for a dump or a build ID the recorded run did not ask
for cannot be replayed over that recording. Record again with a script
that asks for it.

Related
-------

- :doc:`/upatches/write/attach-scripts`
- :doc:`/reference/cli/upatch-plan` for the command that writes a
  recording
- :doc:`/reference/cli/upatch-replay` for the command that reads one
- :doc:`upatch-format` for the signed section that carries an attach
  script
