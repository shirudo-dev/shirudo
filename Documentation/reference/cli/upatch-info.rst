..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Reference
:audience: All readers

shirudo upatch info
===================

Describe a ``.upatch`` file offline: header, signature, payload digest,
signed sections and decoders.

Runs on: any host, and on a target with the runtime binary. Requires: read
access to the file. Changes measured state: no.

Usage
-----

.. code-block:: none

   shirudo upatch info [--json] <file>

Description
-----------

``info`` parses the file and prints what it carries. It reads no kernel
state and checks no signature. The target checks the signature when it
loads the artifact. For a loaded upatch as the kernel holds it, use
:doc:`upatch-get`.

The human output has these parts:

- the path, name, type (``load`` or ``unload``), payload type, format
  version, payload digest and file size
- the loader, which a Java upatch has none of: offset and length of its
  instructions, the log buffer size, and offset and length of its data
- the signature: offset and length
- the signed sections: the name, the length of the attach metadata, the
  length of a Java load's agent jar and, for a directive, the
  expected payload digest
- the decoders: target upatch and map, language and API version, input
  format, export signal (``log`` or ``metric``) and source
- the attach script: language, API version and the function that
  returns the plan, then its sources, each with its length, in the order
  they load, and the programs a plan can name, each with its section
  name, in the order of the program table, a tcx program followed by the
  upatches whose tcx programs it runs before (``Runs before:``) and
  after (``Runs after:``), one to a line

As no signature is checked, the file, the names, the decoder fields and
the attach script's are printed with each control character, and each
byte that starts no UTF-8 character, shown as ``?``. ``--json`` writes
them as JSON strings, with such a byte as U+FFFD.

:doc:`/reference/formats/upatch-format` describes each field.

Options
-------

.. list-table::
   :header-rows: 1
   :widths: 14 12 12 62

   * - Option
     - Argument
     - Default
     - Description
   * - ``--json``
     - none
     - off
     - Print one JSON document: ``schema``, ``path``, ``name``,
       ``type``, ``payload_type``, ``format_version``,
       ``payload_sha256``, ``file_size``, ``loader_insns_off``,
       ``loader_insns_len``, ``log_buffer_size``, ``data_off``,
       ``data_len``, ``signature_off``, ``signature_len``,
       ``signed_name``, ``attach_metadata_len``, ``jar_len`` (0 but for
       a Java load), ``unload_payload_sha256``, ``decoders``, each
       with ``language``, ``api_version``, ``input_format``,
       ``export_signal``, ``upatch`` (``null`` when the manifest names
       none), ``map``, ``source_file``, ``entrypoint`` and
       ``source_len``, and ``attach_script``, which is ``null`` or an
       object with ``language``, ``api_version``, ``entrypoint``,
       ``export``, which is ``null`` for a script without an export
       function, ``sources``, each a ``source_file`` and its
       ``source_len``, and ``programs``, each a ``name``, its
       ``section`` and the upatch names of its orders in
       ``runs_before`` and ``runs_after``, two arrays that are empty
       for a program without an order.

Exit status
-----------

.. list-table::
   :header-rows: 1
   :widths: 15 85

   * - Status
     - Meaning
   * - 0
     - The file was described.
   * - 1
     - The file cannot be opened, is not a valid ``.upatch`` or is an
       unsigned BPF object from ``shirudo build --bpf``.
   * - 2
     - A usage error: no file, a second file, an unknown option or
       ``--json`` given twice.

Examples
--------

Describe an artifact:

.. code-block:: console

   operator$ shirudo upatch info basic.upatch
   Path:                  basic.upatch
   Name:                  basic
   Type:                  load
   Payload type:          bpf
   Format version:        1
   Payload sha256:        15a249de073f439e0eb07211fd3f45217a8d19e9c35ed9af3d6d9a1259c236bf
   File size:             8597 bytes

   Loader:
     Instructions offset:   360
     Instructions length:   992 bytes
     Log buffer size:       1048576 bytes
     Data offset:           6205
     Data length:           2392 bytes

   Signature:
     Offset:                1352
     Length:                4853 bytes

   Signed sections:
     Name:                  basic
     Attach metadata:       176 bytes
     Java agent jar:        none
     Unload payload:        none

   Decoders (0):
     none

   Attach script:
     none

Read the payload digest for ``build --unload --payload-sha256``:

.. code-block:: console

   operator$ shirudo upatch info --json basic.upatch | jq -r .payload_sha256
   15a249de073f439e0eb07211fd3f45217a8d19e9c35ed9af3d6d9a1259c236bf

The JSON form of another artifact:

.. code-block:: console

   operator$ shirudo upatch info --json basic.upatch
   {"schema":1,"path":"basic.upatch","name":"basic","type":"load","payload_type":"bpf","format_version":1,"payload_sha256":"15a249de073f439e0eb07211fd3f45217a8d19e9c35ed9af3d6d9a1259c236bf","file_size":8597,"loader_insns_off":360,"loader_insns_len":992,"log_buffer_size":1048576,"data_off":6205,"data_len":2392,"signature_off":1352,"signature_len":4853,"signed_name":"basic","attach_metadata_len":176,"jar_len":0,"unload_payload_sha256":null,"decoders":[],"attach_script":null}

Related
-------

- :doc:`build`
- :doc:`upatch-get`
- :doc:`/reference/formats/upatch-format`
