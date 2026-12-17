..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Reference
:audience: Operators, upatch authors

shirudo bpm pull and info
=========================

Download a package from an OCI registry, and print a package's README,
its upatches or their initial data.

Runs on: any host. Requires: for ``pull``, write access to the current
directory. Changes measured state: no.

Usage
-----

.. code-block:: none

   shirudo bpm pull oci://<registry>/<repository>:<tag>
   shirudo bpm info <package>
   shirudo bpm info upatches <package> [--all]
   shirudo bpm info data <package> <member> [--json]

``<package>`` is a local ``.bee`` file or an ``oci://`` reference.

Description
-----------

pull
~~~~

``pull`` downloads the package layer of an ``oci://`` reference into a
temporary file in the current directory. The final name appears after
the size and digest checks pass, and ``pull`` prints it. A stopped
transfer can leave a ``.shirudo-pull-*`` file, which can be removed. The
registry chooses the layer title without a signature, so the file takes
that title only when it is a package name ending in ``.bee``, and is
named ``<name>-<tag>.bee`` otherwise. ``pull`` never
replaces a file: when one of that name exists, it fails with ``bpm
pull: File exists``, so remove or rename the old one first.

info
~~~~

``info`` prints the ``README.md`` of a package. ``info upatches`` lists
its ``upatches/*.upatch`` members, with ``--all`` also the
``.unload.upatch`` directives. ``info data`` decodes the initial
``.rodata`` of one member through its BTF types, one member to a line,
with ``--json`` as JSON. A ``char`` array with a NUL in it is a string:
in the text in double quotes, with ``\"``, ``\\`` and ``\x`` escapes,
and in JSON a string where it is UTF-8 up to the NUL, else an array of
numbers like any other array. None of them checks the package
signature, so each shows a control character, and a byte that starts no
UTF-8 character, as ``?``: in the
``README.md`` all but tab, line feed and a carriage return before a line
feed, in a member or upatch name all of them. ``info data`` refuses a
``.rodata`` whose BTF names a variable or a type with anything but
printable ASCII, and without ``--json`` also a member or an enumerator,
or spells a type through a function prototype or through a chain of
more than 32 modifiers, pointers and arrays. Without ``--json`` it also
refuses a ``.rodata`` whose types nest more than 8 deep, typedefs
and modifiers counted, or whose dump would print more than 1,048,576
values; with ``--json``, one whose structs and arrays nest more than
8 deep or whose JSON would exceed 8 MiB.

Exit status
-----------

.. list-table::
   :header-rows: 1
   :widths: 15 85

   * - Status
     - Meaning
   * - 0
     - Success.
   * - 1
     - Failure, printed as ``bpm <action>: <error>``.
   * - 2
     - A usage error, printed as ``bpm <subcommand>: <what is wrong>``:
       an unknown subcommand, action or option, an option given twice, a
       value missing, empty or out of range, or an argument missing or
       one too many.

Files and environment
---------------------

- ``pull``: the package file and a temporary ``.shirudo-pull-*`` file
  in the current directory
- Registry access: ``BPM_OCI_USERNAME`` and ``BPM_OCI_PASSWORD``,
  ``BPM_OCI_BEARER_TOKEN``, ``REGISTRY_AUTH_FILE``, ``DOCKER_CONFIG`` and
  ``~/.docker/config.json``, ``BPM_OCI_SCHEME`` (``https`` or ``http``),
  ``BPM_OCI_CA_FILE``. See :doc:`/reference/environment`.

Related
-------

- :doc:`bpm`
- :doc:`bpm-key`
- :doc:`upatch-info`
- :doc:`/reference/formats/bpm-formats`
