..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

upatches
========

These pages are for upatch authors: engineers who turn a kernel fix or
an observation into a signed upatch and ship it as a package. If you
have not written a upatch before, :doc:`/start/guides/first-upatch`
writes a small one that counts the calls of a kernel function, and loads
and unloads it on the quickstart's test VM. Then read
:doc:`/upatches/learn/concepts`, and follow
:doc:`/upatches/learn/kernel-fix-tutorial` from a real kernel fix to a
published package. :doc:`/upatches/learn/block-tutorial` refuses the
operation a kernel bug needs with an ``lsm`` program.
:doc:`/upatches/write/attach-kinds` and
:doc:`/reference/formats/beefile` are the references to keep at hand, and
:doc:`/upatches/test/debugging` explains each way a load can fail.

- :doc:`learn/index`: concepts, the kernel-fix and blocking tutorials
  and the example packages
- :doc:`write/index`: attach kinds, maps, arenas and serializers, Lua
  decoders, and memory consistency
- :doc:`test/index`: test a upatch on a target, debug a failed load and
  a upatch that never runs
- :doc:`publish/index`: the Beefile and publishing a package

.. toctree::
   :hidden:

   learn/index
   write/index
   test/index
   publish/index
