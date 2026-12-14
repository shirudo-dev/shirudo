..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: How-to
:audience: upatch authors

Write an attach script
======================

An attach script says which devices the XDP and tcx programs of a
upatch go on, and which files its uprobe and uretprobe programs go into
when their sections name no binary.
It is a Lua function that the BPF source declares and the build signs
into the upatch, so the choice of devices and files has the same signer
as the programs. The target runs it at load, at boot restore and at each
``upatch reconcile`` pass, and attaches what its plan names. This page
shows how to declare a script, write it, and what the target does with
its plan. `Put a program into a file`_ covers the links of a uprobe
program. A plan can also name entries for the maps of the upatch, which
`Write map entries`_ covers, and the files that carry a policy bit,
which `Label files`_ covers. A script can report the devices to a
collector, which `Export a log record`_ covers.

Before you begin
----------------

- A upatch source with a ``SEC("xdp.frags")``, ``SEC("tcx/ingress")``
  or ``SEC("tcx/egress")`` program, or with a ``SEC("uprobe")`` or
  ``SEC("uretprobe")`` program that names no binary.
  :doc:`/upatches/write/attach-kinds` covers the sections, what a device
  can refuse and what happens to a link whose file is not there.
- The rule the upatch selects devices by: a name, a driver's kind, a
  bus, a master device.
- Familiarity with Lua 5.1, the language LuaJIT runs.
  :doc:`/concepts/background/luajit` covers what shirudo uses it for.

Declare the script
------------------

#. Include ``attach.h`` and declare one ``struct attach_manifest`` in
   ``.rodata``:

   .. code-block:: c

      #include "vmlinux.h"
      #include <bpf/bpf_helpers.h>
      #include "attach.h"

      const struct attach_manifest uplink_attach SEC(".rodata") = {
      	.magic = ATTACH_MANIFEST_MAGIC,
      	.version = UPATCH_ATTACH_SCRIPT_VERSION,
      	.language = UPATCH_ATTACH_LANG_LUA,
      	.api_version = 1,
      	.sources = { "netdev.lua", "uplink.lua" },
      	.entrypoint = "attach",
      };

      SEC("xdp.frags")
      int uplink_filter(struct xdp_md *ctx)
      {
      	return XDP_PASS;
      }

      char _license[] SEC("license") = "Dual BSD/GPL";

#. Name up to four Lua sources in ``sources``, each a relative path of
   at most 63 bytes. The target loads them into one Lua state in that
   order, so a library comes before the file that calls it.
#. Name in ``entrypoint`` the global function that returns the plan.
#. To send a log record about the devices and the links of the upatch,
   name in ``export`` the global function that returns it, as
   `Export a log record`_ shows. Leave the field out for a upatch that
   exports none.

``shirudo build`` reads each source from the directory of the BPF source
and, when it is not there, from the directory of shirudo's BPF headers,
which holds the device library :src:`bpf/lib/netdev.lua`. A source
starts with ``-- SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause``.

Write the function
------------------

The function takes one table and returns the plan:

.. code-block:: lua

   -- SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
   -- uplink_filter on the device named uplink0, by its name or an
   -- alternative one.

   function attach(input)
   	local plan = { links = {} }

   	for _, dev in ipairs(netdev.list()) do
   		if netdev.known_as(dev, "uplink0") then
   			plan.links[#plan.links + 1] = {
   				program = "uplink_filter",
   				ifindex = dev.ifindex,
   			}
   		end
   	end
   	return plan
   end

``input`` has these fields:

.. list-table::
   :header-rows: 1
   :widths: 26 74

   * - Field
     - Value
   * - ``input.schema``
     - ``1``
   * - ``input.reason``
     - ``"load"``, ``"boot"`` or ``"event"``: a ``upatch load``, a boot
       restore, or any other run, which is a reconcile pass, ``status``,
       ``upatch get`` or a map export.
   * - ``input.programs``
     - A list of the upatch's programs in the order of its program
       table, each with ``name``, the function name, and ``section``.
   * - ``input.rodata``
     - The variables of the upatch's ``.rodata`` by name, each a slot
       over its bytes, which `Read settings`_ covers.

The plan is a table with the field ``links``, a list, and optionally
the fields ``maps``, which `Write map entries`_ covers, ``owned``,
which `Own a map`_ covers, and ``labels``, which `Label files`_ covers.
A plan without links is ``{ links = {} }``.
A link on a device is a table of these fields:

.. list-table::
   :header-rows: 1
   :widths: 20 80

   * - Field
     - Value
   * - ``program``
     - The function name of an XDP or a tcx program of the upatch.
   * - ``ifindex``
     - The device, in the initial network namespace, a whole number
       from 1.
   * - ``on_refusal``
     - ``"fail"`` or ``"skip"``, ``"fail"`` when left out: what a device
       that refuses the program means, see
       :doc:`/upatches/write/attach-kinds`.

A link of a uprobe or uretprobe program names a file in place of a
device, with the fields of `Put a program into a file`_.

shirudo refuses a plan with another field, a link with another field, a
program that is not one the plan places, the same program on one device
twice, and more than 65536 links on devices. A link has no
field for the direction of a tcx program or for its place in the chain
of the device: the first is the program's section, the second follows
from the orders the loaded upatches sign and from their names
(:doc:`/upatches/write/attach-kinds`). A refused plan is a script
that failed.

Read the devices
----------------

``netdev.lua`` reads the devices over netlink:

.. list-table::
   :header-rows: 1
   :widths: 34 66

   * - Function
     - Returns
   * - ``netdev.list()``
     - One record for each device of the initial network namespace.
   * - ``netdev.known_as(dev, name)``
     - Whether the device has the name or an alternative name
       (``altname``) equal to it.
   * - ``netdev.endpoint(dev)``
     - Whether the device is the end of a ``veth`` or ``netkit`` pair
       whose peer is in another network namespace.
   * - ``netdev.l2_len(dev)``
     - The bytes before the network header of a packet on the device:
       14 on Ethernet, else 0.
   * - ``netdev.xdp_features()``
     - A table by ifindex of the XDP features the device reports, the
       bits of ``enum netdev_xdp_act`` as a decimal string, ``"0"`` for
       a device that reports none.

A device record has these fields:

.. list-table::
   :header-rows: 1
   :widths: 22 78

   * - Field
     - Value
   * - ``ifindex``, ``name``
     - The device's index and name.
   * - ``altnames``
     - A list of its alternative names.
   * - ``alias``
     - Its alias, ``""`` without one.
   * - ``type``, ``flags``, ``mtu``
     - The ``ARPHRD_`` type, the ``IFF_`` flags and the MTU.
   * - ``up``, ``loopback``
     - Whether ``IFF_UP`` and ``IFF_LOOPBACK`` are set.
   * - ``kind``
     - The link kind, such as ``"veth"``, ``"bridge"`` or ``"bond"``,
       ``""`` for a device without one, as hardware has none.
   * - ``slave_kind``
     - The kind of the master the device is enslaved to, ``""`` without
       one.
   * - ``data``
     - The attributes of the kind as a slot, or ``nil``.
   * - ``bus``, ``parent``
     - The bus and the name of the parent device, such as ``"pci"`` and
       ``"0000:01:00.0"``, ``""`` for a device without one.
   * - ``link``
     - The ifindex of the device below, or of the other end of a pair,
       0 without one.
   * - ``master``
     - The ifindex of the device above, 0 without one.
   * - ``link_netns``
     - The id this namespace has for the namespace that holds the device
       ``link`` names, ``nil`` while that device is in this namespace.

The device of a pod or a container is the end of a pair that stayed
on the node while its peer is in the other network namespace, and
``netdev.endpoint(dev)`` selects it:

.. code-block:: lua

   for _, dev in ipairs(netdev.list()) do
   	if netdev.endpoint(dev) then
   		plan.links[#plan.links + 1] = {
   			program = "from_pod",
   			ifindex = dev.ifindex,
   		}
   	end
   end

The function is false for both ends of a pair while they are in one
namespace. A runtime creates the pair there and then moves one end, and
a link follows its device (:doc:`/upatches/write/attach-kinds`), so a
rule that took an end by its kind could put the program on the end that
moves, where it would run inside the pod. The kernel reports the move
as a change of a device, which starts a reconcile pass, and the plan of
that pass names the end that stayed. On that end ``tcx/ingress`` sees
what the pod sends and ``tcx/egress`` what it receives. Root can make
such a pair as a runtime does: the function tells the ends of pairs
apart, and does not say that a pod is behind one.

A script reads what the library leaves out with the host function
``shirudo.nl_dump(protocol, type, request)``. It sends one netlink dump
request and returns a list of slots, one for each answer, each over the
bytes behind the answer's netlink header. ``slot:attr(type, off)``
returns the first attribute of a type behind ``off`` bytes as a slot, or
nothing, ``slot:len()`` the slot's length, and ``slot:u8(off)`` to
``slot:u64(off)`` and ``slot:cstring(off, len)`` read as in a decoder
(:doc:`/upatches/write/decoders`). ``shirudo.u16le(n)`` and
``shirudo.u32le(n)`` give the bytes of a number for a request.

A dump reads and never changes anything: shirudo sets the flags of a
dump whatever the request holds, and offers ``NETLINK_ROUTE`` with
``GET`` message types and ``NETLINK_GENERIC`` alone.

.. _attach-script-build-id:

Read the build of a file
------------------------

Which build of a library a node has is not on netlink.
``shirudo.build_id(path)`` returns the GNU build ID of the regular file
at an absolute path as lower-case hexadecimal text. It returns ``nil``
when no file is there, and when the file is no ELF file with a build ID
of 1 to 64 bytes. Nothing else of the file reaches the script. A boot
restore, which runs in the initrd, resolves the path in the root file
system the node boots into, as it does the path of a link into a file:

.. code-block:: lua

   local LIBSSL = "/usr/lib/x86_64-linux-gnu/libssl.so.3"
   local KNOWN = {
   	["554fc285c9bb1168d5a7d640cdecfd44de3647b9"] = true,
   }

   function attach(input)
   	local build = shirudo.build_id(LIBSSL)

   	if build and not KNOWN[build] then
   		error("libssl has the build " .. build .. ", which the rule does not know")
   	end
   	return { links = {} }
   end

The function follows a symbolic link to the file it names. A path that
is not absolute, a path to a directory, a FIFO or a device, and a file
shirudo cannot open raise an error, which fails the run unless the
script catches it with ``pcall``.

The answer informs the rule and binds nothing. Root can replace the file
once the script has read it, so do not take a build ID for a promise
about the file a later step opens.

Put a program into a file
-------------------------

A program in the section ``uprobe``, ``uretprobe`` or their ``.s`` forms
names no binary. The links of the plan say which files it goes into,
each by a path, the build ID the file must have and the file offset of
one probe:

.. code-block:: lua

   local LIBSSL = "/usr/lib/x86_64-linux-gnu/libssl.so.3"

   -- The file offset of the probed function in each build the rule knows.
   local BUILDS = {
   	{ id = "554fc285c9bb1168d5a7d640cdecfd44de3647b9", offset = 0x36a10 },
   	{ id = "9512711d8b820c749301e4109ee03871a32a8404", offset = 0x35920 },
   }

   function attach(input)
   	local plan = { links = {} }

   	for _, build in ipairs(BUILDS) do
   		plan.links[#plan.links + 1] = {
   			program = "on_call",
   			file = LIBSSL,
   			build_id = build.id,
   			offset = build.offset,
   			on_refusal = "skip",
   		}
   	end
   	return plan
   end

A link into a file is a table of these fields:

.. list-table::
   :header-rows: 1
   :widths: 20 80

   * - Field
     - Value
   * - ``program``
     - The function name of a uprobe or uretprobe program of the upatch
       whose section names no binary.
   * - ``file``
     - The absolute path of the file, shorter than 4096 bytes.
   * - ``build_id``
     - The GNU build ID the file must have, 1 to 64 bytes as lower-case
       hexadecimal text, the form ``shirudo.build_id()`` returns.
       shirudo compares the whole ID.
   * - ``offset``
     - The file offset of the probe, a whole number below 4294967296.
       shirudo checks that it lies inside the file, not that an
       instruction starts there.
   * - ``cookie``
     - A whole number from 0 to 9007199254740992 (2\ :sup:`53`), 0 when
       left out, which the program reads with
       ``bpf_get_attach_cookie()``. A larger number is not exact in Lua.
   * - ``expect``
     - Optional: 1 to 32 bytes, as a Lua string, that the file must hold
       at the offset. shirudo reads the file before it attaches and
       refuses the link when the bytes differ. A link without the field
       is attached at its offset unchecked.
   * - ``on_refusal``
     - ``"fail"`` or ``"skip"``, ``"fail"`` when left out: what a path
       that names no file of the build means, and a file of the build
       that refuses the link.

A path that names no file, and a path whose file has another build ID,
is no file of the build. With ``"skip"`` such a link is left out and
the load goes on without it. With ``"fail"`` it fails a load. Either
way a reconcile pass attaches the link once a file of the build is at
the path, and ``status`` lists under ``BinariesCovered`` a file whose
build no link of the plan names. A file of the build refuses a link
when it does not hold the bytes of ``expect`` at the offset, or when
the kernel takes no probe there. ``on_refusal`` decides the same way,
the measurement register and the eventlog record the refusal, and
``status`` lists the file, either way.
:doc:`/upatches/write/attach-kinds` gives what each operation does.

shirudo holds a link for as long as the plan names it, by program,
file, build ID, offset and cookie, also when the path names another
file by then. Name every build the rule knows, as the example does, and
not the build ``shirudo.build_id()`` finds alone: a process that
started before an upgrade of the library still runs the old file, and
the probe in that file stays only while the plan has its link. The link
of a build the path does not hold is skipped when it is not there yet
and kept when it is.

The offsets are the rule's own facts about each build. shirudo cannot
tell whether an offset is the start of the function the program expects.
A probe at a wrong offset runs the program at another instruction, or
crashes the processes that map the file when it is not the start of an
instruction. ``expect`` catches an offset that is wrong for the file at
hand; read the offsets from the build they are for, as
:doc:`/upatches/learn/examples` shows for ``tls-pqc-kex``.

shirudo refuses a link into a file with another field, a path that is
not absolute or holds a NUL byte, a build ID that is not lower-case
hexadecimal text of 1 to 64 bytes, two links with the same program,
file, build ID, offset and cookie, and more than 1024 links into files.

Write map entries
-----------------

A plan can carry what the programs need to know of the node, such as
the MTU of each device they run on. Name each entry in ``maps``, and
the target writes it into the map before it attaches a link of the
plan:

.. code-block:: lua

   function attach(input)
   	local plan = { links = {}, maps = {} }

   	for _, dev in ipairs(netdev.list()) do
   		if netdev.known_as(dev, "uplink0") then
   			plan.links[#plan.links + 1] = {
   				program = "uplink_filter",
   				ifindex = dev.ifindex,
   			}
   			plan.maps[#plan.maps + 1] = {
   				map = "dev_mtu",
   				key = shirudo.u32le(dev.ifindex),
   				value = shirudo.u32le(dev.mtu),
   			}
   		end
   	end
   	return plan
   end

Each entry is a table of these fields, all three required:

.. list-table::
   :header-rows: 1
   :widths: 20 80

   * - Field
     - Value
   * - ``map``
     - The name of a map of the upatch as ``upatch map`` lists it: the
       name in the BPF source, cut to its first 15 bytes as the kernel
       cuts it. 1 to 15 letters, digits and underscores.
   * - ``key``
     - A string with the bytes of the key, as long as the key of the
       map, or a table, a number or a boolean that shirudo encodes by
       the type of the key.
   * - ``value``
     - A string with the bytes of the value, as long as the value of
       the map, or a table, a number or a boolean that shirudo encodes
       by the type of the value.

A key or a value given as a string is the bytes of the C type the map
declares, padding included, so pack them to match: ``shirudo.u16le(n)``
and ``shirudo.u32le(n)`` give a number as two and four bytes, which is
the byte order of every architecture shirudo runs on, and
``string.char`` and ``..`` give the rest. The key of an array map is its
index as four such bytes. `Give a key or a value by its type`_ covers
the other form, which leaves the packing to shirudo.

Declare the map as a hash, an array or an LPM trie map, with
``BPF_F_RDONLY_PROG`` when no program of the upatch writes it:

.. code-block:: c

   struct {
   	__uint(type, BPF_MAP_TYPE_HASH);
   	__uint(max_entries, 64);
   	__uint(map_flags, BPF_F_RDONLY_PROG);
   	__type(key, __u32);
   	__type(value, __u32);
   } dev_mtu SEC(".maps");

shirudo refuses a plan with more than 65536 entries, with more than 64
maps between its entries and the maps it owns, with more than 4 MiB of
keys and values, with another field in an entry, and with one key of a
map twice. It holds
the others against the maps: at a load against those the loader made,
in a reconcile pass against the pins of the upatch. A plan is refused
there

- for a map the upatch has not pinned: one it does not have,
  ``.rodata``, ``.data`` or ``.bss``, or the policy maps shirudo shares
  with it,
- for a map of another type, an arena, a per-CPU or an LRU map among
  them,
- with a key or a value of another size than the map's,
- with more entries for a map than it holds, or an index past the end
  of an array map.

A refused plan is a script that failed, and changes nothing. The
journal has the reason after ``attach plan:``.

The target writes entries, and deletes one only from a map that the
plan owns (:ref:`attach-script-owned-maps`):

- An entry that a later plan no longer names stays in its map until the
  upatch is unloaded. A device that appears can take the index of one
  that is gone, so a program must not read more into an entry than the
  plan that wrote it said.
- A pass that finds a value changed writes the new one. A hash or an
  LPM trie map swaps the entry, and a program that looks the key up
  reads the old value or the new one. A hash map reuses the memory of
  the old entry for a later write, so a program that holds on to the
  pointer of a lookup can then read the bytes of another entry
  (:doc:`/upatches/write/memory-consistency/hazards`): read the value
  once, right after the lookup. The kernel copies the value of an array
  map in place while programs read it, so a program can read part of
  each: keep a value that must be read whole in a hash map
  (:doc:`/upatches/write/pitfalls`).
- A hash map that is full refuses a new key with ``E2BIG`` and an LPM
  trie with ``ENOSPC``, which stops the pass with that error. Size the
  map for the entries that stay as well.

``status`` runs the script and reads the maps: ``PlansApplied`` names a
map that lacks entries of the plan. It looks an entry up as a program
does, so an LPM trie that answers a prefix of the plan with the same
value from a shorter prefix counts as holding it. The entries a load or
a pass writes and deletes are no event of the measurement register.

A upatch needs no XDP or tcx program for its map entries. A load, a boot
restore, a reconcile pass and ``status`` run the script of every upatch
that has one, and the plan of a upatch without such a program has
entries and no links.

Give a key or a value by its type
---------------------------------

A key or a value that is no string is encoded by the type the map
declares for it with ``__type()``, so a script does not pack a struct
by hand:

.. code-block:: c

   enum verdict {
   	VERDICT_PASS,
   	VERDICT_DROP,
   };

   struct peer {
   	__u8	addr[4];
   	__u16	port;
   };

   struct rule {
   	enum verdict	verdict;
   	bool		log;
   	char		label[8];
   	__u64		budget;
   };

   struct {
   	__uint(type, BPF_MAP_TYPE_HASH);
   	__uint(max_entries, 64);
   	__uint(map_flags, BPF_F_RDONLY_PROG);
   	__type(key, struct peer);
   	__type(value, struct rule);
   } rules SEC(".maps");

.. code-block:: lua

   plan.maps[#plan.maps + 1] = {
   	map = "rules",
   	key = { addr = { 10, 0, 0, 1 }, port = 443 },
   	value = { verdict = "VERDICT_DROP", log = true, label = "uplink" },
   }

shirudo reads the type from the BTF the upatch was signed with and sets
the bytes as a C initializer does: a member or an element the script
leaves out is zero, and so is padding.

.. list-table::
   :header-rows: 1
   :widths: 24 76

   * - Type
     - Lua value
   * - Integer
     - A whole number in the range of the type: a number between
       -9007199254740991 and 9007199254740991, or a string of decimal
       digits, with ``-`` in front for a negative one. ``slot:u64()``
       returns that string.
   * - ``bool``
     - ``true`` or ``false``
   * - Enumeration
     - The name of an enumerator as a string, or a whole number as for
       an integer
   * - Struct
     - A table with a field for each member it sets, under the name of
       the member
   * - Union
     - A table with one field at most
   * - Array
     - A list of no more elements than the array has. An array of
       one-byte integers also takes a string of no more bytes than it
       has.

A number or a boolean stands for a whole key or value as well:
``key = dev.ifindex`` for a ``__u32`` key. A string as a whole key or
value is always the bytes themselves, never digits or the name of an
enumerator, so a ``__u64`` value past the range of a number takes its
eight bytes there.

shirudo refuses

- a field that names no member of its struct or union, and more than
  one field for a union,
- a value that its type does not hold: a fraction, a number out of
  range, a list longer than its array,
- a value for a bitfield, a pointer or a floating-point member, and for
  a type nested more than eight deep,
- anything but a string for a map that the upatch declares with
  ``key_size`` or ``value_size`` in place of a type, and for a map
  whose name another map of the upatch shares in its first 15 bytes.

A member without a name, an anonymous struct or union, cannot be set
and stays zero. A refusal is a script that failed, and the journal names
the entry and the member after ``attach script:``.

Read settings
-------------

A script reads its settings from where the programs of the upatch read
theirs, a ``const volatile`` variable in ``.rodata``:

.. code-block:: c

   const volatile struct {
   	__u32	mtu_floor;
   	char	uplink[16];
   } fw_settings = { 1280, "uplink0" };

.. code-block:: lua

   function attach(input)
   	local settings = input.rodata.fw_settings
   	local floor = settings:u32(0)
   	local uplink = settings:cstring(4, 16)
   	...
   end

``input.rodata`` has one slot for each variable of the ``.rodata``
section, under the variable's name, over the bytes the upatch was
signed with. Read it with ``slot:u8(off)`` to ``slot:u64(off)``,
``slot:cstring(off, len)`` and ``slot:len()``, at the offsets the C
type gives its members, padding included. A name that two variables
share, as two ``static`` ones of different functions can, is not in the
table, and neither is a variable of another section, ``.rodata.str1.1``
or one a ``SEC()`` names.

The values are those of the signed artifact. A
``[[upatches.rodata]]`` table of the Beefile writes a variable at ``bpm
build``, and ``bpm config update`` writes it again and re-signs
(:doc:`/reference/formats/beefile`), so a setting changes without a
change to the script, and the programs and the script read the same
bytes. A setting in the text of the script changes only with a rebuild.

A upatch built without BTF has an empty table. A BTF or a ``.rodata``
that shirudo cannot find in the signed loader fails the script, with
``attach script: cannot read the BTF of its upatch`` or ``attach
script: cannot read the .rodata of its upatch`` in the journal.

.. _attach-script-owned-maps:

Own a map
---------

An entry that stays after its plan stops naming it is harmless in a map
of settings and wrong in a map whose entries allow something: an
address that the node gave up would stay allowed for as long as the
upatch is loaded. List such a map in ``owned``, and after a load or a
pass it holds the entries of the plan and no others:

.. code-block:: lua

   function attach(input)
   	local plan = { links = {}, maps = {}, owned = { "node_addrs" } }

   	for _, address in ipairs(node_addresses()) do
   		plan.maps[#plan.maps + 1] = {
   			map = "node_addrs",
   			key = address.bytes,
   			value = shirudo.u32le(address.ifindex),
   		}
   	end
   	return plan
   end

``owned`` is a list of map names, each once, under the rule of the
``map`` field. A map it names needs no entry in ``maps``: the plan
then empties it. A plan without the field owns no map.

Root shapes what the script reads, and so takes an entry out of an
owned map by undoing the state the script wrote it for. Own a map whose
entries allow, so that a missing entry refuses, and keep what refuses
in the signed tables of the upatch.

shirudo owns only a map that no BPF program writes, since a pass would
otherwise delete an entry that a program wrote after the script ran. It
refuses a plan that owns

- an array map, which holds every index and has nothing to delete,
- a hash or an LPM trie map without ``BPF_F_RDONLY_PROG``.

The target writes the entries of the plan first and then deletes every
other entry of the map, so an entry that the plan keeps is in the map
throughout. Only a map too full for the new entries loses the others
first. A program that runs during the pass can see an entry of the old
plan beside one of the new: the map changes entry by entry, never as a
whole.

A delete from a hash map frees the entry for the next insert while a
program that looked it up may still hold the pointer, and that program
then reads the bytes of another entry
(:doc:`/upatches/write/memory-consistency/hazards`). Copy a value that
a decision rests on before acting on it, or decide from whether the key
is there.

``status`` compares an owned map key by key: ``PlansApplied`` names one
that holds an entry its plan does not name, and counts an entry as
missing from an LPM trie that only answers it from a shorter prefix.
The delete is a ``BPF_MAP_DELETE_ELEM`` from shirudo's own task, which
the guards leave to it alone (:doc:`/internals/enforcement`).

.. _attach-script-labels:

Label files
-----------

A program that decides by policy bits reads them from the task or the
socket it runs for, and a task gets its bits from the files it executes
(:doc:`/internals/seal`). List those files in ``labels``, each with the
bit that an execution of it adds:

.. code-block:: lua

   function attach(input)
   	return {
   		links = {},
   		labels = {
   			{ path = "/usr/sbin/nginx", bit = 0x1 },
   			{ path = "/usr/sbin/php-fpm*", bit = 0x2 },
   		},
   	}
   end

Each label is a table of these fields:

.. list-table::
   :header-rows: 1
   :widths: 20 80

   * - Field
     - Value
   * - ``path``
     - An absolute path of at most 255 bytes that does not end in
       ``/``. Its last component may be a pattern.
   * - ``bit``
     - One of the 64 bits of a policy value, as the number with that
       bit alone set: ``0x1``, ``0x2``, ``0x4`` and so on up to
       ``2 ^ 63``.
   * - ``build_id``
     - Optional. The GNU build ID a file must have to get the bit, 1 to
       64 bytes as lower-case hexadecimal text, the form
       ``shirudo.build_id()`` returns. Without it the label is for
       whatever file the path names.

A plan has at most 1024 labels. Two labels may give one path two bits,
or one bit to two builds at one path. The same path and build ID with
the same bit twice fails the script, as does a label with another
field, a path of another form, a ``bit`` that is not one of the 64
numbers or a ``build_id`` of another form.

The programs read the bits from the maps ``shirudo_task_policy`` and
``shirudo_sock_policy``, which shirudo shares with a upatch whose
source declares them, normally by including ``policy.h`` after
``vmlinux.h`` and the libbpf headers: the generated loader reuses the
two pinned maps and creates no copies of its own. The header is
installed beside the shirudo BPF headers and also brings
``XATTR_POLICY``, the name of the xattr, for a program that reads it. A
source that declares only one of the two maps, or either with another
type, value size or flags, fails the build, and a plan with a label
fails for a upatch that declares neither. Signed BPF programs can write
the maps, so a program that enforces treats them as read-only by
contract. A upatch needs no XDP or tcx program for its labels.

In the last component of a path, ``*`` stands for any run of bytes and
``?`` for any one byte, and each may appear more than once. There are no
brackets and no escape, so a path cannot name a file with ``*`` or ``?``
in its name. A wildcard in a directory component, as in
``/opt/*/bin/app``, fails the script. The target matches a pattern
against its own directory each time it sets the labels:

.. list-table::
   :header-rows: 1
   :widths: 30 35 35

   * - On the target
     - A path without a wildcard
     - A pattern
   * - Which files are labeled
     - the file the path names, through any symbolic link
     - every regular file of the directory whose name matches
   * - A symbolic link
     - followed
     - not followed and not labeled; its target is labeled when its own
       name matches
   * - A directory, a device or a FIFO
     - labeled
     - not labeled
   * - With a ``build_id``
     - labeled when it is a regular file of that build
     - only the ones of that build
   * - Nothing to label
     - a warning in the journal at a load and at boot restore
     - the same

A label with a ``build_id`` is for one build of a program, the one a
rule was written against or the one that has a flaw:

.. code-block:: lua

   labels = {
   	{ path = "/usr/sbin/nginx", bit = 0x1 },
   	{ path = "/usr/sbin/nginx", bit = 0x4,
   	  build_id = "9512711d8b820c749301e4109ee03871a32a8404" },
   },

The target opens each file the path names, reads its build ID through
that descriptor and sets the bit where the two are equal. A file of
another build, a file that is no ELF file or has no build ID, and
whatever is no regular file get no bit from that label: they lack
nothing in ``status`` and bring no warning, since a script lists the
builds a program has on any node. The warning for a path that names no
file stays. A label without ``build_id`` beside it gives its own bit to
every build. With a pattern the target reads the build ID of every
regular file that matches, at a load, at boot restore, in each pass and
for ``status``, so keep such a pattern to a directory of few files.

The build ID is a note in the file. It tells the builds of a program
apart and authenticates nothing: root can write a file with any note.

The target ORs the bits into the ``security.bpf.shirudo.policy`` xattr
of each file at a load, at boot restore and in each reconcile pass, and
writes only a label that lacks a bit. A file that cannot be labeled is
a warning in the journal and fails nothing. It never clears a bit: a
path that a later plan stops naming keeps its label, and so does every
file after the upatch is unloaded.

The label is on the inode, not on the path. A package upgrade or an
editor leaves another inode at the path, without a label, and a file
can come to match a pattern after the load. The next reconcile pass
labels both, and ``shirudo-xdp-reconcile.timer`` starts a pass 60
seconds after the previous one. Until then ``status`` lists the file
under ``BinariesCovered``, as ``<upatch> on <path> (no policy label)``,
and gives the verdict ``degraded``. A path that names no file is not
listed, so one plan can list the paths a server has on several
distributions.

A task that started from the file before it had its label does not get
the bit afterwards, since a task takes its bits when it executes a
file. Root can give its own processes any bits, through a file system
it mounts whose executables carry the xattr, and decides which file a
path names. Let a bit restrict what a task may do, never exempt it from
a rule, and build the paths from the signed text of the script and its
settings, not from what a dump returns.

The ``tls-pqc-kex`` package lists its labels in the script.
``app-sandbox`` reads them from a ``.rodata`` variable that a generator
writes from the package's settings, so that ``bpm config update``
changes them without a new build (:doc:`/upatches/learn/examples`).

Export a log record
-------------------

The script that selects the devices can also report them. Name a second
global function in the ``export`` field of the manifest:

.. code-block:: c

   	.entrypoint = "attach",
   	.export = "export",

The target calls it each time the map export runs with an OTLP endpoint
(``shirudo upatch map --all``, which ``shirudo-map-export.timer`` starts
every 60 seconds) and sends the table it returns as the body of one log
record, the link record of :doc:`/reference/formats/map-export`:

.. code-block:: lua

   -- Each device, whether the rule selects it, and the links shirudo
   -- found on it.
   function export(input)
   	local found, devices = {}, {}

   	for _, link in ipairs(input.attached) do
   		if link.state ~= "away" then
   			local links = found[link.ifindex] or {}

   			links[#links + 1] = {
   				program = link.program,
   				state = link.state,
   				reason = link.reason,
   			}
   			found[link.ifindex] = links
   		end
   	end
   	for _, dev in ipairs(netdev.list()) do
   		devices[#devices + 1] = {
   			name = dev.name,
   			ifindex = dev.ifindex,
   			kind = dev.kind,
   			selected = netdev.known_as(dev, "uplink0"),
   			links = found[dev.ifindex] or {},
   		}
   	end
   	return { devices = devices }
   end

``input`` has these fields:

.. list-table::
   :header-rows: 1
   :widths: 26 74

   * - Field
     - Value
   * - ``input.schema``
     - ``1``
   * - ``input.programs``, ``input.rodata``
     - What the function that returns the plan gets.
   * - ``input.attached``
     - A list of the links shirudo found for the upatch, the rows
       ``upatch get`` prints under ``Device links`` and ``Uprobe links``
       (:doc:`/reference/cli/upatch-get`). Each has ``program``, the
       function name, ``state`` and, where the row has one, ``reason``.
       A link on a device has ``ifindex``; the ``ifindex`` of a link in
       state ``away`` is the index its device has in the other network
       namespace. A link into a file has ``file``, ``build_id``,
       ``offset`` and ``cookie`` and no ``ifindex``. The row of a link
       the plan does not name has neither ``program``, ``file`` nor
       ``build_id`` when shirudo cannot tell them.

When you write the function:

- It runs in a Lua state of its own, into which the sources loaded in
  their order. It can call every function of the script, the rule among
  them, and sees no value another run left behind.
- It reads the node as the function that returns the plan does,
  through ``netdev``, ``shirudo.nl_dump()`` and ``shirudo.build_id()``,
  under the budgets of `Know the limits`_.
- It returns a table of strings, numbers, booleans and tables, at most
  32 tables inside one another. shirudo writes it as a log decoder's
  table (:doc:`/upatches/write/decoders`): a table whose keys are 1 to
  n becomes an array, and the keys of any other table are sorted by
  their bytes, so the same table gives the same body, byte for byte.
- The body is at most ``map_export.log_record_max_bytes`` bytes as an
  OTLP value, 1048576 unless the config sets another.
- shirudo runs the function that returns the plan first, for the links.
  When either function fails, or the table is not one of the kind
  above, no record is sent: ``upatch map --all`` prints ``upatch map:
  the link record of <upatch> is not exported: its attach script
  failed`` and exits 1, and the journal has the error after ``attach
  script:``.

The record holds what the script read on the node, and root arranges
most of what a device reports. Use it to write and check a rule, not as
evidence: ``upatch get`` and ``status`` show the links shirudo holds.

Know the limits
---------------

A script runs with shirudo's authority in a Lua state without ``io``,
``os``, ``package``, ``require``, ``module``, ``debug``, ``jit``,
``ffi``, ``load``, ``loadstring``, ``dofile``, ``loadfile``,
``collectgarbage``, ``newproxy``, ``xpcall``, ``print`` and the pattern
functions of ``string``. It gets these budgets for one run:

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Limit
     - Value
   * - Instructions
     - 1000000, and 1000 more for each answer a dump returned. The
       export function gets 100 more for each link of
       ``input.attached``.
   * - Memory
     - 32 MiB
   * - Time
     - 30 seconds
   * - Dumps
     - 16, with 16 MiB of answers in all
   * - Build IDs
     - 16 calls of ``shirudo.build_id()`` that read a file
   * - Links
     - 65536 on devices and 1024 into files

A script that runs out of instructions, memory or time fails, and a
dump or a build ID past the limit raises an error. A script that raises
an error fails, with the error in the journal after ``attach script:``.

Write the script so that every run on the same devices returns the same
plan: ``status`` runs it too, and compares the plan with the links the
upatch has. A plan that changes from run to run shows as a difference
there, and makes each reconcile pass detach and attach.

Build and check it
------------------

#. Build the upatch:

   .. code-block:: console

      operator$ shirudo build uplink.bpf.c --keys-dir keys -o uplink.upatch

   The build fails when a source is missing, and when an XDP or a tcx
   program, or a uprobe or uretprobe program without a binary, has no
   script.

#. Read the script back from the artifact:

   .. code-block:: console

      operator$ shirudo upatch info uplink.upatch

   The ``Attach script:`` section lists the language, the function, the
   export function or ``none``, each source with its size and each
   program with its section.

Read the plan on a node
-----------------------

Once the upatch is loaded, ``upatch plan`` runs its script as a
reconcile pass does and prints the plan, without applying it:

.. code-block:: console

   target# shirudo upatch plan uplink

The report lists each link with its program, section, device index and
``on_refusal``, each link into a file with its offset, cookie, build ID
and path, each map entry with its key and value in hex, and each map
the plan owns. ``--json`` gives every key and value whole.
:doc:`/reference/cli/upatch-plan` has the columns and the keys.

``upatch plan`` prints what the script returns and does not check it
against the maps. An entry that a map does not take shows in ``status``
under ``PlansApplied`` and fails the next reconcile pass.

Check a changed rule away from the node
---------------------------------------

A script reads the node only through its netlink dumps and the build
IDs it asks for, so the answers to those are all it needs to run
somewhere else.

#. On a node that has the upatch loaded, record what the kernel answers
   the script:

   .. code-block:: console

      target# shirudo upatch plan uplink --record uplink.rec

#. Copy ``uplink.rec`` to the operator host. It holds the names and
   addresses of the node's devices, and each path the script asked the
   build ID of with the answer.

#. Change the script, build the upatch again, and run the script of the
   build over the recording:

   .. code-block:: console

      operator$ shirudo build uplink.bpf.c --keys-dir keys -o uplink.upatch
      operator$ shirudo upatch replay uplink.upatch uplink.rec

   The report is the plan the build would return on that node, in the
   layout of ``upatch plan``. Nothing is loaded and no kernel is asked,
   so the operator host needs no kernel support for shirudo.

A recording holds only the dumps its script made. A changed script that
makes another dump, such as one for the addresses when the recorded
script read the links alone, fails with ``nl_dump: the recording holds
no answer to this request``: record again with a script that makes that
dump. A build ID is the same: a path the recorded script did not ask
about fails with ``build_id: the recording holds no build ID of
<path>``. The replay opens no file, so the path need not exist on the
operator host. The plan is one for the recorded answers, and the node
may have changed since. :doc:`/reference/cli/upatch-replay` has the
output and the exit statuses.

What the target does with the plan
----------------------------------

The script runs once the kernel has verified the signature over the
loader whose data holds it, so an edited script never runs.

.. list-table::
   :header-rows: 1
   :widths: 24 76

   * - Operation
     - With the plan
   * - ``upatch load``
     - Writes each map entry, in the order of the maps and then of the
       keys. Then attaches each link, in the order of the programs and
       then of the ifindex, or of the file, build ID, offset and cookie
       of a link into a file, and pins it. It then runs the script a
       second time, removes each device link the second plan does not
       name and writes the map entries of the second plan. Then labels
       the files of that plan, in the order of the paths.
   * - Boot restore
     - The same with one run of the script and the files read in the
       root file system, except that a ``"fail"`` link whose path names
       no file of its build does not fail the restore: the file can
       have changed since the load, and a reconcile pass attaches the
       link once a file of its build is there.
   * - ``upatch reconcile``
     - Writes the map entries when a map lacks one, and labels the
       files that lack a bit. Then attaches the links the upatch lacks
       and removes the links the plan no longer names. After it attached
       a link, or for a plan with map entries, it runs the script a
       second time for the links of this pass and the map entries, as a
       load does.
   * - ``status``
     - Writes, labels and attaches nothing. Under ``PlansApplied`` it
       lists each difference between the plan and the links on devices,
       the count of links into files that the plan does not name, each
       map that lacks entries of the plan and each ``"skip"`` link a
       device refuses, and under ``BinariesCovered`` each file that
       lacks a link the plan has for its build, holds a build the plan
       has no link for, or lacks a policy bit of the plan.
   * - ``upatch get``
     - Writes and attaches nothing. Under ``Device links`` and ``Uprobe
       links`` it lists each link the plan names and each link the
       upatch has, with its state.
   * - ``upatch plan``
     - Writes and attaches nothing. It prints the links, the map
       entries, the owned maps and the labels of the plan, see
       `Read the plan on a node`_.
   * - ``upatch map --all``
     - Writes and attaches nothing. With an OTLP endpoint it hands the
       links to the export function of a script that names one, see
       `Export a log record`_.

A plan names a device by its index, and another device can have that
index by the time the link is made. The second run tells: a link whose
device the script does not select on the node as it is then comes off
again, and the map entries of the second plan are written over those
of the first. A script that fails in its second run confirms no link, so a load
is undone and refused, and a pass removes the links it attached. Write
the script so that two runs on the same devices return the same plan.

:doc:`/upatches/write/attach-kinds` gives what each refusal of a device
does and what each operation does with a script that fails.

Next steps
----------

- :doc:`/reference/cli/upatch-reconcile` for the pass that follows
  device changes.
- :doc:`/reference/cli/upatch-plan` for the plan of a loaded upatch.
- :doc:`/reference/cli/upatch-replay` for the plan of a build over a
  recording.
- :doc:`/reference/formats/upatch-format` for the signed section that
  holds the script.
- :doc:`/operate/run/read-status` for the reasons ``PlansApplied`` gives.
