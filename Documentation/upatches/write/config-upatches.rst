..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Explanation
:audience: upatch authors, operators

Config upatches
===============

A upatch whose programs need settings that change more often than the
programs do, a list of modes or limits per site, takes them from config
upatches. The programs ship once in a base upatch, and each config is a
separate upatch that carries only values: signed, loaded, unloaded,
measured and restored at boot as any upatch is, without a program to
verify or attach.

The base and its slots
----------------------

The base declares an outer map, a ``BPF_MAP_TYPE_ARRAY_OF_MAPS`` with
``__u32`` keys. Its inner map template is what libbpf makes of a config's ``.rodata``: an array of one
element whose value is the config's settings, with
``BPF_F_RDONLY_PROG | BPF_F_MMAPABLE``. The kernel puts a map into a
slot only when its type, its key and value sizes and its flags match
the template.

.. code-block:: c

   struct policy_config {
           __u32 mode;
           __u32 limit;
   };

   struct config_inner {
           __uint(type, BPF_MAP_TYPE_ARRAY);
           __uint(max_entries, 1);
           __type(key, __u32);
           __type(value, struct policy_config);
           __uint(map_flags, BPF_F_RDONLY_PROG | BPF_F_MMAPABLE);
   };

   struct {
           __uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
           __uint(max_entries, 4);
           __type(key, __u32);
           __array(values, struct config_inner);
   } policy_slots SEC(".maps");

A program looks the slot up, then the one element of the map it finds
there:

.. code-block:: c

   __u32 slot = 0, zero = 0;
   const struct policy_config *cfg;
   void *inner;

   inner = bpf_map_lookup_elem(&policy_slots, &slot);
   if (!inner)
           return 0;
   cfg = bpf_map_lookup_elem(inner, &zero);

A program cannot list the slots of a map of maps, so the base and its
configs agree on the keys. The base decides what an empty slot means,
and an empty slot reads two ways. Before the first config is loaded the
lookup of the slot returns ``NULL``. After a config's unload the slot
holds an empty map of the config's shape, and the value the program
finds there is all zeros. The base treats zeros as no config, as it
treats ``NULL``; either can come between two runs of the program. The
unload cannot take the map out of the slot: ``lsm/bpf`` refuses
``BPF_MAP_DELETE_ELEM`` to every userspace caller, shirudo included.

The name of the outer map is the name the base pins it under, in
``maps/<map>`` of its pin directory, so it is at most 15 characters of
letters, digits and ``_``, and does not start with ``obs_i_``
(:doc:`maps-arenas-serializers`).

The config
----------

A config is a ``.bpf.c`` with the settings as ``const volatile``
globals and no program:

.. code-block:: c

   const volatile struct policy_config config = {
           .mode   = 7,
           .limit  = 42,
   };

``shirudo build --config-base``, or a ``[upatches.config]`` table in a
Beefile, names the base, its outer map and the key of the config's slot
(:doc:`/reference/cli/build`, :doc:`/reference/formats/beefile`). The
helper refuses an object with a program or without ``.rodata``. The
binding is in the signed ``UCFG`` section
(:doc:`/reference/formats/upatch-format`), so the slot a config fills
is the one its signer chose. ``[[upatches.rodata]]`` entries generate
the values as they do for any upatch.

Load, unload and order
----------------------

``upatch load`` puts a config into its slot only when the base is
loaded and is no config itself, the base and the config each have one
signer and it is the same key, the base pins the outer map, the key
lies within it, and the slot is empty; each refusal has its category
(:doc:`/reference/failure-categories`). Several configs can fill
several slots of one base, one config per slot. To replace a config,
unload it and load the other: the unload puts the empty map into the
slot first, so the base reads zeros between the two.

A base stays loaded while a config of its is: its unload is refused
with ``base_in_use``, and so are the purge of its key and a tree leave
that would take it before its configs. Upgrading a base means unloading
its configs, then the base, and loading them again in the other order.

The commands that load several upatches put configs after the others:
boot restore after every other archived upatch, ``bpm install`` after
the package's other upatches. ``bpm uninstall`` and a key purge unload
configs first. A config in another package than its base therefore
needs the base's package installed first, and its own removed first.
