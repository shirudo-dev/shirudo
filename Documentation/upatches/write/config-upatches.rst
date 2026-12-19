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
the package's other upatches. ``bpm uninstall``, a key purge and a tree
leave unload configs first, and ``bpm tree append`` publishes the
``add`` of a package's configs after its other upatches and their
``delete`` before them. A config in another package than its base
therefore needs the base's package installed or appended first, and its
own removed first.

A config whose base is not there goes with it:

- Boot restore leaves out a base whose uprobe target is missing or is
  another build. Its configs are left out with it: their archives are
  removed and ``status`` reports each as not restored, ``base not
  loaded``, until the next boot. Load the base and then the configs
  again.
- A tree sync that skips the ``add`` of a base for its attach target
  skips the ``add`` of a config of that base too, and records it as
  ``skipped: base not loaded`` (:doc:`/reference/formats/upatch-tree`).

.. _upgrade-a-base:

Upgrade a base
--------------

The upgrade of a base whose configs ship in another package goes
through the configs. ``bpm upgrade`` of the base's package starts with
the unload of the old base, which ``base_in_use`` refuses while a
config is loaded. Uninstall the configs' package, upgrade the base's
package, and install the configs' package again. The repository timer
does not take these steps: it stops at the base every minute and holds
back the packages after it (:doc:`/operate/run/deliver-packages`).

A tree takes the same order, as four appends:

#. ``bpm tree append --op delete`` of the configs' package.
#. ``bpm tree append --op delete`` of the old version of the base's
   package.
#. ``bpm tree append`` of the new version of the base's package.
#. ``bpm tree append`` of the configs' package.

A node that syncs past the first append and not yet past the last runs
with the slots empty, or without the base, and an empty slot means to
the base what its author chose: for ``app-sandbox``, no restriction. The
appends can follow one another before any node syncs, and a node that
then syncs once passes through that window within the one sync. A
delete of the base while its configs are loaded gives every node an
operation it refuses with ``base_in_use``, and the sync stops there.

An example
----------

``app-sandbox`` of :src:`upatches/app-sandbox/` is a base with eight
slots: its programs restrict the tasks of each sandbox by the rules
they find in the slots of ``sandbox_slots``, slot k for the sandboxes
of policy bits 8k to 8k + 7 that its rules name, and a sandbox no slot
names in nothing. The
rules of slot 0 are the config upatch ``app-sandbox-policy``, a
separate package in :src:`upatches/app-sandbox/policy/`, so that a
new version of the rules replaces the old one on a target while the
programs stay attached; slots 1 to 7 take the rules of one application
each. :src:`upatches/app-sandbox/sandbox.h` declares
the layout of the rules for both, and :doc:`/upatches/learn/examples`
describes the two packages.
