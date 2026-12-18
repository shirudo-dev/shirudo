..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: How-to
:audience: upatch authors

Publish a package
=================

Publishing makes a package reachable for targets in two ways. ``bpm
push`` puts it into an OCI repository and adds it to the registry's
signed index, for targets that install packages by name. ``bpm tree
append`` adds its tree entries to a upatch tree, for targets that follow
the tree without naming anything. The registry only transports: targets
verify the operator's signatures on the index, the tree and every upatch.

Before you begin
----------------

- An operator host with the operator package installed, or a checkout
  with ``shirudo-build`` on the path, as :doc:`/reference/cli/build`
  describes.
- The signing key whose certificate your targets trust, in a key
  directory. The same key signs the upatches, the index and the tree.
- A package directory with a Beefile, as :doc:`/reference/formats/beefile`
  describes, whose
  upatches you have tested, as :doc:`/upatches/test/testing` describes.
- Push access to an OCI registry that meets
  :ref:`registry-requirements`. shirudo reads credentials from
  ``BPM_OCI_USERNAME`` and ``BPM_OCI_PASSWORD``, ``BPM_OCI_BEARER_TOKEN``,
  ``REGISTRY_AUTH_FILE`` or the Docker configuration, and an extra CA
  from ``BPM_OCI_CA_FILE``. :doc:`/reference/environment` lists them.

Build the package
-----------------

1. Build and sign the package:

   .. code-block:: console

      operator$ shirudo bpm build <package-dir> --version <version> \
          --keys-dir <keys-dir>

   ``<package-dir>`` holds the ``Beefile``; pass ``--file <file>`` for a
   Beefile with another name. ``<version>`` is the new version and
   ``<keys-dir>`` your key directory. The command prints the path of
   ``<name>-<version>.bee``, which it writes into the current directory.

   Targets order versions by their numeric ``major.minor.patch`` and
   upgrade to the highest, and the signed index refuses a version it
   already lists with other content. Give every build that leaves the
   operator host a new version.

2. Read the package back:

   .. code-block:: console

      operator$ shirudo bpm info <name>-<version>.bee
      operator$ shirudo bpm info upatches <name>-<version>.bee --all

   The first command prints the ``README.md`` the package carries, the
   second its load and unload artifacts. ``shirudo bpm key fingerprint
   <name>-<version>.bee`` prints the fingerprint of the signing
   certificate the package carries.

Push it to a repository
-----------------------

3. Push the package and add it to the signed index:

   .. code-block:: console

      operator$ shirudo bpm push <name>-<version>.bee \
          oci://<registry>/<namespace>/<name> --keys-dir <keys-dir>

   ``<registry>`` is the registry's host and ``<namespace>/<name>`` the
   repository, without a tag. The command uploads the package as an OCI
   artifact, attaches the package's certificate to it as a referrer, adds
   the version with the package's digests to the index at
   ``<namespace>/bpm-index:stable`` in the same registry, signs the index
   with your key, and tags the package with its version: the objects
   on the left of Figure 1. The index namespace is the package
   repository path without its final name. It prints the pushed
   reference and the manifest's digest,
   ``oci://<registry>/<namespace>/<name>:<version> sha256:<digest>``;
   ``bpm config update`` takes that digest to build on the package.

   The first package of a namespace needs ``--new-index``: ``bpm push``
   refuses a namespace without an index otherwise, so that a registry that
   hides the index cannot have you sign one without the packages it
   listed. ``--new-index`` is refused where an index exists.

   Without ``--keys-dir``, or ``--index-cert`` and ``--index-key``, the
   command pushes the package and moves the version tag, but leaves the
   index unchanged and does not check that the version is new. Targets
   that install by name do not see such a push.

4. Verify that the registry serves the package:

   .. code-block:: console

      operator$ shirudo bpm info oci://<registry>/<namespace>/<name>:<version>

   The command downloads the package and prints its ``README.md``.

Append it to the tree
---------------------

5. Publish the package's ``[upatches.tree]`` entries as ``add``
   operations:

   .. code-block:: console

      operator$ shirudo bpm tree append <name>-<version>.bee \
          oci://<registry>/<namespace>/<tree> --tree-id <tree-id> \
          --keys-dir <keys-dir>

   ``<tree>`` is the tree's repository. Without a publication there,
   the append starts the tree; ``shirudo bpm tree create`` publishes one
   without operations beforehand, where targets are to follow the tree
   before it holds any. The command fetches the publication at
   ``<tree>:stable`` and, when that is a head, the open segment it
   names, and verifies their signatures against your certificate. For
   every entry it checks that the artifact is a load directive whose
   upatch name equals the entry's ``id``, pushes
   the artifact as a separate OCI artifact, and appends an operation
   with the entry's selector and, when the entry has one, its ``fixes``
   list. It also pushes the package's unload directive of that build,
   tagged ``unload-<id>-<hex>``, so that a merged tree can delete the
   ``add`` without the package. It then writes the open segment's next
   generation, which names the publication it read as its parent,
   without a signature, signs a head after it that names it, and prints
   the tree's reference and the new head's digest. Every earlier
   operation of the open segment goes into its new generation as it was,
   its ``fixes`` included.

   A repository without a publication starts a new tree at generation 1,
   with the id ``--tree-id`` gives, else the package name at ``stable``
   and ``<package>-<reference>`` at another reference, so that a canary
   tree has a different id. To extend an existing tree, ``--tree-id``
   must name the id it has, from your own records: a registry that serves
   another tree your key signs at that reference is refused. ``--reference
   <ref>`` publishes to another tag than ``stable``, such as a canary
   tree.

6. To withdraw an entry, publish its unload directive as a ``delete``:

   .. code-block:: console

      operator$ shirudo bpm tree append <name>-<version>.bee \
          oci://<registry>/<namespace>/<tree> --tree-id <tree-id> \
          --keys-dir <keys-dir> --op delete

   Nothing is ever removed from the tree: a ``delete`` is a new operation
   after the ``add``, and carries no ``fixes``. To replace a loaded
   upatch with a new build of the same name, append the ``delete`` of the
   old package first and the ``add`` of the new one after it, since a
   target cannot load a second upatch under a name that is already
   loaded.

   The ``delete`` carries the selector of the entry, the same as the
   ``add``, and reaches every target of the tree that matches it. A
   target evaluates a selector once, against the kernel it runs then.
   To publish builds for a new kernel and move the targets of a tree to
   them, follow :ref:`upgrade-kernel-tree`.

``tree append`` refuses an ``add`` whose XDP programs select a device
class that another upatch of the tree selects on the same nodes, since a
device runs one native XDP program and the second load would stop every
such node's ``tree sync``. Give each class to one upatch, give the two
entries selectors that exclude each other, such as different values of
one label, or append the ``delete`` of the earlier upatch first.
:doc:`/reference/cli/bpm-tree-append` has the exact rule.

Change a package's configuration
--------------------------------

A target reads no settings of a package. What a package lets you set is
data in its signed upatches. Each ``[[upatches.rodata]]`` entry of the
Beefile turns an input file, such as the ``watch.list`` of
``kernel-obs``, into the value of a ``const`` variable
(:doc:`/reference/formats/beefile`). ``bpm config update`` builds the
next version of the package with other inputs, without compiling it:

1. Write the new input file.

2. Build the next version on the version you published:

   .. code-block:: console

      operator$ shirudo bpm config update \
          --base-package <name>-<version>.bee --version <next-version> \
          --rodata-input <input>=<path> --keys-dir <keys-dir>

   ``<input>`` is the input's file name up to the first dot, ``watch``
   for ``watch.list``, and ``<path>`` your file. ``<next-version>`` is
   greater than ``<version>``. The command runs the Beefile's ``update``
   command for each input, signs each upatch with such an input again,
   with a new unload directive, and prints the path of
   ``<name>-<next-version>.bee``, which it writes into the current
   directory.

   For a base package in a registry, pass its reference and the digest
   ``bpm push`` printed for it, ``--base-package
   oci://<registry>/<namespace>/<name>:<version> --base-digest
   sha256:<digest>``. Without ``--file``, the command runs the Beefile
   and the updater that the base package carries, on the operator host.
   ``--file <package-dir>/Beefile`` runs those of your package directory
   instead.

3. Push the new version, as `Push it to a repository`_ says. Targets
   that installed the package upgrade to it at the next run of their
   timer. For the tree, append the ``delete`` of the old version and
   then the ``add`` of the new version, as `Append it to the tree`_
   says.

The value has to fit the variable, whose size the compiled object fixes.
For a list that needs more room, ``kernel-obs``'s updater fails with
``trie needs <n> nodes; object holds <m>``, and ``bpm config update``
with ``converter failed for .rodata symbol <symbol>``. Such a list needs
a new build. For ``kernel-obs``, run ``make lists`` in the package
directory after you edit the list, which sizes the variables for it, and
build the package with ``bpm build``.

Merge trees
-----------

A target follows one tree. To give a group of targets the upatches of
several trees, such as a base tree and a network tree, publish a merged
tree that takes its operations from those trees, its sources, and have
the targets follow it as any other tree. Name each source by its
repository and tree ID:

.. code-block:: console

   operator$ shirudo bpm tree create oci://<registry>/<namespace>/<merged> \
       --tree-id <merged-id> --keys-dir <keys-dir> \
       --merge-from oci://<registry>/<namespace>/<tree>#<tree-id> \
       --merge-from oci://<registry>/<namespace>/<other>#<other-id>

Every source has to be published at the same reference as the merged
tree, ``stable`` unless you give ``--reference``, and signed by your
key. After each append to a source, bring the merged tree up to date:

.. code-block:: console

   operator$ shirudo bpm tree merge oci://<registry>/<namespace>/<merged> \
       --tree-id <merged-id> --keys-dir <keys-dir>

The run copies into the next generation what the sources hold and
deletes what they no longer hold. When the merged tree holds it all
already, the run publishes no generation and prints no line. Until it
runs, the merged tree lags its sources. It fails before it publishes
anything when two sources hold a upatch for a node both select, and not
the same operations of it. Delete the upatch from one of them, or narrow
its selector. ``bpm tree append`` refuses a merged tree: append to a
source instead. :doc:`/reference/cli/bpm-tree-merge` has the exact rules.

Back out a bad version
----------------------

No command takes a version out of the signed index or an operation out
of a tree. You back out a bad version with a newer publication.

In a repository, push a version greater than the bad version:

1. Build the last good source, or a fixed source, under a greater
   version:

   .. code-block:: console

      operator$ shirudo bpm build <package-dir> --version <next-version> \
          --keys-dir <keys-dir>

   ``<next-version>`` is greater than the bad version.

2. Push it, as `Push it to a repository`_ says.

``bpm upgrade`` installs only a version greater than the installed
version, so the index cannot take a target back to an earlier version.
At its next run, 60 seconds after the previous run ended,
``shirudo-bpm-repo-update.timer`` upgrades each target that has the
package installed: it unloads the bad version with its own unload
directives and loads the new version. Where the bad version failed to
load, the upgrade loaded the version before it again, stopped the run at
that package and tried again at each run since. That target, too, takes
the new version at its next run. The index still lists the bad version,
and ``bpm install <source>/<name>@<version>`` installs it by its number.

In a tree, append the ``delete`` of the bad build and then the ``add`` of
a good build:

1. Publish the bad build's unload directive, from its package:

   .. code-block:: console

      operator$ shirudo bpm tree append <name>-<bad-version>.bee \
          oci://<registry>/<namespace>/<tree> --tree-id <tree-id> \
          --keys-dir <keys-dir> --op delete

2. Append the good build, as `Append it to the tree`_ says:

   .. code-block:: console

      operator$ shirudo bpm tree append <name>-<next-version>.bee \
          oci://<registry>/<namespace>/<tree> --tree-id <tree-id> \
          --keys-dir <keys-dir>

For a merged tree, append both to the source that holds the bad build,
then run ``bpm tree merge``.

A target that loaded the bad build unloads it at its next sync and loads
the good build. A target on which the bad build failed to load is still
at its ``add``. Its sync stops there, tries the load again every minute
and never reaches the ``delete``.
:doc:`/operate/troubleshoot/troubleshooting` gives the causes under
``upatch_install``. Remove the cause on such a target, or move the
target to another tree, which unloads what the old tree loaded.
:doc:`/concepts/upatch-trees` says how a target leaves a tree.

Append a new build to a canary tree, at another ``--reference``, before
you append it to the tree most targets follow.

Publish every shield at once
----------------------------

A shield is a package whose Beefile has an ``[upatches.tree]`` entry,
one that a tree can take. :src:`tools/put-shields` runs steps 1 and 3
for every shield of the checkout, so that one namespace lists them all
before you choose which to append:

.. code-block:: console

   operator$ tools/put-shields --version 1.0.0 --keys-dir <keys-dir> \
       --new-index oci://<registry>/<namespace> >append.sh
   put-shields: pushed oci://<registry>/<namespace>/cve-2025-71093-e1000-tbi-detector:1.0.0 sha256:b751...
   put-shields: pushed oci://<registry>/<namespace>/cve-2026-31675-netem-detector:1.0.0 sha256:f369...
   put-shields: pushed oci://<registry>/<namespace>/cve-2026-63984-rpl-detector:1.0.0 sha256:23c4...

It builds every ``Beefile`` and ``*.bee`` under :src:`upatches/` that has
an ``[upatches.tree]`` entry, or, when you name Beefiles and directories
after the namespace, those Beefiles and the ones under those
directories, each once, and pushes each package to
``oci://<registry>/<namespace>/<package>``. A build finds the checkout's
BPF headers, and a package that brings no ``vmlinux.h`` builds against
``vendor/linux/vmlinux.h`` of the checkout. Each entry of
``<namespace>/bpm-index:stable`` then names a shield's repository,
version and digests. Give ``--new-index`` for a namespace that has no
index, and a new ``--version`` for every run after the first: ``bpm
push`` refuses a version the index lists with other content, and a new
build has other content. ``SHIRUDO`` names the ``shirudo`` binary, and
the ``BPM_OCI_*`` variables reach the registry as they do for ``bpm
push``.

Keep the version short. A member path of a package,
``<package>-<version>/upatches/<upatch>.unload.upatch``, holds at most 99
bytes, which leaves the kernel-cve detectors 8 characters of version:
past that, ``bpm build`` fails with ``File name too long``.

It reports each push on standard error and writes to standard output,
for each shield, the ``tree append`` command that takes it from the
registry by its reference and manifest digest, with the tree left to
fill in:

.. code-block:: console

   operator$ cat append.sh
   shirudo bpm tree append oci://<registry>/<namespace>/cve-2025-71093-e1000-tbi-detector:1.0.0 --package-digest sha256:b751... oci://<registry>/<tree> --tree-id <tree-id>
   shirudo bpm tree append oci://<registry>/<namespace>/cve-2026-31675-netem-detector:1.0.0 --package-digest sha256:f369... oci://<registry>/<tree> --tree-id <tree-id>
   shirudo bpm tree append oci://<registry>/<namespace>/cve-2026-63984-rpl-detector:1.0.0 --package-digest sha256:23c4... oci://<registry>/<tree> --tree-id <tree-id>

Run the lines of the shields you choose with your tree's repository and
id, and ``--keys-dir``. The digest decides which package is appended:
the registry can point the tag at another package your key signed, and
``tree append`` refuses one whose manifest has another digest.

``--catalog <file>`` also writes the shields it pushed, with their fixes
and selectors, for the keepalive backend to list as available
(:doc:`/operate/backend/run/jobs/shields-put`). When a build or a push
fails, the file holds the shields pushed before it: load it, and push
the rest under the same version, naming their Beefiles.

.. _publishing-retention:

Segments and registry retention
-------------------------------

A tree grows as a chain of segments. ``<tree>:stable`` names the head,
a publication without operations that names the open segment, which
holds the newest operations. Each ``tree append`` writes the open
segment's next generation, which it tags ``segment-<hex>`` by its
digest, and then signs a head that names it: the head's signature
covers the segments through the digests it names, so no segment carries
one. When it seals a segment it also writes the tree's snapshot, the
operations still in effect where the sealed segment ends, tagged
``snapshot-<hex>``. The segment it starts names the snapshot by digest,
and a target that joins the tree walks back to that segment and fetches
the snapshot in place of the segments before it. Once
the open segment holds 64
operations, or the number ``--segment-ops`` gives, ``tree append`` seals
it, tags it ``segment-<k>`` and publishes the new operations as the next
segment. Figure 1 shows the namespace this leaves, without the snapshot
manifests, and :doc:`/reference/cli/bpm-tree-append` the exact rule.

.. figure:: /images/reference-tree-registry.svg
   :alt: One registry namespace holds a package repository with its
         package manifest and certificate referrer, the bpm-index
         repository whose signed index document pins the package
         manifest and archive by digest, and the tree repository. In the
         tree, the sealed segments tagged segment-1 with seq 1 to 64 and
         segment-2 with seq 65 to 128, the open segment tagged
         segment-hex with seq 129 to 150, each hold a document, and the
         head tagged stable, which holds no operations and names no
         snapshot, holds a signed document and its signature.
         Each names the segment before it by
         base.segment_manifest_digest. The
         operations pin artifact manifests tagged upatch-id-payload16.
         Superseded heads are untagged and may be collected. A node at
         seq 70 walks back from stable through the open segment to
         segment-2 by digest and then applies seq 71 to 128 and 129 to
         150, oldest first.

   Figure 1. A namespace after ``bpm push`` and ``bpm tree append``, with
   a target at seq 70 that is behind.

Keep the tags: ``:<version>``, ``bpm-index:stable``, ``stable``,
``segment-*``, ``snapshot-*``, ``upatch-*`` and ``unload-*``. A target
fetches packages, segments, snapshots and artifacts by digest, so
a retention policy that prunes old tags, or a registry that then deletes
untagged manifests, removes an object a target may still have to fetch:
``bpm tree sync`` then refuses rather than skip it, and an install or
upgrade fails. ``bpm tree append`` reads the open segment and the
snapshot it names at every append, and fails without them. Each append
adds one ``segment-<hex>`` and one ``snapshot-<hex>`` tag, which these
patterns keep. ``bpm tree merge`` finds the unload directive of an
``add`` by its ``unload-*`` tag, and fails without it where a merged
tree has to delete that ``add``. A
superseded head or index, which the next append or push took the tag
from, may be collected.

An ``add`` whose XDP programs select a device class makes ``tree
append`` fetch every sealed segment, so its class check covers the whole
tree. Expect three fetches per sealed segment for such an ``add``, its
manifest, document and signature; any other operation fetches none.

What a target does with them
----------------------------

A target learns its repositories, their index certificates and the tree
it follows from its signed config image.
:doc:`/operate/run/deliver-packages` shows the setup.

For a package by name, ``shirudo bpm repo update`` fetches the index and
verifies its signature. ``shirudo bpm install <source>/<name>`` checks the
package's manifest and archive against the digests in the index, refuses
a package whose ``cert.der`` has another public key than the target's
``/var/lib/shirudo/keys/cert.der``, and loads every
``upatches/*.upatch`` of the package, each one measured. The
``shirudo-bpm-repo-update.timer`` runs ``bpm repo update`` and then
``bpm upgrade`` at boot and a minute after each run, so a pushed version
reaches the targets that have the package installed within minutes.

For the tree, ``shirudo-bpm-tree-sync.timer`` runs ``bpm tree sync``
every minute. It fetches the publication, verifies the signature, the tree
id and the chain of parent digests, and goes through the operations it has
not seen in order. For each one whose selector matches, it fetches the
artifact once, checks its payload digest, name and kind against the
operation, loads or unloads it, and measures the operation. An operation
whose selector does not match is passed over for good.

The kernel verifies the signature of every upatch at load in either case,
whatever the registry served.

Next steps
----------

- :doc:`/reference/formats/bpm-formats` for the index
- :doc:`/reference/formats/upatch-tree` for the tree
  documents
- :doc:`/concepts/upatch-trees` for what a tree, a snapshot and a
  merged tree are
- :doc:`/operate/run/deliver-packages` to configure targets
- :doc:`/operate/run/attest` to verify what targets loaded
