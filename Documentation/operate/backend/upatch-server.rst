..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: How-to
:audience: Operators

Run the upatch service
======================

The upatch service of :src:`tools/backend/servers` works on the
upatches you have published for a tree to carry, each a
``[upatches.tree]`` entry of a package in the registry. It does two
things with them, through an API that takes a token for every call:

- It keeps the catalog of your upatches: for each version of a upatch,
  its description, the advisories it fixes and where its package is
  published.
- It publishes trees. It creates a tree, and adds a upatch of the
  catalog to a tree or deletes one from it, by running ``shirudo bpm
  tree create`` and ``shirudo bpm tree append`` with a signing key it
  holds. It also publishes merged trees, which take their operations
  from other trees of the tenant, by running ``shirudo bpm tree merge``
  after each change to one of those. It tells the tree service where each tree is
  (:doc:`tree-server`), so that you go on to bind groups and nodes
  there.

:doc:`/reference/formats/upatch-service` gives its messages. The
catalog's table, :doc:`shields-put` and :doc:`xtop` call such a upatch
a shield.

The service holds a BPF signing key for each tenant. A target admits
whatever that key signs, a upatch as well as a tree
(:doc:`/security/threat-model`, R30): the host the service runs on is
an operator host, and whoever can read its keys directory can sign for
the tenant's targets. An operator's token allows less. Under it the
service signs trees at the tenant's place in the registry, and
operations made from packages the tenant's catalog names, which a
target loads only when a key it admits signed them.

The service is an example, like the rest of the backend. Only operators
call it: keep its listener off the network the nodes are on.

upatches, versions and tenants
------------------------------

A upatch has an ``id``, the ``id`` of the entry in its package's
Beefile (:doc:`/reference/formats/beefile`). The catalog holds one
record for each version of it you put:

.. list-table::
   :header-rows: 1
   :widths: 22 78

   * - Member
     - What it says
   * - ``reference``
     - Where the package is: ``oci://<registry>/<repository>:<version>``,
       as ``shirudo bpm push`` prints it. Its last path component is
       the package and its tag the version.
   * - ``manifest_digest``
     - The digest of the package's manifest, which ``bpm push`` prints
       after the reference. ``shirudo bpm tree append`` takes a
       published package by the two.
   * - ``fixes``
     - The advisories the upatch fixes, as the entry's ``fixes`` has
       them.
   * - ``selector``
     - The entry's selector. The catalog copies it and never evaluates
       it: the nodes a tree operation applies to are the ones the
       package's own selector matches.
   * - ``description``
     - A line of text for whoever chooses a upatch.

Every record belongs to a tenant, which the caller's token names. A
call reads and changes the records of its tenant only, and the upatches
of two tenants may have the same ``id``. The policy gives each tenant a
namespace, a path under the service's registry, and the service takes a
record only when its package is under that path.

A version of a upatch has one reference. Putting the version again
with the same reference replaces its record, which is how you correct a
description or record a package you pushed again. Putting it with
another reference is refused with status 409 until you delete the
record.

Trees
-----

A tree the service publishes has a name of lowercase letters and
digits, with single ``.``, ``_`` or ``-`` between them, at most 63
bytes. The name is the tree's ID, and the service publishes the tree at
``oci://<registry>/<namespace>/trees/<name>`` under the tag ``stable``,
signed with the tenant's key. Two tenants may have a tree of the same
name: each is in its tenant's namespace, under its tenant's key.

Creating a tree publishes its first generation, without operations, and
stores the tree's record with the tree service, as ``PUT
/v1/trees/<tree-id>`` there would. A node bound to a group on that tree
joins it and loads nothing. Each upatch you add is one ``add``
operation and each one you delete one ``delete`` operation
(:doc:`/reference/formats/upatch-tree`). A tree holds one version of a
upatch: to move a tree to another version, delete the upatch and add it
again. A delete is made from the package the upatch was added from,
whatever the catalog says of the upatch by then.

The service publishes what it has a record of. It keeps, in
``shirudo.upatch_changes``, the publication it made last for each tree
and the upatches the tree holds. Before every change it reads the
tree's reference with ``shirudo bpm tree show``, and it goes on only
when the reference holds that publication, which the append then
extends and no other (``bpm tree append --parent-digest``). A tree you
also append to by hand is no longer the service's: see `When a tree no
longer takes a change`_.

Build it
--------

The crate needs the Rust release ``rust-toolchain.toml`` names, CMake
and a C compiler, which its TLS library builds with.

.. code-block:: console

   $ cd tools/backend/servers
   $ cargo build --release --locked

The binary is ``target/release/upatch-server``. The same build makes
``enroll-server`` (:doc:`enroll-server`) and ``tree-server``
(:doc:`tree-server`). The service runs ``shirudo`` and its helper
``shirudo-build`` from the operator package, which have to be on its
host (:doc:`/start/install`).

Give it a signing key
---------------------

Each tenant has a keys directory with ``signing_key.pem``, mode
``0600``, and ``cert.der``, as ``shirudo genkey`` makes one. The user
the service runs as must be able to read both, and no one else the
key.

A tenant's targets verify a tree against the BPF signers of their
config image, so the key has to be one of them
(:doc:`/operate/maintain/keys`):

- The key you sign upatches with. The service's host then holds the
  key of everything those targets load.
- A key of its own, which the config image vouches for. Targets admit
  it for upatches as well, since a signer has no narrower role, but you
  can revoke it without touching the key your packages are signed with.

Two tenants whose policy entries name the same keys directory trust
each other: a tree of one verifies on the targets of the other.

Serve tenants the policy does not name
--------------------------------------

Where the tree service makes a tenant at an account's first login
(:doc:`tree-server`), nobody writes that tenant into this policy. With
``provision``, the service gives each tenant the policy does not name a
namespace and a key of its own:

.. code-block:: json

   {"provision": {"keys_root": "/var/lib/upatch/keys",
                  "namespace_root": "tenants"}}

The tenant ``github-583231`` then has the namespace
``tenants/github-583231`` and the keys directory
``/var/lib/upatch/keys/github-583231``. At the tenant's first call the
service makes that directory, with mode 0700, and runs ``shirudo
genkey`` into it, once. The service's user must be able to create
directories under ``keys_root``.

The key never leaves the service. The tenant reads its certificate with
``shirudo backend upatch certificate --output cert.der``, which is
``GET /v1/certificate``, and makes it a BPF signer of its config image
(:doc:`/operate/maintain/keys`): the tenant's targets then load what
that key signed. A tenant that uses this has no signing key of its own
for its trees, and whoever reads ``keys_root`` signs for every such
tenant (:doc:`/security/threat-model`, R30).

The service makes a key for every tenant a token it accepts names, so
with ``provision`` the tenants it serves are those your issuer names,
or, with ``tokens.tenant_from`` ``members``, those of
``shirudo.tenant_members``. Registry access is yours to arrange: the
tenant needs push on ``<namespace_root>/<tenant>`` for its packages,
and the service on ``<namespace_root>/<tenant>/trees/``.

Write the policy
----------------

.. code-block:: json

   {"limits": {"per_ip_burst": 600, "per_ip_per_minute": 600,
               "command_timeout_s": 120},
    "tokens": {"issuer": "https://issuer.example.com",
               "audience": "shirudo-upatch",
               "keys_file": "/etc/upatch/keys.json",
               "max_lifetime_s": 3600,
               "leeway_s": 60},
    "registry": "registry.example.com",
    "tenants": {"acme": {"namespace": "acme",
                         "keys_dir": "/etc/upatch/keys/acme"},
                "globex": {"namespace": "customers/globex",
                           "keys_dir": "/etc/upatch/keys/globex"}}}

The service refuses a policy file with a key it does not know or a key
given twice.

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Key
     - Value
   * - ``limits.per_ip_burst``, ``limits.per_ip_per_minute``
     - Requests one source address may make at once, and how many it
       regains each minute. Default 600 and 600. An IPv6 address counts
       by its /64.
   * - ``limits.command_timeout_s``
     - How long one run of ``shirudo`` may take, 1 to 900 seconds.
       Default 120. An append fetches a package and pushes a
       publication within it. A run that takes longer is killed with
       every process it started.
   * - ``limits.list_upatches``, ``limits.list_publications``
     - How many upatches, 1 to 64, and how many publications, 1 to 256,
       one answer to a list holds. Default 64 and 256. A caller reads a
       longer list answer after answer, each from the ``next`` of the
       one before.
   * - ``tokens``
     - Whose tokens the service takes, with the keys of the tree
       service's policy (:doc:`tree-server`). Give this service an
       ``audience`` of its own, so that a token for the tree service is
       not good here.
   * - ``registry``
     - The registry every upatch and every tree is published on,
       ``<host>`` or ``<host>:<port>``, where the host is a name or an
       IPv4 address. A record that names another registry is refused.
   * - ``tenants``
     - The tenants the service serves, 1 to 1024, each under the name
       its tokens carry in ``tenant``. A call under a token of any
       other tenant gets status 404, unless ``provision`` is given.
       With ``provision`` it may be left out.
   * - ``tenants.<name>.namespace``
     - The path under the registry that holds the tenant's packages,
       and its trees under ``trees/``: one or more components of
       letters, digits, ``.``, ``_`` and ``-``, joined by ``/``, at
       most 255 bytes, and short enough that a tree's endpoint stays
       within 511. No tenant's namespace is another's or under
       another's, so a package and a tree belong to one tenant.
   * - ``tenants.<name>.keys_dir``
     - Absolute path of the keys directory the tenant's trees are
       signed with.
   * - ``provision.keys_root``
     - Absolute path of the directory under which a tenant that
       ``tenants`` does not name has its keys directory,
       ``<keys_root>/<tenant>``. The service makes it and the key in
       it. Without ``provision`` such a tenant is not served.
   * - ``provision.namespace_root``
     - The path under the registry under which such a tenant has its
       namespace, ``<namespace_root>/<tenant>``. It is a namespace as
       ``tenants.<name>.namespace`` is, short enough for a tenant's
       name of 63 bytes and a tree's endpoint, and is neither a named
       tenant's namespace nor under or above one.

Tokens and the certificate are those of the tree service: an issuer of
yours signs a JWT that names the operator in ``sub`` and the tenant in
``tenant``, and the service speaks TLS 1.3 with a hybrid ML-KEM key
exchange only (:doc:`tree-server`, "Issue tokens" and "Give it a
certificate"). Whoever your issuer gives a tenant's name can change
that tenant's catalog and publish its trees.

Run it
------

.. code-block:: console

   $ CLICKHOUSE_USER=upatch \
       CLICKHOUSE_KEY_FILE=/run/credentials/clickhouse.key \
       upatch-server --listen=127.0.0.1:8446 \
       --cert=/etc/upatch/server.pem --key=/etc/upatch/server.key \
       --policy=/etc/upatch/policy.json --clickhouse=http://127.0.0.1:8123 \
       --registry-auth=/etc/upatch/registry-auth.json

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Option
     - Purpose
   * - ``--listen``
     - Where operators call. Bind it to an address only operators
       reach.
   * - ``--cert``, ``--key``
     - The PEM certificate chain and private key of the listener.
   * - ``--policy``
     - The policy file.
   * - ``--clickhouse``
     - The URL of ClickHouse's HTTP interface, ``http`` or ``https``,
       without credentials.
   * - ``--registry-auth``
     - Optional. The registry's credentials, an auth file in
       ``config.json`` form, which ``shirudo`` reads as
       ``REGISTRY_AUTH_FILE`` (:doc:`/reference/environment`). Without
       it ``shirudo`` reaches the registry without credentials: the
       service gives it an empty directory of its own as
       ``DOCKER_CONFIG``, so that it does not read the Docker
       configuration of the service's user, or of root.
   * - ``--registry-ca``
     - Optional. A PEM certificate ``shirudo`` trusts the registry
       under beside the system's, as ``BPM_OCI_CA_FILE``.

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Variable
     - Purpose
   * - ``SHIRUDO``
     - The ``shirudo`` binary of an operator. Default: ``shirudo`` on
       ``PATH``.
   * - ``SHIRUDO_BUILD``
     - The ``shirudo-build`` helper, when it is not where that binary
       looks for it.
   * - ``CLICKHOUSE_USER``
     - The ClickHouse user, when the server wants one.
   * - ``CLICKHOUSE_KEY_FILE``
     - A file that holds that user's key.
   * - ``CLICKHOUSE_CA_FILE``
     - PEM roots for an ``https`` ClickHouse URL. Default: the system's.

``shirudo`` gets ``PATH``, ``SHIRUDO_BUILD``, the registry's authority
and either the auth file or that empty directory in its environment,
and nothing else of the service's: no ClickHouse key, no ``HOME`` and
no registry credential in a variable. It reaches the registry over TLS
only.

The service exits with status 0 on ``SIGTERM``, 1 when a file cannot be
read or parsed or it cannot start, and 2 for wrong usage. It reads the
policy and the key file once, at start, and checks then that it can
read ``cert.der`` and ``signing_key.pem`` of every tenant and the two
registry files: restart it after a change.

Least privilege
~~~~~~~~~~~~~~~

- ClickHouse: ``SELECT`` and ``INSERT`` on ``shirudo.shield_catalog``,
  ``shirudo.upatch_changes`` and ``shirudo.trees``, ``SELECT`` on
  ``shirudo.deploy_groups`` and ``INSERT`` on ``shirudo.tree_changes``.
  With ``tokens.tenant_from`` ``members``, ``SELECT`` on
  ``shirudo.tenant_members`` as well.
- Registry: pull on the tenants' namespaces, and push on
  ``<namespace>/trees/`` of each tenant alone.
- Files: the service's user reads each tenant's keys directory, and
  nothing else does. With ``provision``, it also creates directories
  under ``keys_root``, which nothing else reads either.
- Network: only operators reach ``--listen``. The service connects to
  ClickHouse, and ``shirudo`` to the registry.

Put a upatch
------------

Push the package and keep the reference and the digest ``bpm push``
prints (:doc:`/upatches/publish/publishing`):

.. code-block:: console

   operator$ shirudo bpm push xfs-fix-1.0.0.bee oci://registry.example.com/acme/xfs-fix \
       --keys-dir <keys-dir>
   oci://registry.example.com/acme/xfs-fix:1.0.0 sha256:65fc...

Get a token from your issuer into a file and put the record under the
upatch's ``id``, with ``shirudo backend``
(:doc:`/reference/cli/backend`):

.. code-block:: console

   operator$ shirudo backend upatch put xfs-fix --reference oci://registry.example.com/acme/xfs-fix:1.0.0 --manifest-digest sha256:65fc... --fixes CVE-2026-63984 --description "Bounds the extent count" --service https://127.0.0.1:8446 --ca ca.pem --token-file operator.token
   {"schema":"shirudo.upatch.record/1","id":"xfs-fix","package":"xfs-fix","version":"1.0.0","reference":"oci://registry.example.com/acme/xfs-fix:1.0.0","manifest_digest":"sha256:65fc...","fixes":["CVE-2026-63984"],"selector":{},"description":"Bounds the extent count"}

``--fixes``, ``--selector`` and ``--description`` may be left out.

:src:`tools/put-shields` does both steps for every upatch of a
checkout: with ``--service`` it runs ``shirudo backend upatch put`` for
each upatch it pushes, with the entry's ``fixes`` and selector and the
package's description. ``--service upatch`` calls the upatch service of
your session, and a URL calls that service under the token in the file
``UPATCH_TOKEN_FILE`` names (:doc:`/upatches/publish/publishing`):

.. code-block:: console

   operator$ UPATCH_TOKEN_FILE=token UPATCH_CA_FILE=ca.pem \
       tools/put-shields --version 1.0.0 --keys-dir <keys-dir> \
       --service https://127.0.0.1:8446 oci://registry.example.com/acme
   put-shields: pushed oci://registry.example.com/acme/xfs-fix:1.0.0 sha256:65fc...
   put-shields: put xfs-fix in the catalog of https://127.0.0.1:8446

Read the catalog back:

.. code-block:: console

   operator$ shirudo backend upatch list --service https://127.0.0.1:8446 --ca ca.pem --token-file operator.token

The list has every version of every upatch, 64 to a reply. ``upatch
get xfs-fix`` answers the version of the upatch put last, which need
not be the highest, and ``upatch get xfs-fix --version 1.0.0`` that
version.

``upatch delete xfs-fix --version 1.0.0`` deletes a version. Without
``--version`` the call deletes the one version a upatch has, and is
refused with status 409 when it has several. A version a tree holds is
refused with status 409 until you delete the upatch from the tree.

Publish a tree and roll a upatch out
------------------------------------

The examples leave out ``--service``, ``--ca`` and ``--token-file``,
which every call above has.

#. Create the tree:

   .. code-block:: console

      operator$ shirudo backend publication put qa-observe ...
      {"schema":"shirudo.upatch.publication/1","tree_id":"qa-observe","endpoint":"oci://registry.example.com/acme/trees/qa-observe","reference":"stable","accepts":[],"generation":1,"head_seq":0,"manifest_digest":"sha256:9b1d...","upatches":[]}

   The tree service now has the tree's record. Creating a tree that
   exists as you ask for it changes nothing and answers the same way.

#. Bind a group to the tree and nodes to the group, with the tree
   service (:doc:`tree-server`, "Assign a tree"). Each node joins the
   tree at its next sync and loads nothing.

#. Add a upatch of the catalog:

   .. code-block:: console

      operator$ shirudo backend publication add qa-observe xfs-fix ...
      {"schema":"shirudo.upatch.change/1","tree_id":"qa-observe","upatch":"xfs-fix","version":"1.0.0","op":"add","seq":1,"generation":2,"manifest_digest":"sha256:41c7..."}

   Without ``--version`` the service takes the version put last. The nodes whose labels and kernel the package's selector
   matches load the upatch at their next sync. Adding the version a
   tree holds changes nothing and answers with the operation that
   added it.

#. Load the tree into the backend with ``tree-ingest``
   (:doc:`tree-ingest`), which the status views read the rollout from.
   ``tree-ingest-all`` on a timer does it for every tree of every
   tenant.

To take the upatch out again:

.. code-block:: console

   operator$ shirudo backend publication remove qa-observe xfs-fix ...
   {"schema":"shirudo.upatch.change/1","tree_id":"qa-observe","upatch":"xfs-fix","version":"1.0.0","op":"delete","seq":2,"generation":3,"manifest_digest":"sha256:d802..."}

``publication get qa-observe`` answers what the service published
last and the upatches the tree holds, from its own records, and
``publication list`` lists the tenant's trees.

Give a group the upatches of several trees
------------------------------------------

A node follows one tree. To give a group what two trees carry, create a
merged tree that takes its operations from both
(:doc:`/reference/formats/upatch-tree`), and bind the group to it:

.. code-block:: console

   operator$ shirudo backend publication put fleet-all --merge-from fleet-base --merge-from fleet-net ...
   {"schema":"shirudo.upatch.publication/1","tree_id":"fleet-all","endpoint":"oci://registry.example.com/acme/trees/fleet-all","reference":"stable","accepts":[],"merge_from":["fleet-base","fleet-net"],"generation":2,"head_seq":3,"manifest_digest":"sha256:77a0..."}

Each source is a tree the service publishes for your tenant, named as
you created it; any other name gets status 404. The call copies what
the sources hold by then, and from then on every upatch you add to a
source or delete from one is copied into ``fleet-all`` right after it,
and into the trees that merge ``fleet-all`` in turn. The reply to the
change to the source does not wait on how the copy went. You add
nothing to a merged tree itself: ``publication add`` and ``publication
remove`` on it get status 409.

One source holds an upatch name at a time. When ``fleet-net`` adds an
upatch that ``fleet-base`` holds, the add is published in ``fleet-net``
and the merge fails, with nothing published in ``fleet-all``:

.. code-block:: console

   operator$ shirudo backend publication get fleet-all ...
   {"schema":"shirudo.upatch.publication/1","tree_id":"fleet-all",...,"merge_from":["fleet-base","fleet-net"],"merge_failed":true,"generation":2,"head_seq":3,"manifest_digest":"sha256:77a0..."}

The log has what ``shirudo bpm tree merge`` said, and
``shirudo.upatch_changes`` a ``tree.merge.failed`` row. Delete the
upatch from the tree that holds it: the merge that follows copies the
delete and then the other tree's add. After a merge that failed for
another reason, such as a registry that could not be reached, put the
merged tree again with the same sources, which runs the merge again.
While a source is ahead of the merged tree for longer than
``stuck_seconds``, check 8 fails for the tree's nodes
(:doc:`status`): load the sources and the merged tree with
``tree-ingest`` for that check to have something to read.

What a merged tree merges is set when it is created, as what it
accepts is. A source cannot be forgotten while a merged tree the
service publishes names it.

Move a group to another tree
----------------------------

A target leaves the tree it follows only for one whose publication
accepts that tree. Say so when you create the other tree:

.. code-block:: console

   operator$ shirudo backend publication put qa-enforce --accept-from qa-observe ...

Add its upatches, then put the group on ``qa-enforce`` with the tree
service. Each node of the group unloads what ``qa-observe`` loaded and
applies ``qa-enforce`` from its first operation.

What a tree accepts is set when it is created. The service refuses to
create a tree again with another list, with status 409: publish that
change by hand, with ``bpm tree append --accept-from``, on a tree the
service does not publish.

Forget a tree
-------------

``DELETE /v1/publications/<tree-id>`` removes the tree's record from
the tree service, and is refused with status 409 while a group is
bound to the tree. It deletes nothing in the registry, and the service
keeps what it knows of the tree: creating the tree again finds it as
it was, with its upatches, and publishes nothing.

When a tree no longer takes a change
------------------------------------

The service makes one change at a time. A call that would publish
while another does, on any tree, gets status 429 with ``a publish is
running``: send it again.

Before a change to a tree, the service reads what the tree's reference
holds in the registry:

- The registry cannot be asked. The call gets status 503, and so does
  every change to the tree until it can.
- The reference holds another publication than the one the service
  made last: someone appended to the tree by hand, or moved its tag.
  The call gets status 409 with ``the tree was changed outside the
  service``, and so does every later change. The service does not
  adopt a publication it has no record of, an operation on the same
  upatch included: it would not know which package that operation was
  made from. Publish that tree by hand from then on, or create a tree
  under a new name that accepts it and move its groups there.

Each change is then written to ``shirudo.upatch_changes`` before the
service signs, and again once it knows what the registry holds. When
it does not get that far, because ``shirudo`` was killed, the registry
went away or the service stopped, the next change to that tree settles
it from what the reference holds:

- The publication the tree had before. The open change was not
  published: the service records that and goes on.
- A publication that extends it by one operation of the open change's
  kind on its upatch. The service records the change as published and
  goes on.
- Anything else is a tree changed outside the service, as above.

A merge is written the same way, as ``tree.merge`` and then
``tree.merge.done`` or ``tree.merge.failed``, and one whose end the
service did not see is settled before the tree's next merge: from the
publication the tree had, as failed, or from a later generation of the
merged tree right after it, as done. A merged tree changed outside the
service gets no further merge from it, and the log says so at each
change to a source.

A change ``shirudo`` refuses, because the registry lacks the package,
the package's manifest is not the one the catalog names or the package
has no such entry, gets status 409 with ``not published``. The log has
what ``shirudo`` said.

What it keeps and what it does not
----------------------------------

Everything the service knows is in ClickHouse: the catalog in
``shirudo.shield_catalog``, and what it published in
``shirudo.upatch_changes`` (:doc:`tables/reference`). It holds no
record in memory.

- A restart loses nothing. A publish that was running is settled by
  the next change to its tree.
- While ClickHouse is away, every call gets status 503.
- One instance only. The service checks what it checks under locks of
  its own process, which a second instance does not share: two could
  publish two changes on one publication.
- It keeps no token and no list of tokens it has seen. A token works
  for every call until it expires.
- ``shirudo.upatch_changes`` is the service's account of its trees, not
  only a log. Without a tree's rows the service does not know the
  tree, and refuses to change it.

Each change to the catalog leaves a row in ``shirudo.upatch_changes``:
the tenant, the operator, ``catalog.put`` or ``catalog.delete``, the
upatch and the version, with what a put set. The service writes that
row before the change. When ClickHouse fails between the two, the
caller gets status 503, the row stays, and making the change again
logs it again. A put that changes nothing writes nothing.

The record of where a tree is goes into ``shirudo.trees``, with a row
in ``shirudo.tree_changes``, through the checks of the tree service's
own store. The two services each check and write under a lock of their
own, so one case is not excluded: forgetting a tree at the moment a
group is bound to it through the tree service can leave the group on a
tree that has no record. Its nodes are then told that they are
unassigned until you create the tree again or put the group on
another.

The rows :doc:`shields-put` loads are in the catalog's table under the
empty tenant. No token names that tenant, so the service shows them to
no one and changes none of them. :doc:`xtop` lists the upatches of every
tenant with those.

Write a tenant's rows only through the service. It refuses to answer
from a row whose values it would not have stored, with status 503.

Read its log
------------

The service logs to standard error: one line for each change it made,
each call it refused, each command that failed and each failure of
ClickHouse. It never logs a token.

.. list-table::
   :header-rows: 1
   :widths: 34 66

   * - Line
     - What to do
   * - ``changed``
     - Nothing. The line has the ``tenant``, the ``operator``, the
       ``action`` and its ``subject``, a upatch of the catalog or a
       tree, and for a upatch in a tree the ``upatch``, its ``version``
       and the ``seq`` of the operation.
   * - ``operator call refused``
     - Read ``why`` and ``peer``, as for the tree service
       (:doc:`tree-server`, "Read its log").
   * - ``refused: the policy does not name the tenant``
     - A token of your issuer names a tenant that ``tenants`` lacks,
       and the policy has no ``provision``, or the tenant's name has
       ``..`` in it, which no repository path has.
       Add the tenant to the policy, or stop issuing its tokens for
       this audience.
   * - ``changed`` with the ``action`` ``key.make``
     - The service made the signing key of a tenant under
       ``provision.keys_root``, at that tenant's first call.
   * - ``cannot make the tenant's key``
     - Read ``why``: the service's user cannot create the directory
       under ``provision.keys_root``, the directory is there already
       with a mode that lets its group or others in, ``shirudo
       genkey`` failed with what it said, or the directory holds one
       of ``cert.der`` and ``signing_key.pem`` without the other. The
       service replaces neither: remove what is left once you know no
       target trusts it. The tenant's calls get status 503 until then.
   * - ``cannot read the certificate``, ``the certificate is not one``
     - ``cert.der`` in the tenant's keys directory cannot be read, is
       not a regular file, is empty or is larger than 16 KiB.
   * - ``refused: the reference is outside the tenant's namespace``
     - The record names another registry than ``registry``, or a
       package that is not under ``tenants.<name>.namespace``.
   * - ``refused: the version has another reference``
     - The catalog has this version of the upatch at another reference.
       Delete that record, then put the other.
   * - ``refused: several versions``
     - A ``DELETE`` of a upatch without ``version``. Name the version.
   * - ``refused: in a tree``
     - A tree holds the version to be deleted from the catalog. Delete
       the upatch from the tree first.
   * - ``refused: in the tree at another version``
     - The tree holds another version of the upatch. Delete the upatch
       from the tree, then add it.
   * - ``refused: the tree holds as many upatches as it may``
     - The tree holds 256 upatches. Delete one, or put the upatch into
       another tree.
   * - ``refused: a tree record of that name is elsewhere``
     - The tenant has a tree of that name in ``shirudo.trees`` at
       another place than the service's, one you publish by hand. The
       service leaves it alone: choose another name.
   * - ``refused: the repository holds another publication``
     - The place of a tree to be created holds a publication that is
       not an empty first generation of that tree with the list of
       trees you asked for.
   * - ``refused: the publication accepts other trees``
     - The tree exists with another ``accepts``.
   * - ``refused: the service did not publish the tree``
     - The tree's record is at the service's place, and the service has
       no rows about the tree.
   * - ``refused: not published``, ``refused: the tree was changed
       outside the service``
     - See `When a tree no longer takes a change`_.
   * - ``refused: in use``
     - A group is bound to the tree to be forgotten. Put the group on
       another tree, or delete it, with the tree service.
   * - ``the command failed``
     - ``shirudo`` exited with a status other than 0. ``command`` names
       it, and ``said`` has the start of what it wrote to standard
       error, which names the registry's answer or the refusal
       (:doc:`/reference/cli/bpm`).
   * - ``the command timed out``
     - A run took longer than ``limits.command_timeout_s`` and was
       ended. The next change to the tree settles what it left.
   * - ``malformed call``
     - Read ``why``: the body is not the message the call takes, or a
       name or a value is not in its form
       (:doc:`/reference/formats/upatch-service`).
   * - ``ClickHouse failed``
     - ClickHouse did not answer, and the caller got status 503. When
       the error says that a table holds a row the service did not
       write, or two rows for one name, someone inserted a row past the
       service: remove that row.

Limits
------

- The key the service signs trees with signs upatches as well, for
  every target that admits it. Protect the service's host as you do
  the host you sign packages on, and give the service a key you can
  revoke on its own (:doc:`/operate/maintain/keys`).
- Whoever can call the API for a tenant decides which of the tenant's
  published packages its trees carry, and can take any of them out. It
  cannot make a target load a package that no admitted key signed.
- A record of the catalog is not checked against the registry until a
  upatch goes into a tree. A reference that does not resolve, or a
  digest that is not the package's, is found then.
- The service knows a tree from its own table and from the one
  publication the tree's tag names, which it reads before each change.
  It does not walk a tree, and it does not see a tree you publish by
  hand.
- A change whose command was killed is taken for published when the
  tag then names a publication that extends the tree's last one by an
  operation of that kind on that upatch. An append by hand of the same
  kind on the same upatch, in the seconds between the service's read
  and the end of its command, would pass for it.
- A tree's list of accepted trees cannot be changed through the
  service.
- One change at a time, for all tenants.
- The limit counts by source address, so operators behind one address
  share a budget.
