..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Reference
:audience: shirudo contributors

Test coverage
=============

This page lists what the tests under :src:`testing/` cover, by family, by
area and by threat, and what no test covers. A test is named by its
number here, and by its file name without ``.sh`` in the family
tables. :doc:`/contribute/testing/testing` explains the families, the numbering
and how to run them. What the proofs cover, for every input within their
bounds rather than for the inputs a test picks, is on
:doc:`proof-coverage`.

Families
--------

Operator tests (``t?0??``) run on the build host. Target tests
(``t?1??``) run as root in a VM the family boots, against a target
initialized from the initrd with the dm-verity runtime image and a
signed config image.

``ci-checks`` (0)
~~~~~~~~~~~~~~~~~

.. list-table::
   :header-rows: 1
   :widths: 36 64

   * - Test
     - Covers
   * - ``t0001-check-dco``
     - ``check-dco.sh``: subject, body and sign-off, the identities it
       rejects, the full names it wants, the author the sign-off must
       match, merge commits
   * - ``t0002-check-spdx``
     - ``check-spdx.sh``: tag form by file type, the two expressions,
       the dual license of BPF sources and package files, vendored
       licenses, the upstream tag of a carried file, and the tree itself
   * - ``t0003-check-style``
     - ``check-style.sh``: checkpatch at 100 columns, the block-comment
       opener, the subject length, the integer, parser, copy, format,
       compare, token and search rules and the string functions nothing
       calls, and a fetch of ``checkpatch.pl`` that asks a host which
       does not answer only once
   * - ``t0004-ci-commit-range``
     - ``ci-commit-range.sh``: the ranges for a pull request, a push and
       a force push
   * - ``t0005-gen-sbom``
     - ``gen-sbom.sh``: the SPDX documents of a target and an operator
       package, and the archives it refuses to leave out
   * - ``t0006-check-coccinelle``
     - ``testing/coccinelle/check-coccinelle.sh``: a match that fails the
       check with its
       file, line and rule, the vendored sources left out, a rule named
       alone, the rewrite of ``-D patch``, a case for each rule taken
       from CERT C and a second, a conditional's branch, for
       ``positive_errno``, a case for each BPF hazard rule beside the
       safe form it leaves alone, a case at its line for ``stale_success``,
       ``break_error``, ``sum_overwrite``, ``fd_leak``, ``getenv_null``,
       ``strerror_negative``, ``double_test`` and ``name_after_fd``
       beside the forms it leaves alone, a dead store beside the reads
       ``dead_store`` leaves alone, a buffer a read filled and a file
       read whole taken for a string, beside the forms that terminate or
       check first, a count by
       hand in a macro and an ``ARRAY_SIZE()`` of a file's own for
       ``array_size``, which rewrites the one and leaves the other, a
       local's address, or that of its member or element, left in the
       caller's object at any depth or in ``*out``, in a static local or
       a variable of the file, by a store or by a function that keeps its
       argument, and a block's local left in a pointer read after the
       block, beside the forms ``local_escape`` leaves alone and a CBMC
       harness, a literal compared under a length
       written out beside the lengths ``literal_count`` takes, a literal
       copied into an array with ``strscpy()`` beside the copies
       ``literal_strscpy`` leaves alone, two
       strings hashed in a row beside the inputs ``digest_concat`` can
       tell apart, a file a rule gives up on at its time limit named
       rather than failed, ``SEC`` declared an attribute in every rule,
       and the tree itself
   * - ``t0007-check-operator-linkage``
     - ``check-operator-linkage.sh``: the libraries an operator binary
       may link and its own interpreter, another loader, a library
       outside the list or named like one on it, and the operator
       binaries when built
   * - ``t0008-check-docs``
     - ``check-docs.sh``: an option on a continuation line of a
       console example, with blanks after its backslash, a command
       after a line that is none and a prompt or blank line that ends
       one, the options of a program a command pipes to, runs next or
       substitutes and of a comment, which are not shirudo's, a pipe,
       list or comment inside a quote or a placeholder, a shirudo
       command behind a pipe or in a substitution, one that goes on
       after a line ending inside a substitution, the binary under a
       path and its other names, a generator, the whole of each field
       of a threat's fact box, a hook by its section, each tamper and
       integrity counter's entry on its page, the source files a proof
       reads or the proof coverage page lists as read by none, a figure
       against its TikZ source and one without a source, and the tree
       itself
   * - ``t0009-check-unused``
     - ``check-unused.sh``: an extern function nothing calls, with its
       type on its line or the one above, a header's declaration that is
       no call, the calls that count and the definitions it leaves
       alone, and the tree itself
   * - ``t0010-publish-test-kernel``
     - The prerelease tag, assets, and repository token,
       and rejection of missing source, mismatched source and a bundle
       with the wrong checksum
   * - ``t0011-main-status``
     - ``main-status.sh``: the issue a failure on main opens, with its
       commit, run, failed jobs and the changes since the last pass, or
       none when the same commit passed before, the label created once, a
       later failure added to the open issue once, a pass closing it and
       a failure that finishes after it changing nothing, a scheduled run
       judged with the pushes, the runs of a pull request, by hand,
       cancelled or skipped passed over, and the issue of another
       workflow left alone
   * - ``t0012-dependency-pins``
     - The versions, hashes and commit of OpenSSL, curl and tpm2-tss in
       ``lvh-target-deps.sh``, ``msan-deps.sh``,
       ``sanitizer-openssl-deps.sh``, ``vm-toolchain.sh`` and the
       Coverity workflow match ``Makefile.target-deps``
   * - ``t0013-check-backend-servers``
     - ``check-backend-servers.sh``: its steps in order with the lock file
       held, the step that fails named, the fuzz runs of the eleven
       targets and their scratch corpus, and what a missing cargo or
       cargo-deny does

``build`` (1)
~~~~~~~~~~~~~

.. list-table::
   :header-rows: 1
   :widths: 36 64

   * - Test
     - Covers
   * - ``t1001-build-dispatch``
     - Helper resolution: ``SHIRUDO_BUILD`` and ``SHIRUDO_BACKEND``,
       ``PATH`` and a missing helper
   * - ``t1002-command-surface``
     - Removed fleet-management commands are absent and rejected
   * - ``t1003-static-target``
     - The target binary is a static PIE with OpenSSL 3.5 or newer and
       no shared TLS closure, fits the default runtime image, and the
       operator binary is dynamic. Runs only where ``make target`` has
       built ``shirudo-target``
   * - ``t1004-target-system-libdir``
     - Where ``make target-deps`` finds the system static archives
   * - ``t1005-binrpm-pkg``
     - rpm packages: metadata, file lists, requirements and scriptlets;
       the clang 23 requirement of both operator packages and the clang
       path of the Debian one
   * - ``t1006-gen-initrd-cli``
     - Initrd generator and installer options, the installer's
       ``--dry-run`` plan
   * - ``t1007-test-vm-cli``
     - Test VM scripts: kernel artifact selection, host dependencies, arm64
       boot settings, the bundle stamp, the build container, serve mode,
       node mode only for a core or edge node of the end-to-end tier,
       whose vTPM keys the builder helper creates before boot, the
       operator VM's role and its signing key
   * - ``t1009-upatch-isa``
     - The upatch build compiles for BPF instruction set v4, and a
       ``-mcpu`` in ``--extra-cflags`` replaces it; a dense ``switch``
       compiles to branches, not a table in ``.rodata``
   * - ``t1010-test-filter``
     - Script regex matching through ``-t`` and ``TEST_FILTER``, command-line
       precedence, empty and invalid patterns, ordering and failure status

   * - ``t1010-local-stack``
     - VM-first service configuration, with the bundle's fixed tree,
       no tenant token made and no enrollment policy written while no
       service runs, stable
       public trust across starts, and a settings file that names the
       backend's services and an issuer key outside the stack's
       directory
   * - ``t1011-completion``
     - The bash completion: commands and subcommands from ``--list-cmds``,
       options from ``--list-opts``, a value by its placeholder, and a
       command without subcommands that answers ``--list-cmds`` with
       nothing and logs nothing
   * - ``t1012-messages-once``
     - A message goes to standard error and to syslog, and to syslog
       alone where standard error is the journal stream
       ``JOURNAL_STREAM`` names
   * - ``t1013-target-deps-pins``
     - ``make target-deps`` refuses a tarball that does not match the
       recorded SHA-256 and a tpm2-tss checkout at another commit
   * - ``t1014-backend-cli``
     - ``shirudo backend`` without a service: its help and subcommand
       list, the usage errors of each subcommand, and a service that
       gives no reply or is not named by an ``https`` URL
   * - ``t1015-backend-calls``
     - ``shirudo backend`` against a stand-in for a service: the
       method, path, token and body of each call of ``tree``,
       ``group``, ``node``, ``build``, with a note and without one, ``machine``,
       ``aws-account``, with its regions, AMIs and tags and a tag that
       is no ``<key>=<value>`` or given too often refused, ``upatch``, ``publication``, ``sbom`` and
       ``session``, a tenant token written to a new file only the user
       reads and kept off standard output, a file that is there left as
       it is and a refused call leaving none, the calls of ``tenant
       list``, ``get`` and ``retire``, the certificate of ``upatch
       certificate`` written as the service answers it, a file that is
       there left as it is, and an answer without a certificate or
       with another's digest writing none, an SBOM sent as the file holds
       it, a selector
       that is not one JSON object, the answer printed for a status 200, a refusal
       reported with its status, an answer that is not text or too
       large, a certificate nothing vouches for, and names and limits
       that never reach the service
   * - ``t1016-backend-login``
     - ``shirudo backend issuer``: the key ``init`` makes and does not
       replace, the JWK set ``jwks`` prints of it, and a key file that
       others read or that holds no Ed25519 key refused. ``shirudo
       backend login`` against a stand-in for a service: a token the
       key signed for each of the three services with its audience and
       lifetime, the
       session file only the user reads, logging in again from it, a
       service that refuses its token or answers for another leaving
       the session as it was, a session file of another mode or
       content refused, the other commands taking their service, token
       and CA from the session, a token of the session going to no URL
       an option names, a session without the service, with an
       expired token or without a file, and ``status`` and ``logout``.
       ``login --client-id`` against a stand-in for an identity
       provider: the device code asked for with the client and the
       scopes, the address and the code printed, the token endpoint
       asked again while the login is pending, the tenant, operator and
       audience kept as the services read them, a command getting the
       next token with the refresh token before its own expires, a
       next token a service refuses leaving the session and the call
       the token it has, a
       refresh token the provider takes no longer sending the user to
       ``login``, an account logged in at the tree service, which
       makes its tenant, an account with several tenants refused
       without ``--tenant`` and for a tenant it has not, the tenant
       named in ``Shirudo-Tenant`` by every later call, kept across a
       refresh and a login without options, and never by a session of
       a key, and a login the provider refuses, a provider that is
       not there, not ``https`` or not trusted keeping nothing

``signing`` (2)
~~~~~~~~~~~~~~~

.. list-table::
   :header-rows: 1
   :widths: 36 64

   * - Test
     - Covers
   * - ``t2001-genkey``
     - ML-DSA-87 only, certificate key identifiers, ``--force``, and
       recovery during first installation and replacement of a keypair
   * - ``t2002-mldsa-sign``
     - The CMS form the kernel verifies, refusal of RSA and ML-DSA-65
       keys, a one-bit change in the signed bytes, the signed bytes
       under a header that ends the loader elsewhere
   * - ``t2003-keys-set``
     - The trusted set and its digest, revoked certificates left out,
       ``attest predict`` agreement, signatures accepted from either
       active signer and refused after that signer is revoked, a set
       refused for a primary or a vouched certificate whose key is not
       ML-DSA-87, and a revoked certificate of any key
   * - ``t2004-keys-vouch``
     - ``keys vouch``, ``keys add`` admitting only vouched
       certificates, and the helper's ``keys check`` taking ML-DSA-87
       certificates alone
   * - ``t2005-keys-signer``
     - Signer identification for a revocation purge, prediction of a
       revoke event
   * - ``t2101-keys``
     - Two enrolled certificates, both keyrings as ``keys`` lists them,
       a upatch signed by the second loads
   * - ``t2102-keys-add``
     - Live ``keys add`` is refused under a signed config
   * - ``t2103-keys-revoke``
     - Live ``keys revoke`` is refused under a signed config

``upatch`` (3)
~~~~~~~~~~~~~~

.. list-table::
   :header-rows: 1
   :widths: 36 64

   * - Test
     - Covers
   * - ``t3001-upatch-parse``
     - Malformed ``.upatch`` containers are refused, files over 16 MiB
       without mapping them, and a load refused for a name that is no
       UTF-8 still writes its report
   * - ``t3002-upatch-decoders``
     - Decoder metadata, Lua sandbox limits, refusal of bytecode, a
       decoder of a upatch named with 255 characters, one decoder per map
   * - ``t3003-upatch-map-types``
     - Map type labels, arena maps only through a serializer
   * - ``t3004-upatch-serializer-metadata``
     - Serializer metadata and the builder's refusals, including global
       arena variables
   * - ``t3005-upatch-serializer-pages``
     - Paged serializer JSON and ``upatch map`` output
   * - ``t3006-cgroup-skb-metadata``
     - ``cgroup_skb`` ingress and egress attach metadata
   * - ``t3007-uprobe-multi-metadata``
     - ``uprobe`` and ``uretprobe`` functions, function offsets and raw
       file offsets, ``uprobe.multi`` and ``uretprobe.multi`` globs,
       sleepable ``.s`` forms included, to file offsets and the target's
       build ID, and the uprobe forms the builder refuses; ``build`` and
       ``bpm build`` read the binary from ``--uprobe-file`` or inside
       ``--sysroot``, an absolute link resolved there, and refuse a
       ``--uprobe-file`` no section reads
   * - ``t3008-override-metadata``
     - kprobe override and ``fmod_ret`` attach metadata
   * - ``t3009-netfilter-metadata``
     - netfilter attach metadata
   * - ``t3010-unsupported-network-sections``
     - Attach kinds the builder refuses
   * - ``t3011-string-bounds``
     - Names and the tree repository are refused rather than cut
   * - ``t3012-xdp-metadata``
     - Signed XDP device-class masks, object inputs and invalid sections;
       two XDP programs of one upatch build with disjoint classes and are
       refused when they share one
   * - ``t3013-kprobe-multi-metadata``
     - ``kprobe.multi`` and ``kretprobe.multi`` sign their function list
       sorted, with the return kind, beside a uprobe target block; a
       section without a list, a glob, a name given twice, an empty
       element, a name of ``KSYM_NAME_LEN`` bytes and ``kprobe.session``
       are refused
   * - ``t3014-java-build``
     - A jar signs into a Java load whose signature covers its data, and
       an unload directive of it, by ``build`` and by ``bpm build``; a file
       that is no jar, a jar without a ``Premain-Class``, ``--java``
       alone, rodata on a Java upatch and a header relabelled BPF are
       refused
   * - ``t3101-target-fixtures``
     - Prebuilt fixtures load and unload, foreign and own-keyring
       fixtures are refused, a map fixture exports
   * - ``t3102-upatch-arena-serializer``
     - Arena serializer pagination on a target
   * - ``t3103-version-gate``
     - ``--expect-version-id`` refuses ``version_mismatch``
   * - ``t3104-payload-mismatch``
     - An unload with the wrong payload refuses ``payload_mismatch``
   * - ``t3105-load-unload``
     - Load, the payload xattr on the pin, unload
   * - ``t3106-upatch-get``
     - ``upatch get`` source lines and JSON
   * - ``t3107-uprobe-multi``
     - A live ``uprobe.multi`` load, refusal after a build ID change, a
       live ``uretprobe.multi`` load that runs and unloads, a live
       sleepable ``uprobe.multi.s`` load that reads user memory, and live
       ``uprobe`` and ``uretprobe`` loads that run once, report their
       checked ``/proc/self/fd/<n>`` target paths and unload
   * - ``t3108-status-many``
     - In ``functional/upatch-many/``, a VM of its own: ``status --json``
       with eighty loaded upatches lists all of them
   * - ``t3109-policy-labels``
     - A loaded upatch labels executable and ordinary files, ORing
       multiple policy bits with a preexisting xattr; its signed policy
       section binds verdict programs to shared task and socket policy
       maps; a path with a pattern labels the regular files of its
       directory that match, also over a preexisting xattr, and neither
       a directory nor the target of a symbolic link that matches, nor
       a file that does not match
   * - ``t3110-double-load``
     - A second load of a loaded upatch is refused as ``already_loaded``
   * - ``t3111-xdp``
     - Native XDP class selection, veth pair deduplication with both
       endpoint index orderings, cross-namespace pairs, a bridge without
       native XDP skipped and listed under ``XdpCovered``, rollback, signed unload and descriptor
       and alternate-attachment lockdown; a repeated init adopts the
       archived XDP without another event. A veth with a peer MTU of 9000
       and the ``virtio_net`` guest adapter at MTU 9000 attach, which only a
       multi-buffer program can. A veth with too few rx queues, which its
       driver refuses with ``ENOSPC``, fails the load as
       ``xdp_driver_refused`` and leaves nothing, and an occupied device
       fails it as ``xdp_device_occupied``. Each case cleans up its state
       so a failed assertion does not contaminate later cases.
   * - ``t3112-xdp-reconcile``
     - ``upatch reconcile`` attaches a device added after load, adds no
       pin or event on a second pass, leaves a device another program
       occupies, without a warning, while ``status`` lists it under
       ``XdpCovered``, and attaches it once that program is unloaded, does not read a gone device as tampering, removes its
       pin without reusing a live index, does nothing after unload, and leaves the link on a veth
       end moved to another namespace. A changed archive is covered by
       the ``upatch_verify`` unit cases. An unload racing a pass is not
       reported as tampering, and a veth with too few rx queues, which
       its driver refuses, is warned about without stopping the pass.
       ``status`` lists a selected device under ``XdpCovered`` until a
       pass attaches it, and the refused veth for good. The reasons and
       the verdict are covered by the ``xdp`` and ``conditions`` unit
       cases.
   * - ``t3113-kprobe-multi``
     - Live ``kprobe.multi`` and ``kretprobe.multi`` links attach to two
       functions, run on entry and return, report their kind and count,
       unload cleanly, and reject a missing target
   * - ``t3114-java-agent``
     - A Java load under a umask of ``077`` writes the jar sealed,
       readable by an unprivileged user and unchangeable by root, in a
       directory root cannot move while the state root stays ``0700``,
       names it in ``JAVA_TOOL_OPTIONS`` in a ``0644`` file of a ``0755``
       directory, measures a ``java_load`` that ``status``
       counts as in place and lists with the location ``java``, and
       refuses a second load; one signed by a key
       not enrolled, one relabelled BPF with a loader its header bounds
       admit, and a BPF unload directive that names the agent are
       refused; the unload removes options and archive, measures a
       ``java_unload`` and leaves a jar whose agent does nothing
   * - ``t3115-af-alg-block``
     - The CVE-2026-31431 mitigation of ``upatches/kernel-cve``, built
       from its shipped source, driven by the shipped reproducer against
       the ``AF_ALG`` aead interface the CI kernel enables: the probe
       reaches the ``algif_aead`` decrypt before the load (``SAFE`` or
       ``BROKEN``), is refused (``BLOCKED``) while the mitigation is
       loaded with no ``AF_UNIX`` socket refused, and reaches the path
       again after the unload
   * - ``t3117-copyfail-detector``
     - The CVE-2026-31431 copy-failure detector of ``upatches/kernel-cve``,
       built from its shipped source: ``socket_sendmsg`` marks an ``AF_ALG``
       socket whose send carried a zero-copy splice, ``aead_recvmsg`` counts
       every op as ``activity`` and, for a marked socket whose op failed, a
       ``hit``. A spliced failing decrypt moves both counters; an ordinary
       copying failing decrypt moves only ``activity``; the unload removes it
   * - ``t3118-fentry-fexit``
     - Live ``fentry`` and ``fexit`` links attach to ``vfs_fallocate()``
       from one upatch, and the load and ``get`` name each kind. The
       ``fentry`` program sees a call with its arguments and follows a
       pointer among them to the file's inode number. The ``fexit``
       program sees a call that succeeds and a call the kernel refuses,
       each with the arguments as passed and the value returned. The
       unload detaches both
   * - ``t3119-fmod-ret``
     - Live ``fmod_ret`` links. On ``security_task_setnice()``, a target
       on every kernel, the program fails the one call it is written
       for, the caller gets its error, another call runs, and the unload
       lets the refused call through again. On ``vfs_fallocate()``, on a
       kernel whose BTF carries the tags of
       ``CONFIG_BPF_FMODRET_SCAN``, the same holds for a listed error,
       an ``fentry`` program runs before the skip, an ``fexit`` program
       sees that error with the arguments of the skipped call, and a
       program that returns an error outside the list is refused as
       ``verifier_rejected``. On a kernel without tags, the load for
       ``vfs_fallocate()`` is refused the same way
   * - ``t3120-sleepable``
     - Live ``fentry.s``, ``fmod_ret.s`` and ``fexit.s`` links attach to
       the entry point of ``chdir(2)`` from one upatch and report their
       kinds. Each program reads the path from user memory with
       ``bpf_copy_from_user()``, which only a sleepable program may
       call. The ``fmod_ret.s`` program fails the one call it is written
       for, the caller gets its error, the other two programs see that
       call, another call runs, and the unload detaches all three

``tpm`` (4)
~~~~~~~~~~~

.. list-table::
   :header-rows: 1
   :widths: 36 64

   * - Test
     - Covers
   * - ``t4001-tpm-wire``
     - Policy digests, names, attestation structures, key derivations
       and credential blobs against values computed independently; the
       public areas of the three keys of evidence, and the refusal of
       every other pairing of name algorithm, cipher and scheme
   * - ``t4002-eventlog-pending``
     - The initrd's pending record and its adoption
   * - ``t4003-register``
     - Register lifecycle before ``init``, binding, ``attest``,
       ``verify``, ``predict`` and ``challenge``, a TPM reset, the note
       on an endorsement key that is not on P-384 and its refusal with
       ``--require-p384-ek``, the refusal of a challenge made for
       another endorsement key. Runs in the register VM
   * - ``t4004-config-attest``
     - Config activation in the evidence and its verification. Tests both PCR
       and NvPCR configurations, the qualifying data of the TPM signatures
       and rejection of an incomplete snapshot. Runs in the register VM
   * - ``t4005-tpm-session``
     - Salted HMAC and policy sessions, P-384 and RSA credential
       activation, rejected key pins, forged and replayed extension
       replies, forged NV, PCR, clock and policy-digest readbacks, and
       refusal of TPM logging overrides during bootstrap and enforcement.
       An unsalted negative control accepts a forged acknowledgment
       with an empty or SHA-256 response HMAC; malformed lengths are refused.
       Salted sessions reject it and leave the real measured value unchanged.
       ``attest`` carries this boot's records, none without a log, and
       fails on a log with a line it cannot read rather than carry the
       records before it. The attestation key is on P-384 and signs
       with SHA-384, its quote carries the SHA-384 of the PCR it
       selects, and ``attest verify`` passes the key and signature
       checks of the evidence ``attest`` collects from the simulator.
       ``attest`` answers a challenge for its endorsement key with the
       credential, and refuses the same challenge under another
       endorsement key's name, whose blob the TPM would take
   * - ``t4006-keepalive-quotes``
     - The quotes of :src:`testing/fixtures/keepalive/quotes.tsv`: each
       row's ``body_sha256`` is SHA-256 of its body file, and fails on
       a body altered by one byte; every row verifies under
       ``shirudo-quote-check`` without a TPM, node A's rows under one
       key and node B's under another, each on P-384 with SHA-384; a
       quote over an altered body is ``body_mismatch``; with the
       libtpms simulator built, the capture script rebuilds a file that
       verifies, with such keys
   * - ``t4007-status-eventlog``
     - ``status --include-eventlog`` lists the eventlog line by line: a
       NUL in the log hides no record behind it and its line reads as
       ``unparseable``, an append that did not finish is no entry, and
       the entries counted are the entries listed
   * - ``t4008-predict-tree-events``
     - ``attest predict`` folds the leave of a upatch tree as
       ``SHA256("shirudo-tree-leave\0" || last_seq || projection_root ||
       tree_id)``: the tree, the cursor and the root each change the
       register, a leave is no tree operation of the same numbers, and
       one without a tree, a cursor or a root is refused
   * - ``t4010-systemd-enroll``
     - ``shirudo-enroll.service`` as text: what it runs and after what,
       its retries, that it does not hold up the boot, and the packages
       that enable it
   * - ``t4101-initrd``
     - The production configuration: ``init`` from the initrd, its
       messages in the journal once, adoption, PCR 11 after the binding,
       pins under ``/run``, a successful PID 1 pivot in the TPM guest,
       shared propagation and unchanged boot mount tamper counts. A
       task other than PID 1 may share the bpffs again and may not make
       it private, through ``mount(2)``. Sharing a plain directory
       under ``/run``, as ``ip netns add`` does, gets the kernel's
       ``EINVAL`` and no ``BpffsMount`` count
   * - ``t4102-tpm-chain``
     - Replay, measured load and unload, evidence from the VM's TPM,
       challenges with P-384 and RSA endorsement keys, the refusal of
       one made for another endorsement key. Default and requested
       status JSON give the saved log's size and entry count before a load,
       after it and after the unload. Only the requested report lists the
       projected records, in file order.
   * - ``t4103-nv-writer``
     - The ``tpm_command`` guard: root without authority cannot extend
       the register, through inherited and nonblocking descriptors
       too
   * - ``t4104-keepalive-quote``
     - The keepalive quote under ``shirudo-quote-check``: it covers the
       body, its signer is the attestation key of ``attest`` under the
       endorsement hierarchy, a later quote has a later clock, and a
       body altered by one byte is ``body_mismatch``

``image`` (5)
~~~~~~~~~~~~~

.. list-table::
   :header-rows: 1
   :widths: 36 64

   * - Test
     - Covers
   * - ``t5001-config-image``
     - Image builder and ``veritysetup`` format, superblock and size
       checks, the ML-DSA-87 root signature, runtime acceptance by the
       exact root, the generator scripts and their refusal of a
       certificate that is not ML-DSA-87, and multiple config certificates
   * - ``t5002-image-config``
     - Settings a config may set, symbolic links and special files
   * - ``t5003-image-keys``
     - Signer set and revocation records in a config; a runtime
       certificate or a vouched signer whose key is not ML-DSA-87
       refused, at validation and for a live update
   * - ``t5004-image-cli``
     - Local key and repository changes refused, ``config`` output,
       repository certificates inside the image, tree trust
   * - ``t5005-image-cleanup``
     - Candidate removal and its ``EBUSY`` retries
   * - ``t5006-image-bootstrap``
     - Bootstrap settings in the initrd, ordered config verification keys,
       duplicate paths and too many keys
   * - ``t5007-config-update``
     - Activation events, the pending latch across a resume and a TPM
       restart, interruption, locks, symbolic links in state
   * - ``t5008-text-lines``
     - Long lines and NUL bytes in settings files
   * - ``t5009-config-stage``
     - Staging without activation or measurement, selection on the next
       TPM reset and not after a resume or a restart, cancellation, stale
       parents, malformed records and process death while replacing a
       staged selection
   * - ``t5010-signer-algorithm``
     - With a boot config that vouches for an RSA signer, the initrd's
       ``init`` refuses the trusted set and names the certificate,
       ``.bpf`` stays empty and the target runs without enforcement.
       Runs in the signer-algorithm VM
   * - ``t5100-verity-stage``
     - A new signer may be staged without live enrollment, activation or
       measurement; same-boot init leaves it staged and cancellation is
       idempotent
   * - ``t5101-verity-boot-signers``
     - The ``.dm-verity`` keyring, boot enrollment of a vouched signer,
       refusal of a config that needs a new signer or vouches for an RSA
       one
   * - ``t5102-verity-config``
     - Config classification, corruption, live activation from A to B,
       refusal of a kernel-trusted config signer not named by the runtime
   * - ``t5103-verity-cli``
     - Key and repository changes require a signed config
   * - ``t5104-verity-revocation``
     - Signed revocation unlinks the signer and purges its measured
       tracing and XDP upatches and their archives
   * - ``t5105-verity-interruption``
     - An interruption after measurement blocks changes and attestation
   * - ``t5106-verity-revocation-boot``
     - In ``functional/image-reboot/``, a VM of its own that boots
       twice. A staged config that revokes a signer is activated by the
       next boot from the initrd: the signer is not enrolled, the archive
       of the upatch it signed is purged and not restored, and a load it
       signed is refused
   * - ``t5107-verity-revocation-archive``
     - In ``functional/image-reboot/``, with ``t5106``. An archive cut
       short, which no signer can be read from: a live update with
       revocation records refuses and changes nothing, before the boot
       and after it; the boot that revokes completes ``init`` and leaves
       the file, its upatch is not restored, and ``status`` and the
       keepalive show the smaller loaded set without a condition for it

``tamperproof`` (6)
~~~~~~~~~~~~~~~~~~~

.. list-table::
   :header-rows: 1
   :widths: 36 64

   * - Test
     - Covers
   * - ``t6001-seal-create``
     - The creation helpers label what they create under a labeled
       directory
   * - ``t6002-seal-seccomp``
     - The seal builds with either seccomp layout in ``vmlinux.h``
   * - ``t6003-tamper-points``
     - Every tamper and integrity counter has a name and a meaning
   * - ``t6004-conditions``
     - Status conditions: both keyrings, register, pins, config
       activation
   * - ``t6005-mode-objects``
     - The embedded admission and seal objects include image
       enforcement
   * - ``t6006-harden``
     - Memory locking at startup, failing closed
   * - ``t6007-output-paths``
     - Output paths: no symbolic links, directories or devices; a failed
       write removes only the file written, where it was opened
   * - ``t6008-status-terminal``
     - A host name that holds an escape sequence reaches the terminal of
       ``status`` as ``?`` for each control byte, and the JSON report
       escaped
   * - ``t6101-mode-objects``
     - Device, memory and config-root guards are pinned
   * - ``t6102-siggate``
     - A foreign-signed upatch is refused
   * - ``t6103-lsm-deny``
     - An unsigned userspace ``BPF_PROG_LOAD`` is denied
   * - ``t6104-prog-load-keyring-gate``
     - A valid signature against a keyring of the caller's is denied
   * - ``t6105-mount-lockdown``
     - Unmount, lazy unmount, remount and mount over the bpffs
   * - ``t6106-pin-rename``
     - Renames in the bpffs
   * - ``t6107-bpf-cmd-deny``
     - ``bpf()`` commands left to shirudo or denied, opening pins,
       maps and links
   * - ``t6108-tamper-counters``
     - Counters move with refusals and root cannot reset them
   * - ``t6109-map-lockdown``
     - Map descriptors, pin reads and serializer test runs
   * - ``t6110-pr-set-mm-identity``
     - ``PR_SET_MM`` executable changes
   * - ``t6111-seal-scratch``
     - The seal against root, including policy xattr add, update and
       removal, root at a file system uid that cannot read the label,
       directly and through an idmapped mount, chattr and rmdir
   * - ``t6112-key-permission``
     - The ``.bpf`` and ``.dm-verity`` keyrings cannot be changed
   * - ``t6113-verity-authority``
     - Task authority on exec, fork and failed exec
   * - ``t6114-output-paths``
     - Output paths aimed at sealed state; ``genkey`` refused on a target
   * - ``t6115-archive-restore``
     - Artifacts brought into the archive, a hidden state directory,
       ``/etc/initrd-release``
   * - ``t6116-attach-scope``
     - ``attach_scope_mismatch`` in a foreign network or cgroup
       namespace, and through a substituted PMU
   * - ``t6117-signed-metadata``
     - Edited attach metadata, name, map count and unload target
   * - ``t6118-foreign-entries``
     - Entries root brings into sealed directories
   * - ``t6119-perf-attach``
     - ``PERF_EVENT_IOC_SET_BPF``, and a kprobe multi link of root's own
       for a loaded upatch's program
   * - ``t6120-umount-above``
     - Unmounts above the bpffs, by subtree and by propagation
   * - ``t6121-bpffs-entries``
     - Directories, symbolic links and hard links in the bpffs
   * - ``t6122-persist-undo``
     - A load whose archive copy fails is undone
   * - ``t6123-foreign-state-root``
     - An unlabeled state root bound over the path
   * - ``t6124-overlay-copy-up``
     - An overlay over the state root
   * - ``t6125-tpm-identity``
     - A substituted TPM is refused by its session key name; a proxy
       forwarding the enrolled TPM cannot suppress an extension and
       make a signed load succeed without measurement
   * - ``t6126-kexec``
     - ``kexec_file_load`` and, where available, ``kexec_load`` are
       refused and counted
   * - ``t6127-proc-substitution``
     - Config read through a substituted ``/proc``
   * - ``t6128-register-lock``
     - The lock that keeps register and eventlog in step, the same in a
       mount namespace of root's own
   * - ``t6129-keyring-seal``
     - The exact keyring check at ``init``
   * - ``t6130-verity-devices``
     - Image mount flags, device-mapper table changes, mount changes
   * - ``t6131-verity-process``
     - ``ptrace`` and memory writes to an image-authorized task
   * - ``t6132-verity-hidden``
     - A hidden bpffs cannot make shirudo fall back to host settings
   * - ``t6133-seal-init-xattr``
     - Labels at inode creation
   * - ``t6134-seal-task``
     - ``ptrace``, ``/proc`` reads and perf events on a running
       shirudo; only attach mode counts
   * - ``t6135-task-descriptors``
     - Descriptors through ``/proc`` and ``pidfd_getfd``
   * - ``t6136-secure-exec``
     - Secure-exec mode, no program interpreter, and the library
       variables a target refuses
   * - ``t6137-traced-exec``
     - A traced task cannot exec shirudo
   * - ``t6138-upatch-integrity``
     - A mutated loader, the payload binding, links by pin or id
   * - ``t6139-serializer-runs``
     - Repeated peeks and concurrent drains
   * - ``t6140-status-keyrings``
     - Status reports both keyrings with each certificate's frozen key
   * - ``t6141-policy-inheritance``
     - Task policy accumulates across parent exec, child exec and
       interpreter handlers
   * - ``t6142-policy-socket-inheritance``
     - Task policy is inherited by a listener and its accepted socket
   * - ``t6143-unmeasured-load``
     - A load stopped before its extend is counted, reported by status
       and undone by the next upatch load or unload
   * - ``t6144-returned-archive``
     - The archive directory with its mark evicted takes nothing and
       lets no labeled archive out; an archive without a record of its
       load is reported, not restored by init and removed by the next
       upatch command
   * - ``t6145-core-dump``
     - An exec of the runtime that fails after its mark is committed
       dumps core without authority: the dump cannot unlink a pin or
       replace a sealed file, and ``SealCoreDump`` counts it
   * - ``t6146-uprobe``
     - A uprobe set through tracefs on the runtime binary leaves the
       commands it reaches without authority, counted as
       ``SealUprobe``, until it is removed
   * - ``t6147-forged-records``
     - A load in a namespace with a ``/run`` of root's making and a
       forged pending record, or another boot ID bound over ``/proc``,
       detaches nothing: the undo pass takes only the records the
       register vouches for
   * - ``t6148-read-once``
     - A load and an unload stage nothing in sealed state, and the
       archive holds the bytes the load read
   * - ``t6149-config-root``
     - A directory of the config image bound in place of its mount, in a
       namespace with a ``/run`` of root's making, is refused as the
       config
   * - ``t6150-ancestor-rename``
     - The directories above the state root carry the ancestor mark; a
       rename of one and the removal of the mark are refused and counted,
       and a directory beside the state root still renames
   * - ``t6151-personality``
     - Started under ``setarch --uname-2.6``, shirudo still reads the
       kernel's release
   * - ``t6152-exec-shared``
     - The exec of the runtime binary by a task that shares its
       ``fs_struct`` is refused and counted; another program's is not
   * - ``t6153-xfs-attrmulti``
     - The ``XFS_IOC_ATTRMULTI_BY_HANDLE`` number on another file system
       is not refused or counted, and on an XFS image it is refused and
       counted. The XFS case needs XFS in the kernel and ``mkfs.xfs``,
       which the slim test VM kernel lacks
   * - ``t6154-lockdown``
     - A module without its signature, a PCI config write,
       ``/proc/kcore`` and ``/dev/mem``, where the kernel has them, are
       refused, all but the last counted on their integrity counters,
       which ``status``, its JSON and the keepalive report, and a read
       of ``/sys/power/state`` counts nothing
   * - ``t6155-mountpoint-removal``
     - From a namespace without ``/run``, an ``rmdir`` and a rename of
       the directory init's ``/run`` covers are refused and counted, and
       the private bpffs stays mounted
   * - ``t6156-rlimit``
     - A command writes past the file size limit it was started with,
       outlives an interval timer set before its exec, and refuses
       another task's ``prlimit``, counted as ``SealRlimit``
   * - ``t6157-kernel-options``
     - The test kernel, which signs its modules, passes the pre-flight
       check of module signatures
   * - ``t6158-bpffs-move-detach``
     - The bpffs cannot be moved away and detached: a legacy ``MS_MOVE``
       and a ``move_mount(2)`` of the bpffs, and of ``/run`` above it,
       are refused and counted after ``mount_setattr(2)`` was asked to
       make the parent private; a legacy propagation change on the
       bpffs ancestry and a ``pivot_root`` in its namespace are
       refused; a legacy move of an unrelated mount is refused
       where ``move_mount(2)`` is not; the same changes in a private
       mount namespace are harmless
   * - ``t6159-bpffs-second-mount``
     - A legacy ``MS_BIND`` gives the private bpffs a second mount point
       in a mount namespace of root's. Through it a pin is not unlinked,
       renamed or opened, and the second mount is not unmounted,
       remounted or mounted over; each refusal is counted, and nothing
       reaches the namespace of ``init``

``bpm`` (7)
~~~~~~~~~~~

.. list-table::
   :header-rows: 1
   :widths: 36 64

   * - Test
     - Covers
   * - ``t7001-bpm-cli``
     - Subcommands, reference validation before network access, source
       and tree configuration lines, ``config register add`` refusing a
       certificate that is not ML-DSA-87 or not DER, ``install``,
       ``upgrade`` and ``uninstall`` refused without enforcement
   * - ``t7002-bpm-info``
     - READMEs of local and OCI packages, archive integrity, a download
       kept in a memory file rather than in ``/tmp``, one key
       fingerprint from a certificate, a package and a download, and the
       control characters of a README and of a member name shown as
       ``?`` by ``info``, ``info upatches`` and ``info data``
   * - ``t7003-bpm-key``
     - ``bpm key`` from files and OCI references, ``key add`` refusing a
       certificate that is not ML-DSA-87 or not DER, ``bpm pull``, which
       replaces no file, not even after a failed digest, and names none
       after a layer title that is not a package name; as root, in a
       private mount namespace, ``key add`` and ``config register add``
       installing the DER certificate they read and nothing for one
       they refuse, and the trusted set loading from the installed key
   * - ``t7004-bpm-repo-update``
     - The repository update unit and timer and their package
       scriptlets, as text
   * - ``t7005-bpm-publish``
     - ``bpm build``, the ``fixes`` lists it takes and refuses, and its
       refusal of a target below another member and of members a target
       could not unpack together, ``bpm push`` with a signed index,
       ``bpm tree append`` and its refusal of an XDP device class two
       upatches of a tree select, which a Java upatch beside them does
       not trip, and of an entry no target would take,
       each before anything is uploaded, its refusal to extend a tree
       without ``--tree-id`` or with another tree's id, to start
       one where a manifest is served without its layers, and to extend
       another generation than ``--parent-digest`` names, the one entry
       of a package ``--entry`` names, A-to-B tree
       signing-key rotation with explicit predecessor verification, and
       an ``oci://`` package taken by its tag and ``--package-digest``,
       refused when the tag serves another manifest, and the ``accepts``
       list ``--accept-from`` signs, which the next generation carries,
       ``--accept-none`` drops, and which takes neither the tree itself,
       what is no tree ID nor a seventeenth tree
   * - ``t7006-policy-labels``
     - Beefile policy declarations are serialized into the signed
       upatch section, a path with a pattern as it is written;
       ``bpm build`` refuses a wildcard in a directory component, a path
       that ends in ``/`` and a relative one
   * - ``t7007-bpm-tree-fixes``
     - ``bpm tree append`` writes ``fixes`` on an ``add`` in byte order,
       after ``artifact`` and outside ``operation_digest``, none on a
       ``delete``, carries every earlier operation's list into the next
       generation, and refuses to carry a list it would not write
   * - ``t7008-bpm-tree-show``
     - ``bpm tree show`` prints the manifest digest and the signed
       document verbatim, ``fixes`` included, refuses a signature by
       another key, a classical certificate, a wrong certificate, a
       tampered layer and a document
       ``tree sync`` would refuse with the errno sync reports, and
       writes nothing to the registry; with ``--walk`` prints a tree
       never sealed as without it and every segment of a tree sealed
       by ``--segment-ops 1`` oldest first, stops at ``seq`` 0 from a
       sealed segment, and refuses a tree whose sealed segment is gone;
       ``bpm tree append`` refuses the ``beta`` tree served in place of
       ``stable``
   * - ``t7009-bpm-tree-seal``
     - ``bpm tree append`` seals a segment at ``--segment-ops``, a value
       that may change between appends, or before one append would pass
       512 operations, never splits an append, tags the sealed manifest
       ``segment-<k>`` with its bytes unchanged and keeps a tag an earlier
       run left, starts the next segment with the sealed head, digest and
       a ``history_root`` recomputed independently, carries ``fixes`` and
       selectors across a seal, refuses a current segment that does not
       verify, refuses an XDP ``add`` whose class a live ``add`` of a
       sealed segment selects and takes it once a later segment deleted
       that ``add``, and fetches no sealed segment for an ``add`` without
       XDP classes
   * - ``t7010-bpm-slow-registry``
     - A registry that trickles a package fast enough for the low-speed
       limit is cut off at the transfer's total deadline
   * - ``t7011-bpm-config-base``
     - ``bpm config update`` refuses an ``oci://`` base package without
       ``--base-digest``, the option with a local base, a malformed
       digest and a registry that serves another manifest
   * - ``t7012-bpm-bearer-token``
     - The token a registry's realm returns goes with the next request,
       the answer's own member and not one a string or a nested object
       names, and a realm that answers with an empty body, or with a NUL
       ahead of or behind a token, fails the pull before any request
       carries a token, with registry credentials set as without; a
       challenge whose scheme only starts with ``Bearer`` or ``Basic``
       gets neither a token nor credentials
   * - ``t7013-bpm-tree-create``
     - ``bpm tree create`` publishes a signed first generation without
       operations, which ``bpm tree show`` verifies, with the trees
       ``--accept-from`` names, each once; refuses a reference that
       holds a publication, its own, another tree's or another key's,
       and one whose manifest is served without a layer, a tree that
       accepts itself and its usage errors, each without writing to the
       registry; another reference of the repository takes a tree of its
       own; ``bpm tree append`` extends the tree from sequence number 1
       and carries its ``accepts`` list
   * - ``t7015-bpm-tree-merge``
     - ``bpm tree create --merge-from`` publishes a merged tree whose
       first generation names its sources, each with a cursor at 0, a
       merged tree among them; refuses a source that is not
       ``<repository>#<tree-id>``, one named twice, the tree itself, a
       source the reference does not hold, one that holds another tree
       or that another key signed, and one that merges the new tree in
       turn, at any depth, each without writing to the registry; ``bpm
       tree append`` refuses a merged tree and still extends its sources.
       ``bpm tree merge`` copies what the sources published since the
       last run in the order of the sources, each copy with its
       ``from``, ``fixes`` and artifact, and moves the cursors; publishes
       nothing when nothing is new; copies a merged tree into another,
       through a sealed segment too; refuses an ``add`` and a ``delete``
       of a name another source holds live until that source deletes
       it, a tree that merges none, a source replaced by a shorter tree
       and one whose history was rewritten, each with nothing written
   * - ``t7014-put-shields-service``
     - ``tools/put-shields --service`` puts each tree entry of a package
       it pushed into the catalog of a upatch service with ``shirudo
       backend upatch put``, against a stand-in for the service: the
       ``PUT`` of the shield's ``id`` with the reference and digest
       pushed, its fixes, selector and description, the token of
       ``UPATCH_TOKEN_FILE`` for a URL and the session's for
       ``upatch``, the authority of ``UPATCH_CA_FILE``, a refusal of
       the service and a service out of reach after the push, and the
       wrong usage of the option before anything is built
   * - ``t7101-bpm-tree``
     - Tree sync with a selector
   * - ``t7102-bpm-tree-sequential``
     - Re-sync and the next generation
   * - ``t7103-bpm-tree-delete``
     - A delete operation and adding the upatch back
   * - ``t7104-bpm-tree-kconfig``
     - A kconfig selector the target cannot read stops the sync where it
       is; the operation applies once the config reads
   * - ``t7105-bpm-tree-loaded``
     - An add whose upatch is already loaded with its payload counts as
       installed; a direct load of it is still refused
   * - ``t7106-bpm-tree-outcomes``
     - The outcomes record: a line for an applied, an unmatched and a
       module-absent operation, one line for each ``seq`` after a sync
       killed between the register extend and its state, and the
       accepted publication on record after a sync that failed at a
       fetch; the record agrees with the tree eventlog and the
       operations' digests throughout
   * - ``t7107-bpm-tree-fixes-ignored``
     - A publication whose operations carry ``fixes``, well-formed and
       malformed, on an ``add``, a ``delete`` and an operation without a
       match, syncs with the outcomes, state and tree eventlog of the
       same operations without it
   * - ``t7108-bpm-tree-segments``
     - In ``functional/bpm-segments/``, a VM of its own, so that the node
       starts without a tree, on a tree ``bpm tree append --segment-ops
       2`` published and a bundle that lowers the walk limits to 4 and 6
       operations. A new node refuses a walk past its limit before it
       fetches a sealed segment, then walks back through four segments,
       past the running limit, and applies them with the tree eventlog,
       ``tree_op`` records, projection root and outcomes of the
       operations taken as one publication; a node inside the current
       segment fetches only it; a walk stopped between two segments, at
       a registry request held, or with an operation pending, resumes
       with a shorter walk and applies no operation twice; a forked
       predecessor fails the base check and a forked current segment the
       prefix check; a sealed segment the registry lost, a predecessor
       ending before its successor's base and a running node's walk past
       its limit are refused with nothing applied; a dry run walks and
       records nothing; ``init`` walks nothing and takes the projection
       root one publication gives; ``bpm tree show --walk``, run by the
       bundle on the operator host, printed every segment of the tree
       oldest first, each as plain ``show`` prints it and naming the
       one before
   * - ``t7109-bpm-tree-keepalive``
     - ``status --keepalive``: the keys of the body in order, its tree
       keys and mask as ``state.json`` and the outcomes record have them
       over the last 7 operations, the bundle's lowered window,
       flags bit 4 after a sync is killed after its load, and after the
       sync the loaded set its mask folds to and the masks of node A and
       node B
   * - ``t7110-bpm-tree-window``
     - In ``functional/bpm-segments/``, after ``t7108``, with the
       keepalive window lowered to 7 operations: ``status --keepalive``
       on a node of the segmented tree gives the ``base_seq``,
       ``base_root`` and mask of the outcomes record over the last 7
       operations up to the head, from inside a segment older than the
       recorded one, as the window slides with each segment and while an
       operation is pending, its operations past ``last_seq`` not reached
   * - ``t7111-bpm-tree-manifest``
     - The signed layers of a publication served under a manifest that
       is not the one ``bpm tree append`` writes are refused before the
       node records anything, and the publisher's form is taken again
   * - ``t7112-bpm-tree-java``
     - A Java upatch through the tree: an ``add`` installs its jar and
       names it in ``JAVA_TOOL_OPTIONS`` under a ``java_load``, a
       ``delete`` takes the agent and the options out under a
       ``java_unload``
   * - ``t7113-bpm-tree-pending-passed``
     - In ``functional/bpm-pending/``, a VM of its own, on the tree
       ``t7108`` walks: a sync stopped after ``pending.json`` and before
       the measure, under labels that select the operation, and a sync
       under labels that select none, which passes it and leaves its
       record behind the cursor; the next segment, which no longer
       holds the operation, then syncs, removes the record and goes on
   * - ``t7114-bpm-trusted-links``
     - A dry run of ``bpm tree sync`` takes the ``REGISTRY_AUTH_FILE``
       and ``BPM_OCI_CA_FILE`` it is given under ``/etc/shirudo``
       through root's absolute, relative and directory links into a
       directory of root's elsewhere; an auth file or CA certificate
       reached through a link another user owns, or an auth file through
       a directory others can write that holds a link, is refused with
       its message before any request
   * - ``t7115-bpm-package-uninstall``
     - BPM installs a signed upatch from the fixture registry. With the
       private bpffs bound over the package or its directives, or a
       sealed directory bound over the directives, in a mount namespace
       of root's, uninstall refuses and the pins, the archive and the
       state stay. Without a bind it detaches the link and retires the
       package tree, archive and state.
   * - ``t7116-bpm-package-install``
     - BPM installs a signed upatch from the fixture registry and keeps
       the archive beside the version. With a sealed directory bound
       over the staging directory or the package store, or the private
       bpffs bound over the store, in a mount namespace of root's,
       install refuses: neither the archive nor the version lands in
       what the bind shows, nothing is loaded and no state is written.
       Without a bind it installs again.
   * - ``t7117-bpm-tree-id``
     - A subscription that names its tree with ``tree_id``, on a node
       that follows a tree: the node stays, under ``leave_check``, when
       the tree named is not the one published, the publication of the
       tree named is taken, and a ``tree_id`` that is no tree ID is
       refused before any fetch
   * - ``t7118-bpm-tree-leave``
     - In ``functional/bpm-migrate/``, a VM of its own. A node without a
       tree is refused, under ``tree_identity``, a publication of
       another tree than the one named. A node that follows a tree
       stays on it under a subscription without ``tree_id``; a dry run
       reports the leave and makes none; a sync leaves the tree, with an
       ``upatch_unload`` of the reason ``tree_leave`` for each upatch the
       tree loaded, in name order, then a ``tree_leave`` event of the
       cursor and root, and joins the new tree from its first
       operation; ``status`` reads ``ok`` and the evidence verifies
       after it; the node does not leave for a publication older than
       the one it left that tree at, and joins the tree again at one
       that is not
   * - ``t7119-bpm-tree-service``
     - In ``functional/bpm-migrate/``, after ``t7118``. A subscription
       that names a tree service nothing answers at fails the sync under
       ``assignment_fetch`` and leaves the node on its tree with what
       the tree loaded; one that names a service and a reference, a
       repository and a service's authority, or an authority the
       config image does not hold, though the host does, is refused
       before the node asks anyone
   * - ``t7120-bpm-tree-empty``
     - In ``functional/bpm-migrate/``, after ``t7119``. A node told to
       follow a tree that ``bpm tree create`` published without
       operations leaves its tree, measured, and joins the empty one at
       sequence number 0 with nothing loaded and no tree record but the
       leave; a second sync changes
       nothing; the first operation ``bpm tree append`` adds is applied
       as sequence number 1, with ``status`` ``ok`` and evidence that
       verifies, and a delete takes the upatch out again

``otel`` (8)
~~~~~~~~~~~~

.. list-table::
   :header-rows: 1
   :widths: 36 64

   * - Test
     - Covers
   * - ``t8001-otel-map``
     - OTLP mapping, retries, S3 uploads, the insecure override
   * - ``t8002-map-export-config``
     - Map export and enroll settings
   * - ``t8003-systemd-map-export``
     - Exporter units and timers and their package scriptlets, as text
   * - ``t8004-status-otel``
     - ``status --keepalive``, ``status --otel`` without a TPM or an
       endpoint, and the keepalive log record: its string body, its one
       quote attribute and a body JSON cannot carry
   * - ``t8005-tls-policy``
     - TLS 1.3 with a hybrid ML-KEM group only, the key shares the
       client sends and the group a server selects. For a host in
       ``tls.classical_hosts``: the ``secp384r1`` key share, the group
       a server ends up with, a hybrid group before ``secp384r1`` and
       ``secp384r1`` before ``X25519``, the fallback
       to ``secp521r1`` or ``X25519`` where the server has nothing else,
       the refusal of ``secp256r1`` alone, and that the name's address is
       not covered
   * - ``t8006-otel-transport``
     - OTLP environment variables, headers and limits, the tenant token
       as a bearer token
   * - ``t8007-keepalive-fixtures``
     - Every digest, root, set hash, mask and tree key of the keepalive
       fixtures recomputes from their example tree
   * - ``t8008-otlp-schemas``
     - The JSON Schemas of :src:`tools/backend/schema/otlp` against
       what the code sends: the body ``status --keepalive`` prints and
       the fixture bodies, the keepalive document of each verdict, the
       map snapshot, the map metrics and the reference to a snapshot in
       S3 hold, and a document with a key, an attribute, a severity, a
       scope or a body out of form is refused
   * - ``t8101-map-export-all``
     - ``upatch map --all`` and JSON lines
   * - ``t8102-otel-backend``
     - The map-export service and timer with decoders
   * - ``t8103-otel-serialized-metric``
     - Serializer metrics, peek and drain
   * - ``t8104-export-config``
     - Precedence of config, environment and command line, a failed
       export
   * - ``t8105-export-tls``
     - CA and client certificate selection, the S3 CA
   * - ``t8106-status-otel-quote``
     - ``status --otel`` on a target: one record, the body as a string
       with its keys in order, the quote as the one attribute and the
       severity of the verdict

``end2end`` (9)
~~~~~~~~~~~~~~~

.. list-table::
   :header-rows: 1
   :widths: 36 64

   * - Test
     - Covers
   * - ``t9001-dns-observability-matrix``
     - The DNS packet builders the matrix test uses
   * - ``t9101-kernel-obs``
     - ``kernel-obs`` with eight serializers, records from real events,
       draining exports and matching OTLP and ClickHouse snapshots
   * - ``t9102-kernel-obs-net``
     - Socket families and matching OTLP and ClickHouse snapshots
   * - ``t9103-kernel-obs-priv``
     - Privilege and executable-mapping records in maps, OTLP and ClickHouse
   * - ``t9104-kernel-obs-dns-matrix``
     - DNS over loopback in maps, OTLP and ClickHouse, and a label's NUL,
       dot or byte outside printable ASCII recorded as ``?``
   * - ``t9105-delivery``
     - The operator package built and installed in an operator VM
       without a TPM, which publishes ``kernel-obs``, the Java agent
       ``e2e-java`` it compiles and the precise CVE-2026-31431 mitigation
       ``cve-2026-31431-alg-splice-block``, and verifies the evidence,
       its ``java_load`` and the mitigation's load included; registry,
       tree sync, load, export and attestation on the target, a JVM a
       user manager starts picking up ``JAVA_TOOL_OPTIONS`` and running
       the agent from its sealed jar, and the shipped CVE probe, which
       reached the zero-copy splice into an AF_ALG socket before the
       sync, refused once the delivered mitigation is loaded
   * - ``t9106-policy-exec-graph``
     - A signed SHPL section labels five executables; its BPF policy
       allows unlabeled tasks to exec unlabeled files and 0x1, allows
       0x1 to exec 0x2, and denies 0x1 and socket policy B from execing
       unlabeled files; socket-storage bits allow 127.0.0.1 for policy A
       and deny it for B; final evidence includes the loaded policy upatch
   * - ``t9107-keepalive-backend``
     - The backend of ``tools/backend``: its tree ingest job loads the
       example publication through ``bpm tree show``, the example
       keepalives of node A and node B with their recorded quotes pass
       its collector and ``shirudo-quote-check``, and ``node_status``
       gives the example's results; a body altered in transit is
       ``body_mismatch``, a replayed record collapses and an older one
       does not become the latest
   * - ``t9109-pipeline``
     - The whole keepalive pipeline on a fresh edge node and node B, run
       by ``host.sh`` on the host: ``bpm build`` and ``bpm tree append``
       of a upatch with ``fixes``, tree sync on both nodes, quoted
       keepalives through the backend's collector and checker, its tree
       ingest and sbom-scan jobs, node B enrolled from its vTPM
       builder's names and the edge node left untrusted,
       ``node_status`` with the masks ``VA==`` and ``qA==``, each node's
       records against the backend's rows,
       every SBOM state, ``node_vulns`` exposure and a body altered in
       transit
   * - ``t9110-keepalive-history``
     - The backend's history of each node over a tree of segments, run by
       ``host.sh`` after ``t9109`` on the same nodes: ``bpm tree append
       --segment-ops 2`` past the lowered keepalive window, the ingest
       job loading every segment through ``bpm tree show --walk``, a
       running node's walk back, ``base_root`` verified against
       ``node_ops``, a node first seen past seq 0 reading ``gap`` and
       ``healthy``, and a shield below the window still ``shielded``
   * - ``t9111-pipeline-segments``
     - A backward walk on real data, run by ``host.sh`` after ``t9110`` on
       a second fresh edge node and node B: ``bpm tree append
       --segment-ops 2`` sealing three segments, a node without tree state
       and a node behind inside a sealed segment both fetching it by its
       digest, as the registry's access log shows, then applying forwards
       with the masks ``VQ==`` and ``mg==``, no walk once both are at the
       new segment's base, keepalives over all three segments and both
       nodes ``healthy``
   * - ``t9112-activation``
     - Enrollment through credential activation on a real vTPM, run by
       ``host.sh`` after ``t9110`` on the same nodes: the endorsement
       key on P-384 in the evidence, its certificate from the edge
       node's own test CA chaining through ``attest challenge --ek-ca
       --require-p384-ek``, another node's CA refused, the
       challenge refused by another node, the answer verified with
       ``--expect-credential``, and the key moving from ``untrusted`` to
       ``enrolled`` in the backend
   * - ``t9113-shield-rollout``
     - A shield rolled out and taken back, run by ``host.sh`` on
       x86-64, on a third fresh edge node and an empty registry:
       ``put-shields`` and ``shields-put`` listing ``java-base64`` in
       ``shield_catalog``, ``bpm tree append`` by reference and
       ``--package-digest`` creating the tree, the node installing the
       agent at seq 1, a JVM its user manager starts refusing
       ``badDecoder.jar``'s input by the guard, then ``--op delete``, the
       agent retired at seq 2 and a JVM started after it without the
       guard, then ``java-pqc-tls`` the same way at seq 3 and 4: while
       the node has it, a JVM client, pinned to ``SunJSSE`` or not, and
       a JVM server doing their TLS on BouncyCastle and completing a
       handshake only in TLS 1.3 with ``X25519MLKEM768``, refusing the
       ``X25519``, ``P-384`` and TLS 1.2 peers they take without it,
       and a JVM that ran at the load taking every peer; on SunJSSE
       taking every peer after, with ``5 head`` and ``6 set`` of the
       node's status at each step
   * - ``t9114-app-sandbox``
     - The ``app-sandbox`` upatch from its sources to a node and back,
       run by ``host.sh`` last, on a fourth fresh edge node and an empty
       registry: ``bpm build`` generating its rules with the Beefile's
       ``[[upatches.rodata]]`` generator and refusing rules for a
       sandbox without a ``[[upatches.policy]]`` table, ``put-shields``
       and ``shields-put``, ``bpm tree append`` by reference and
       ``--package-digest``, the node loading it at seq 1 and labeling
       the sandbox's files, those a pattern of the Beefile matches and
       not the target of a symbolic link it matches, a labeled program denied the executions,
       connections, datagrams, raw socket and ``.php`` creations,
       renames and writes its sandbox rules out and allowed the rest, an
       unlabeled program denied nothing, then ``--op delete`` and the
       program unrestricted at seq 2, with ``5 head`` and ``6 set`` of
       the node's status at each step
   * - ``t9115-tls-pqc-kex``
     - The ``tls-pqc-kex`` upatch from its sources to a node and back,
       run by ``host.sh`` on x86-64, on a fifth fresh edge node
       and an empty registry: the node's ``libssl.so.3`` checked for the
       build ID of the source's offsets and copied to the host, ``bpm
       build --uprobe-file`` against the copy signing its build ID,
       ``bpm push`` and ``bpm tree append`` by reference and
       ``--package-digest``, the node loading it at seq 1 and labeling a
       copy of ``openssl``, the copy's ``s_server`` refusing every TLS
       handshake but TLS 1.3 with ML-KEM once restarted and not before,
       the ``kex`` counters by server and key exchange, then ``--op
       delete`` and every handshake completing at seq 2, with ``5 head``
       and ``6 set`` of the node's status at each step
   * - ``t9116-enroll``
     - A node enrolling itself through the enrollment service of
       ``tools/backend/servers``, run by ``host.sh`` last, on a
       sixth fresh edge node, with the ``tpm`` provider: the unit
       retrying while the service is down without holding up its start,
       a key the token's tenant does not claim, with and without the
       claim of another tenant, and a certificate of another authority
       refused, the unit enrolling the node, the marker and
       ``status``, the backend's trust, binding and record, that record
       verified again offline with ``attest verify``, an enrolled node
       asking no more, ``--force`` adding no record, and no credential
       in the service's log
   * - ``t9117-tree-service``
     - A node whose tree a tree service names, run by ``host.sh`` on a
       seventh fresh edge node: the sync that fails while the service
       is down, the operator API, called with ``shirudo backend``,
       refusing a call without a token of its issuer and saying who a
       good one speaks for, an operator who logs in with the key of
       ``shirudo backend issuer``, works from the session and logs out,
       a node no group holds syncing nothing, a key that has
       not enrolled refused and ``node get`` not finding it, then
       answering with its enrollment and a null group once it
       enrolled, the node enrolled into acme and asking
       with a tenant token ``shirudo backend tenant token`` had the
       service make, in a config image the test builds and the node
       activates, joining its group's tree, a second tenant that can neither read nor take it,
       a second token the service makes for acme, written to a file
       only the user reads, and one the policy names, which
       ``tenants-put`` loads, each getting the node its assignment, the second tenant neither reading nor
       retiring it and getting none with a token of its own, and the
       retired token getting none while the policy's is not retired,
       an operator logged in to that second tenant who lists its own
       tree and nothing of acme's, gets status 404 for acme's tree and
       node and leaves acme's records and the node's tree as they were,
       ``login`` keeping no session for a key the key file lacks, for
       another issuer or for another audience, the move to another tree refused until that tree's signed
       publication accepts the first, then the leave, measured, and the
       join, the evidence verified offline, the assignment and its
       changes in the backend, the delete of a group refused while the
       node is in it, the node taken out of its group syncing
       nothing and keeping its tree, the node list of each tenant, a
       tree deleted only once no group is on it and only by its
       tenant, lists of groups, trees and nodes cut at the 8 entries
       the policy sets or the fewer a ``limit`` asks for, with the
       name to go on after and each record read and deleted, and a tree merged by hand from the two, refused while
       both hold the upatch, that the node leaves its tree for, with
       the digests and roots of the three trees and of the node on
       each recomputed
   * - ``t9118-upatch-service``
     - A upatch rolled through two trees the upatch service publishes,
       run by ``host.sh`` before ``t9119``, on a node of its own: each service
       refuses the token of the other and says who its own speaks for,
       a upatch built and pushed by
       hand goes into the catalog with ``shirudo backend upatch put``
       and a second
       with ``put-shields --service``, a tree is created without
       operations and recorded with the tree service, a node enrolled
       and bound to it joins at sequence number 0, loads the upatch once the service
       adds it, a second tenant of the policy with a token of its own
       reads an empty catalog and no tree, gets status 404 for acme's
       upatch and tree and status 403 for a reference in acme's
       namespace, and creates a tree of the same name in its own
       namespace without touching acme's, a tenant the policy does not
       name gets its session and status 404 for the rest, the node
       leaves for a second tree that accepts the first and
       unloads the upatch the service deletes there, its evidence
       verifies offline, the backend holds each change and
       ``tree-ingest-all`` loads both trees from what the tree service
       holds, a version in a tree stays in the catalog, a tree appended
       to by hand takes no change, a tree forgotten and created again
       is the tree it was, and the setup is taken apart in order: the
       node out of its group, the group, then the records of both
       trees, which the registry keeps; then a catalog and 17 trees
       listed by both services in answers of the 8 entries the
       policies set or the fewer a ``limit`` asks for, each record
       read and deleted
   * - ``t9119-merged-tree``
     - A node on a tree the upatch service merges from two others, run
       by ``host.sh`` last, on a node of its own, with ``tenant_check``
       strict and every call made with ``shirudo backend`` from the
       session of ``shirudo backend login``: a merged tree of trees the service does not publish is
       refused, the node joins the merged tree at sequence number 0,
       loads the upatch added to one source and then the one added to
       the other, the merged tree takes no upatch itself, a name both
       sources add fails the merge and publishes nothing until the
       tree that holds it deletes it, after which the node unloads and
       loads the upatch, the evidence verifies offline, the backend
       ingests the three trees, finds the merged tree to conform and
       passes check 8 for the node, holds each merge with its
       operator, check 3 fails the node until an operator of its tenant
       allows its build with ``shirudo backend build put`` and again
       once the build is deleted, and a source is forgotten only after
       the tree that merges it
   * - ``t9120-sbom-service``
     - An SBOM stored through the SBOM service and mapped to a node,
       run by ``host.sh`` last, on the node of ``t9119``, which gets a
       tenant token a tree service makes for ``shirudo backend tenant
       token`` and files its keepalive under that token's tenant, with
       every SBOM call made with ``shirudo backend sbom`` from the
       session of ``shirudo backend login --sbom``: a call without a token or
       with another service's refused, the SBOM of the node's image
       stored as the file has it and ``pending`` until
       ``jobs/sbom-scan`` reads the store, then ``ok`` with its
       finding, which ``node_vulns`` holds against the node of the
       tenant, the same SBOM put again, another refused with status
       409 and one that is not CycloneDX with 400, a list read in two
       answers, another tenant that reads, changes and removes nothing
       and stores nothing without a token of its own in the backend,
       and an image deleted from the store and the tables, which
       leaves the node without the finding

Quickstart and quick guides
~~~~~~~~~~~~~~~~~~~~~~~~~~~

:src:`.github/scripts/check-guides.py` runs the Linux quickstart and
quick guides against one interactive VM. It checks that the target is
ready, denies the documented operations, and loads and unloads a signed
upatch. It checks that the TPM answers a credential challenge and that
the evidence matches the predicted register. The remaining guides check
an upatch's map counter and install and remove a package through a local
OCI registry. The macOS workflow checks the Lima template with
``limactl validate``.

Unit suites and fuzz targets
~~~~~~~~~~~~~~~~~~~~~~~~~~~~

The unit suites in :src:`testing/unit/` cover 51 of the modules in
:src:`util/`: ``attest``, ``bpm_cleanup``, ``bpm_install``, ``bpm_oci``,
``bpm_package``, ``bpm_state``,
``bpm_tree``, ``bpm_tree_overlap``, ``bpm_tree_state``, ``chain``,
``chain_history``, ``conditions``, ``config_update``, ``crypto_openssl``,
``curl``, ``enroll``, ``eventlog``, ``format``, ``hex``, ``http``,
``identity``, ``image_cache``, ``io``,
``java_agent``, ``json``, ``kconfig``, ``kernel_abi``,
``keepalive``, ``keepalive_quote``, ``kernel_build_id``,
``kernel_prereq``, ``kernel_release``, ``keys``, ``log``, ``measured``,
``options``,
``paths``, ``report``, ``seal``, ``string``, ``sysinfo``, ``tenant``,
``timefmt``, ``tpm``, ``tree_service``, ``upatch``,
``upatch_decode``, ``upatch_pins``, ``upatch_resolve``, ``upatch_verify``
and ``xdp``, and
``overflow`` the arithmetic of
:src:`include/shirudo/overflow.h`. ``jar`` covers the
``shirudo-build`` checks of a Java agent's jar in
:src:`tools/shirudo-build/jar.c`: stored and deflated manifests, a
missing or empty ``Premain-Class``, one outside the main section, and
every truncation and byte flip of a jar. ``tree_merge`` covers the
``merge`` and ``from`` keys of a merged tree in
:src:`tools/shirudo-build/tree-merge.c`: a publication that reads back
with both, which a node's parser reads past, a tree that merges none,
sources that are other trees named once, copies that run to their
source's cursor without a gap, and keys that are not whole.
``quote_check`` covers the rows of
``shirudo-quote-check`` in :src:`tools/quote-check/row.c`, on quotes a
software P-384 key signs: every reject reason, the signer's qualified
name, the empty PCR selection and the base64 of each field. The other
modules are reached through the test helpers, the fuzz targets and the binaries
the functional tests run.

The ``image_cache`` suite interrupts an HTTPS fetch during a stalled DNS
lookup and checks that the command removes the staging directory and
restores the SIGINT disposition. It checks cleanup after a failed lookup
as well. It also checks that a fetch first removes the staging directory
a killed fetch left behind and asks for the removal of its mapping.
It keeps the staging directory when mapping removal fails and checks
that a later fetch can clean it up. It also checks publication and reuse
of a complete cached image.

The ``bpm_state`` suite reopens the pending package record at each phase.
``bpm_install`` checks that discarding an incomplete version preserves the
old one and leaves the version name free for retry. ``config_update``
checks that an obsolete stage can stay on disk without appearing as a
selection for the next boot. ``seal`` checks that staged output only
appears under its final name after publication and preserves existing
output.

.. list-table::
   :header-rows: 1
   :widths: 26 74

   * - Fuzz target
     - Input
   * - ``attest``
     - Evidence as ``attest verify`` reads it, and challenges
   * - ``attest-report``
     - The report ``attest verify`` prints on evidence, as text and as
       JSON, which give the same checks and verdict
   * - ``beefile``
     - A Beefile
   * - ``bpm-index``
     - A repository index
   * - ``bpm-info``
     - A ``.bee`` package as ``bpm info`` prints its README, its
       upatches and the ``.rodata`` of each, as text and as JSON
   * - ``bpm-package``
     - A ``.bee`` package as ``bpm install`` unpacks it
   * - ``bpm-tar``
     - The Beefile inside a package archive
   * - ``cms``
     - Certificates and detached CMS signatures
   * - ``config``
     - ``shirudo.conf``, registry sources and ``upatch-tree.conf``
   * - ``config-update``
     - The config activation history in the target's state
   * - ``decoder``
     - Map data a Lua decoder reads
   * - ``elf``
     - The build ID of a uprobe target binary
   * - ``enroll``
     - The challenge and the result of an enrollment service as a
       target reads them, and the DMI board asset tag it takes its EC2
       instance ID from
   * - ``eventlog``
     - The eventlog and its replay
   * - ``image``
     - Runtime image bootstrap settings and a config image's verity
       superblock
   * - ``jar``
     - A Java agent's jar, and a manifest in a jar written around it, as
       ``shirudo-build`` checks them
   * - ``json``
     - The JSON parser
   * - ``kconfig``
     - A kernel configuration and ``node.labels``
   * - ``kernel``
     - The kernel's ELF notes
   * - ``oci-http``
     - Registry and token server responses
   * - ``oci-manifest``
     - An OCI manifest
   * - ``oci-ref``
     - ``oci://`` references
   * - ``oidc``
     - The configuration, the device code and the tokens of an identity
       provider as ``shirudo backend login`` reads them
   * - ``otel``
     - OTLP collector responses and ``OTEL_EXPORTER_OTLP_HEADERS``
   * - ``prog-metadata``
     - A load upatch's program metadata
   * - ``quote-check``
     - A row of ``shirudo-quote-check``: a keepalive quote and the
       digest of its body
   * - ``registry-auth``
     - The container auth file
   * - ``rodata``
     - The ``.rodata`` of a ``.upatch`` as ``bpm info data`` reads it
   * - ``serializer``
     - Serializer output pages
   * - ``tpm-wire``
     - TPM structures in evidence
   * - ``tree``
     - A upatch tree publication
   * - ``tree-merge``
     - The ``merge`` and ``from`` keys of a merged tree's publication
   * - ``tree-service``
     - The assignment of a tree service as a target reads it, and the
       ``shirudo://`` endpoint that names one
   * - ``tree-state``
     - The tree's ``state.json``, eventlog and outcome lines, the record
       of a leave and of the trees a target left
   * - ``upatch``
     - A ``.upatch`` container and its decoder table
   * - ``upatch-info``
     - A ``.upatch`` as ``upatch info`` prints it, as text and as JSON

``attest-report``, ``bpm-info`` and ``upatch-info`` hold what their
command prints from a file it has not verified to what
``text_sanitize()`` leaves for a terminal, UTF-8 with no control
character but a tab, a line feed and a carriage return before a line
feed, and its JSON to one document :src:`util/json.c` reads.

Backend tests
~~~~~~~~~~~~~

The tests of the enrollment service
:src:`tools/backend/servers` run it in-process, with a stand-in
for the EC2 API and for ClickHouse and ``test/stub-shirudo.sh`` in
place of ``shirudo``, behind a TLS client that offers the hybrid groups
only. They cover, on both providers, an enrollment, an answer sent
again, an expired, changed and foreign session token, an answer whose
nonce or attestation key is not its session's, a failed verification
and its record, a key bound otherwise, the per-address limit, a
malformed and an oversized request and a client that offers classical
key exchange only; a token no tenant has and one of a tenant the node
is not in; a token made for an operator, which the policy does not
name, into a tenant for which the policy names none, the same token
once retired and once put back, with one lookup a request, a token of
a tenant the policy lacks, of another tenant and in a row that is not
an operator's, ClickHouse failing at the lookup, and a made-up claim,
which costs the lookup of its token and no call of EC2; on ``aws``, an instance refused as unknown or by
account, AMI, tag or state, a refusal served from the cache, an
instance found in a second region, and EC2 throttling, denying access
or returning a malformed key; with ``aws_roles``, an instance of an
account its tenant registered enrolled through the tenant's role and
recorded under it, a tenant with no account refused and enrolled once
it registers one, an instance held to the account, AMI, tags and
regions of its registration, a role that trusts another tenant, a
failing role beside a working one, a tenant of the policy asked the
old way, and a row the tree service did not write; on ``tpm``, an endorsement key that no
tenant claims, whose name is not its public area's, or whose
certificate does not chain, and a machine a tenant claims: enrolled
into a tenant the policy does not name under the claim's node ID,
refused for a token of a tenant that does not claim it and for a token
nobody has, enrolled whatever another tenant claims on the same key,
refused once its tenant gives it up, and ClickHouse failing at the lookup or holding a row the
tree service did not write; and ClickHouse failing. Its unit tests
cover the session token, the policy and message parsers, the limiter
and the caches, and its fuzz targets the request, answer and policy
parsers. No test runs the ``aws`` provider against EC2, and none runs
the service against a real ``shirudo attest verify``; the end-to-end
tier does the second.

The tests of the tree service, in the same crate, run it in-process
behind both of its listeners, with a stand-in for ClickHouse that keeps
its tables in memory and tokens the tests sign. They cover a node's
query for a bound, an unbound and an unknown key and a malformed one;
every operator call under a good token, with its reply and its row in
the change log; a call without a token and with one that is malformed,
expired, issued or valid later than the clock, longer-lived than
allowed, from another issuer, for another audience, signed by another
key or under another algorithm; two tenants with records of the same
names, a key one of them holds that the other can neither bind, read
nor unbind, and the key moving once its holder lets go; a tree and a
group that are in use; an answer remembered until an operator's change
and looked up again after its lifetime; ClickHouse down, with an
earlier answer still served, and failing between a change's log line
and its row; a row the service did not write; a malformed name, value,
body and query string; a list cut at 256 entries and continued; the
paths of each listener refused on the other; an oversized body; the
per-address limit of each listener; a client that offers classical key
exchange only; tokens kept out of the log; a tenant token made, read,
listed beside the policy's and retired, with each status and its rows
in the change log, a token of the policy not retired, a tenant that
can neither list, read nor retire another's, the token in the reply
that made it and in no other reply, statement, change row or line of
the service's, a node answered for a made token until it is retired,
the seventeenth token of a tenant refused, a malformed digest, query
string and body, a call without a token, ClickHouse down or failing
between the log line and the row, and a token row the service did not
write; and both listeners stopping
on request. They cover a login: the first of an account making its
tenant, its membership and its row once, two at once making one, the
cap on the tenants the service makes, a tenant made for another
account, no tenant without the policy's leave or without an account at
a connector in the token, and ClickHouse failing before the account's
row is written; and a caller's tenant taken from its account's
memberships: the only one, the one the ``Shirudo-Tenant`` header names
among several, none for an account that has not logged in, another
account's tenant refused, the memberships read once for many calls, a
token with a tenant claim refused, and the header against the token's
tenant where the claim decides. They cover the machines a tenant
claims: one claimed, read, listed, given a new node ID and given up,
each change in the log, a key another tenant claims read as unknown,
claimed as well and given up there without a change to the first
claim, the cap on a tenant's machines, and malformed names and bodies.
They cover the AWS accounts a tenant registers likewise: one
registered, read, listed, replaced and taken away, each change in the
log, the external ID of the caller's tenant and the policy's principal
in a reply and in no list, an account another tenant registers read as
unknown and registered as well, the cap on a tenant's accounts, and
malformed accounts, roles, regions, AMIs and tags. Its unit tests cover the token check claim by claim, the
key file, the keys fetched from a URL, at start, for a token under a
new key, kept after a failed fetch and at most one fetch for many such
tokens, the policy and message parsers and the name rules, and its
fuzz targets the query and record parsers, the token check with the
claims and the key file, and the policy. No test runs the service
against an identity provider.

The tests of the upatch service, in the same crate, run it in-process
behind its listener, with a stand-in for ClickHouse that keeps its
tables in memory and tokens the tests sign. They cover every call on
the catalog under a good token, with its reply, its row in the table
and its row in the change log; a put again, which writes nothing, and
one that replaces a version's description or manifest; a version put
at a second reference; a reference on another registry or outside the
tenant's namespace; a tenant the policy does not name; two tenants
with a upatch of the same ``id``; a delete without a version of a
upatch that has two; a call without a token and with one that is
malformed, expired, from another issuer, for the tree service's
audience or signed by a key the file lacks; ClickHouse down, and
failing between a change's log line and its row; a row the service did
not write and a version with two rows; a malformed ``id``, value, body
and query string; a list cut at 64 entries and continued; a path or a
method the listener does not have; an oversized body and the largest
record the form allows; the per-address limit; a client that offers
classical key exchange only; tokens kept out of the log; and the
listener stopping on request. For the trees it publishes they run the
stub's ``bpm tree create``, ``append``, ``merge`` and ``show`` against a directory
that stands for the registry, and cover a tree created, read, listed,
forgotten while no group follows it and found again; upatches added and
deleted, each as two rows and one command with the publication it
extends; a change made again, which publishes nothing; a tree created
again with another list of accepted trees; a second version of a
upatch the tree holds; a delete made from the package of the add after
the catalog moved on, and a version a tree holds kept in the catalog;
a upatch or a version the catalog lacks, and a record the registry
does not bear out; a tree record of that name elsewhere; a tree found
in the registry as asked for, with other accepted trees, with an
operation, under another name and under another key; a publish whose
command is killed after its push, with the registry at hand and away,
and one that fails before it; a tree appended to by hand; two tenants
with a tree of the same name, each under its key; a second change
while one publishes; a command that runs out of time; malformed names,
bodies and query strings; and ClickHouse down, failing before a
change's first row, and holding a row about a tree that the service
did not write. For a merged tree they cover one created from two
sources and merged at once, a change to a source copied right after
it, into the tree and into a tree that merges that one, the same put
again and a put with other sources, a upatch put into or deleted from
the merged tree, a source that cannot be forgotten, a merge two sources
fail with one upatch name and the delete that lets it pass, a merge
the command does not make and the put that runs it again, a merge
killed after its push, and two tenants: a source only another tenant
has, each tenant's merged tree of one name, and a change that runs the
merge of its own tenant alone. For the keys they cover the
certificate each tenant reads, and with ``provision`` a tenant the
policy does not name: the key the stub's ``genkey`` makes at its first
call, once among calls at the same time, in a directory only the
service reads, its namespace and no other taking its packages, a tree
signed with that key, a named tenant keeping its own, and a key that
cannot be made or a directory with half of one serving nothing. Its
unit tests cover the name rules, the policy, record
and request parsers, the one form a selector is kept in, a row held to
its form, what ``bpm tree show``, a publish and a merge print, what
became of a change and of a merge, and the server's
options, and its fuzz targets the record parser, with the record read
back from its own reply, the policy, and the reading of a command's
output. No test of the crate runs the service against a registry or a
real ``shirudo``.

The tests of the SBOM service, in the same crate, run it in-process
behind its listener, with a stand-in for ClickHouse that keeps
``sbom_images`` and ``sbom_vulns`` in memory, tokens the tests sign,
and a stub of the two jobs that keeps a store in a directory. They
cover every call under a good token, with its reply, the job it ran
with its arguments, the SBOM's file and its directory closed to other
users, and the environment the job got; a put again, which writes no
second row; a put without a build time; the image after a scan; a
delete, the row gone and the findings left, and the image stored
again; a put of another SBOM, of an SBOM the job refuses, without a
body and for a tenant the backend does not know; a job that fails with
each status that names no refusal and one that runs out of time; a
second change to an image while one runs, and more changes than jobs;
two tenants with the same image, each with its own SBOM, row and
findings, and the 404 one gets for the other's; the findings of the
newest scan alone, and none for a pending image or one a scan refused;
a list of findings cut inside a pair of advisory and package, and
continued after names with reserved characters; a list of images cut
and continued, after an image without a root too; a call without a
token and with one that is malformed, expired, from another issuer,
for another service's audience or signed by a key the file lacks; a
malformed name, root, build time, limit, place and query key; a path
or a method the listener does not have; an SBOM at its cap and one
byte over, and a body on a call that takes none; ClickHouse down,
failing at the insert of the pending row and at the delete of a row; a
row the jobs did not write; the per-address limit; a client that
offers classical key exchange only; tokens kept out of the log, with a
line for each change and each refusal; and the listener stopping on
request. One test runs the service with ``jobs/sbom-put`` and
``jobs/sbom-delete`` themselves, with a stub for the ClickHouse client
alone: an image stored, stored again, refused with another SBOM, with
one that is not CycloneDX and for a tenant without a token, and
removed. Its unit tests cover the name rules, a build time read and
written back, the percent-encoding of a place, the policy parser, the
query string of each call, the documents as they are written, a row
held to its form, the arguments and the exit statuses of the jobs, the
paths and methods, and the server's options with what a job finds in
its environment, and its fuzz targets the policy, with the store and
the jobs directory as a job is handed them, and the query string and
the two places a list goes on after, each read back from what the
service writes as ``next``. No test of the crate runs the service
against a store in S3 or a scan.

The crate's ``tests/layering.rs`` reads the library's sources and
fails on a reference from one of its areas, the modules at the top of
``src/``, to an area that is not below it, and on a module in no area.
It does not see a path a macro builds or one spelled in a string.

The SQL tests of :src:`tools/backend/test/` cover the backend's schema
against a ClickHouse container (:ref:`testing-backend`): the quote
check of every record and the reasons a record is refused, the tenant
a record is filed under and the tokens ``tenant_check`` strict refuses
and loose takes (``test/ingest-tenant-stub``), a key's
trust from ``untrusted`` to ``enrolled``, each status check and the
history it reads, peers kept within a tenant (``test/status-peers``),
a node held only against its own tenant's tree (``test/status-head``),
a merged tree held against its sources of its own tenant, where it
conforms, differs, leaves an operation out, copies a tree not loaded,
is behind a source and lags (``test/status-merge``),
``node_vulns`` and its inputs, an image's SBOM read only by the nodes
of its tenant (``test/vulns-cases``), the row policies of a reader for
one tenant, its tables and the queries of :src:`tools/xtop/sql/` read
without a ``WHERE tenant`` as two tenants, and what they refuse
(``test/row-policies``), the
retention script and the views that keep boot baselines, the tree
ingest job on a single publication, for no tenant and for two tenants
under one ``tree_id``, on a walk over sealed segments, and on a
merged tree, with the rows of its sources and cursors, read by one
tenant, and what it refuses of the two keys
(``test/tree-ingest-merge``), the job that runs it for every tree of
``shirudo.trees``, for one tenant and for all, with a deleted tree
left out and a tree without a certificate reported beside the ones
loaded (``test/tree-ingest-all``),
the SBOM scan job on a store that holds an image in every state, the
SBOM put job into a ``file://`` and an ``s3://`` store, again and with
another SBOM, for no tenant and for two tenants each scanned alone, and
what it refuses, each with its exit status (``test/sbom-put``), the SBOM
delete job on a ``file://`` and an ``s3://`` store, one build removed
beside another and beside a second tenant's, an image that is not
there, and the keys it refuses because they would name another
directory (``test/sbom-delete``), the SBOM service's statements on
the two tables, a pending row written once and replaced by a scan's
whichever is merged first, two tenants, the findings of the newest scan
alone, cut at a pair and continued after names with a slash, a quote
and a backslash, lists of images cut and continued, a delete and a put
after it, and a row put past the jobs (``test/sbom-server``), the label
put job
and the labels each node reads from it, within its tenant
(``test/labels-put``), the
enroll put job, a key bound once and what it refuses
(``test/enroll-put``), the digests of the tenant tokens, loaded,
replaced, removed and never moved to another tenant, the rows of
operators' tokens left as they are, named by the file or not, a tenant
that names no token, and what
the job refuses (``test/tenants-put``), the enrollment records, kept when enrolled and
for 30 days when refused (``test/enrollment-records``), the enrollment
service's binding of a key, again, otherwise and under an operator's
rename, and the tenant it finds for an operator's token, live, retired
and put back, and for none of the policy's
(``test/enroll-server``), the trees, groups and node bindings of
two tenants, replaced and removed, with the tree each node bound in the
tenant it enrolled into is assigned beside the one it reports
(``test/tree-assignments``), the tree service's statements on those
tables, a put again and replaced, a key bound only in the tenant it
enrolled into, an assignment told only for that tenant's token, a
delete of what is in use, a tree added where the tenant has none of its
name and refused where it has one elsewhere, the
trees under one endpoint, a list cut and continued, a row put past
the service, and the tokens it makes for operators, one stored by its
digest, answered an assignment until it is retired, kept from another
tenant, listed beside the policy's, which it does not retire, and held
to 16 a tenant, and an account's first login, which makes its tenant
once, up to the number the service makes and never one made for
another account, the machines a tenant claims, each tenant for
itself and no more than the tenant may, and the AWS accounts a tenant
registers the same way, with tags that hold a quote and a backslash,
each with a row the service did not write
(``test/tree-server``), the
upatch service's statements on its catalog, a version put again,
replaced and refused at a second reference, a read of the version put
last, a delete with and without a version, two tenants and the rows of
the shield put job, a list cut and continued, values with the
characters a query parameter escapes, a row put past the service, and
what the service reads back of a tree after each row of creating it,
adding, failing to add and deleting a upatch and leaving a change
open, with a version a tree holds kept in the catalog, and of a merged
tree after a merge begun, made and failed, with the trees of a tenant
that merge a tree
(``test/upatch-server``), the
helper that
allows builds
(``test/put-shirudo-build``), the shield put job, a second version of
a shield, what it refuses and its rows beside a tenant's, one of them
deleted (``test/shields-put``), and the queries
of :src:`tools/xtop/sql/`, with the names and types of their columns,
over nodes healthy, unhealthy, stale and without a tree or an image, a
tree with one upatch deployed and one still rolling out, the shields
available to append beside those trees, and the findings and images of
their SBOMs, each tenant's on rows of its own: a tree, a shield and a
finding of another tenant under the same id, which read neither the
severity nor the package of an advisory only the other tenant's SBOM
has (``test/xtop-nodes``, ``test/xtop-shields``, ``test/shields-put``,
``test/xtop-sbom``).

The unit tests of :src:`tools/xtop/test/` cover how xtop turns the rows
of those queries into nodes, shields, findings and images, the health
percent, the roll-up by tenant and image, the status and severity of a shield, the
status of a finding, the commands that create a tree and load it for
its tenant, the search of its
tables and its ClickHouse client;
``make -C tools/xtop tests`` type-checks the
program and runs them (:ref:`testing-xtop`).

Coverage by area
----------------

.. list-table::
   :header-rows: 1
   :widths: 26 74

   * - Area
     - Tests
   * - Signed loading
     - ``t2002``, ``t2101``, ``t3101``, ``t3105``, ``t6102``,
       ``t6117``, ``t6138``. Fuzz: ``cms``, ``upatch``,
       ``prog-metadata``
   * - Admission
     - ``t6005``, ``t6101``, ``t6102``, ``t6103``, ``t6104``,
       ``t6107``, ``t6113``
   * - BPF command policy
     - ``t6107``, ``t6108``, ``t6109``, ``t6110``, ``t6119``,
       ``t6138``. Root without runtime authority cannot open shirudo's
       maps, links or pins by pin, id or file: ``t6107``, ``t6108``,
       ``t6109``, ``t6138``
   * - Maps, links and serializers
     - ``t3003``, ``t3004``, ``t3005``, ``t3102``, ``t6109``,
       ``t6138``, ``t6139``, ``t8101``, ``t8103``
   * - Load and unload
     - ``t3101``, ``t3103``, ``t3104``, ``t3105``, ``t4102``,
       ``t6116``, ``t6122``, ``t6128``. Unit: ``kernel_abi``
   * - Attach kinds
     - Offline metadata: ``t3006``, ``t3007``, ``t3008``, ``t3009``,
       ``t3010``. Loaded on a target: fentry (fixtures), ``lsm``
       (``t9101``), ``cgroup_skb`` and netfilter (``t6116``),
       ``uprobe``, ``uretprobe``, ``uprobe.multi``, ``uretprobe.multi`` and
       ``uprobe.multi.s`` (``t3107``)
   * - bpffs pins and mounts
     - ``t4101``, ``t6105``, ``t6106``, ``t6108``, ``t6120``,
       ``t6121``
   * - Seal
     - ``t6001``, ``t6002``, ``t6007``, ``t6111``, ``t6114``,
       ``t6115``, ``t6118``, ``t6123``, ``t6124``, ``t6133``,
       ``t6144``
   * - Task authority
     - ``t6006``, ``t6110``, ``t6113``, ``t6131``, ``t6132``,
       ``t6134``, ``t6135``, ``t6136``, ``t6137``
   * - Keyrings
     - ``t2101``, ``t2102``, ``t2103``, ``t5101``, ``t5104``,
       ``t5106``, ``t5107``, ``t6004``, ``t6104``, ``t6112``, ``t6129``,
       ``t6140``
   * - Signing keys and the trusted set
     - ``t2001``, ``t2002``, ``t2003``, ``t2004``, ``t2005``,
       ``t5003``, ``t5010``, ``t5101``. Unit: ``crypto_openssl``,
       ``io``, ``keys``
   * - TPM register
     - ``t4001``, ``t4003``, ``t4101``, ``t4102``, ``t4103``,
       ``t6125``, ``t6128``, ``t6143``, ``t6144``. Unit: ``chain``, ``tpm``
   * - Attestation
     - ``t2003``, ``t2005``, ``t4003``, ``t4004``, ``t4008``,
       ``t4102``, ``t4104``, ``t9105``, ``t9109``, ``t9112``. Fuzz:
       ``attest``, ``attest-report``, ``tpm-wire``. Unit:
       ``crypto_openssl``
   * - Eventlog
     - ``t4002``, ``t4007``, ``t4102``, ``t5007``, ``t6114``, ``t6128``.
       Fuzz: ``eventlog``. Unit: ``eventlog``, ``io``
   * - Boot and initrd
     - ``t1006``, ``t4002``, ``t4101``, ``t5006``, ``t5010``,
       ``t6115``, ``t6126``, ``t6157``. Unit: ``kernel_prereq``
   * - Config images
     - ``t4004``, ``t5001`` to ``t5008``, ``t5101`` to ``t5105``,
       ``t6112``, ``t6127``, ``t6130``, ``t6132``. Fuzz: ``config``,
       ``config-update``, ``image``. Unit: ``config_update``
   * - Packages and repositories
     - ``t7001``, ``t7002``, ``t7003``, ``t7004``, ``t7005``,
       ``t7006``, ``t7114``. Fuzz:
       ``beefile``, ``bpm-index``, ``bpm-info``, ``bpm-package``,
       ``bpm-tar``, ``oci-http``, ``oci-manifest``, ``oci-ref``,
       ``registry-auth``. Unit:
       ``bpm_oci``, ``bpm_package``
   * - upatch tree
     - ``t3011``, ``t5004``, ``t7005``, ``t7007``, ``t7008``, ``t7009``,
       ``t7015``, ``t7101``, ``t7102``, ``t7103``, ``t7104``, ``t7105``, ``t7106``,
       ``t7107``, ``t7108``, ``t7109``, ``t7110``, ``t7113``,
       ``t9105``, ``t9109``, ``t9110``, ``t9111``.
       Fuzz: ``tree``, ``tree-merge``, ``tree-service``,
       ``tree-state``, ``kconfig``. Unit: ``bpm_tree``,
       ``bpm_tree_overlap``, ``bpm_tree_state``, ``tree_merge``,
       ``tree_service``,
       ``chain_history``,
       ``kernel_build_id``, ``kernel_release``
   * - Policy labels
     - upatch labels and Beefile serialization: ``t3109``, ``t7006``.
       Unauthorized policy-xattr changes: ``t6111``. Task and socket
       inheritance: ``t6141``, ``t6142``
   * - Telemetry
     - ``t4006``, ``t4104``, ``t6139``, ``t7109``, ``t7110``, ``t8001`` to
       ``t8008``, ``t8101`` to ``t8106``, ``t9101`` to ``t9105``,
       ``t9107``, ``t9109``, ``t9110``, ``t9111``. Fuzz: ``otel``,
       ``quote-check``,
       ``serializer``.
       Unit: ``keepalive``, ``keepalive_quote``, ``sysinfo``
   * - Decoders
     - ``t3002``, ``t8102``, ``t9101``. Fuzz: ``decoder``
   * - Tamper counters
     - ``t6003``, ``t6108``, ``t6115``, ``t6118``, ``t6119``,
       ``t6120``, ``t6121``, ``t6124``, ``t6126``, ``t6135``,
       ``t6137``
   * - CLI
     - ``t1001``, ``t1002``, ``t1011``, ``t1012``, ``t1014``, ``t1015``,
       ``t1016``,
       ``t2001``,
       ``t3005``, ``t3106``, ``t3108``, ``t5004``, ``t5103``, ``t6007``, ``t6114``,
       ``t7001``, ``t8001``. Unit: ``log``
   * - Build and packaging
     - ``t0005``, ``t0007``, ``t1003``, ``t1004``, ``t1005``,
       ``t7004``, ``t8003``
   * - CI scripts
     - ``t0001`` to ``t0008``
   * - Parsers
     - ``t3001``, ``t3011``, ``t5002``, ``t5006``, ``t5008``. Unit:
       ``hex``, ``json``, ``string``. Every fuzz target

Coverage by threat
------------------

The threats are those of :doc:`/security/threat-model`.

.. list-table::
   :header-rows: 1
   :widths: 30 70

   * - Threat
     - Tests
   * - T1 Loading unsigned BPF
     - ``t2002``, ``t3101``, ``t6102``, ``t6103``, ``t6104``,
       ``t6107``, ``t6108``, ``t6138``
   * - T2 Detaching or replacing enforcement
     - ``t6101``, ``t6105``, ``t6106``, ``t6107``, ``t6108``,
       ``t6109``, ``t6116``, ``t6119``, ``t6120``, ``t6121``,
       ``t6138``, ``t6159``
   * - T3 Tampering with shirudo's files and process
     - ``t6001``, ``t6006``, ``t6007``, ``t6110``, ``t6111``,
       ``t6112``, ``t6114``, ``t6115``, ``t6118``, ``t6123``,
       ``t6124``, ``t6127``, ``t6129``, ``t6133``, ``t6134``,
       ``t6135``, ``t6136``, ``t6137``
   * - T4 Substituting artifacts
     - ``t3001``, ``t3011``, ``t3104``, ``t3105``, ``t6117``,
       ``t6138``
   * - T5 Silent state change
     - ``t2005``, ``t4002``, ``t4003``, ``t4102``, ``t4103``,
       ``t5007``, ``t6115``, ``t6122``, ``t6125``, ``t6128``
   * - T6 The boot window
     - ``t1006``, ``t4101``, ``t6115``, ``t6126``
   * - T7 The delivery path
     - ``t7002``, ``t7003``, ``t7005``, ``t7101``, ``t7102``,
       ``t7103``, ``t7104``, ``t7105``, ``t7106``, ``t7107``, ``t7108``,
       ``t8005``, ``t9105``
   * - T8 Quantum and cryptanalytic attacks
     - ``t2001``, ``t2002``, ``t2003``, ``t2004``, ``t5001``, ``t5003``,
       ``t5010``, ``t5101``, ``t7001``, ``t7003``, ``t7008``, ``t8005``.
       Unit: ``bpm_package``, ``crypto_openssl``, ``keys``
   * - T9 A target lying about its state
     - ``t4001``, ``t4003``, ``t4004``, ``t4102``, ``t9105``, ``t9112``
   * - T10 An attempt that leaves no trace
     - ``t6003``, ``t6108``, ``t6118``, ``t6119``, ``t6120``,
       ``t6121``, ``t6124``, ``t6126``, ``t6135``, ``t6137``, ``t6158``
   * - T11 Image-mode config and executable substitution
     - ``t5001``, ``t5002``, ``t5003``, ``t5006``, ``t5008``,
       ``t5101``, ``t5102``, ``t5103``, ``t5104``, ``t6112``,
       ``t6113``, ``t6127``, ``t6130``, ``t6131``, ``t6132``
   * - T12 Interrupted image activation
     - ``t4004``, ``t5007``, ``t5105``, ``t6004``

Coverage of tamper counters
---------------------------

``t6003`` checks that every counter has a name and a meaning, and
``t6108`` that ``status --json`` reports the counters as numbers. These
tests assert that a refusal moves its counter:

.. list-table::
   :header-rows: 1
   :widths: 40 60

   * - Counter
     - Test
   * - ``LoadNotLoader``, ``ProgAttach``, ``ObjPin``, ``BpfCommand``
     - ``t6108``
   * - ``ObjGet``, ``PinUnlink``, ``PinRename``, ``BpffsUmount``
     - ``t6108``, ``t6159``
   * - ``BpffsUmountAbove``
     - ``t6120``, ``t6155``, ``t6158``
   * - ``BpffsMount``
     - ``t6158``, ``t6159``
   * - ``PinEntry``
     - ``t6121``
   * - ``PerfAttach``
     - ``t6119``
   * - ``SealEntry``
     - ``t6115``, ``t6118``, ``t6144``
   * - ``SealCopyUp``
     - ``t6124``
   * - ``SealPtrace``
     - ``t6134``, ``t6135``
   * - ``SealSignal``
     - ``t6143``
   * - ``ExecTraced``
     - ``t6137``
   * - ``ExecShared``
     - ``t6152``
   * - ``XattrHandle``
     - ``t6153``, on a kernel with XFS
   * - ``SealRlimit``
     - ``t6156``
   * - ``Kexec``
     - ``t6126``

Coverage of integrity counters
------------------------------

``t6003`` checks that every integrity counter has a name and a meaning.
``t6154`` asserts that a refusal moves ``ModuleSignature``, ``Kcore``
and ``PciAccess``, the last two where the kernel has them, and that
``status``, its JSON and the keepalive report the counters. No test
moves the others. The test guest boots without UEFI firmware, so it has
no efivarfs for ``HibernateLocation``, and ``KexecSignature`` cannot
move while the ``Kexec`` guard refuses every kexec image first.

Not covered
-----------

These are verified absences: no test under :src:`testing/` exercises them.

Attacks
~~~~~~~

Most of these attacks are open threats in
:doc:`/security/threat-model`:

- ``attest verify`` run without ``--ak-name`` or without any
  expectation of the state.
- An environment that steers an authorized shirudo process, such as
  ``BPM_OCI_SCHEME``, ``BPM_OCI_CA_FILE``, proxy variables,
  ``SSLKEYLOGFILE``. ``t6136`` covers the dynamic
  loader's variables only.
- Removing an empty sealed directory, ``chattr`` on sealed files, POSIX
  ACLs on them, and a hard link of a labeled inode into an unsealed
  directory. ``t6118`` covers hard links into sealed directories only.
- An eventlog larger than the size the readers accept.
- Making ``init`` read another boot ID, or miss this boot's init
  record by other means than the unlabeled state directory ``t6115``
  covers, so that it binds the register again.
- A target whose kernel runs the lockdown LSM, in integrity or in
  confidentiality mode. The test kernel enables no lockdown, so
  ``t6154`` covers what ``bpf2`` refuses on its own.
- A failure of ``shirudo-initrd.service`` that lets the boot continue
  without enforcement, and a first ``init`` outside the initrd.
- Another LSM denying the read of a seal label. The test kernel runs
  with ``CONFIG_LSM="bpf"`` alone.
- ``bpm config update --base-package`` running commands from a package
  fetched from a registry.
- A boot restore that fails part way, among them one that finds a
  device another XDP program holds: only a reboot runs the restore.
  ``t3111`` covers the load, which attaches through the same code.
- Loading an older artifact signed by the same key, and an unload
  directive signed by another trusted key than the load.
- Stopping a running shirudo with ``SIGSTOP``, ``mount_setattr(2)``,
  hibernation and ``/dev/snapshot``, ``/dev/mem``, and TPM access over
  ``i2c-dev`` or ``spidev``.
- A write of the ``HibernateLocation`` EFI variable: the test guest
  boots without UEFI firmware and has no efivarfs.

Tests that assert behavior the threat model lists as a threat to
resolve. They change when that threat is resolved:

- ``t2003`` and ``t5003`` assert that a revoked signer's earlier
  vouches stay valid.
- ``t7003`` adds a certificate from an OCI reference without a
  fingerprint to compare it with.

Commands and procedures
~~~~~~~~~~~~~~~~~~~~~~~

- ``bpm repo update``, ``bpm install``, ``bpm upgrade`` and ``bpm
  uninstall`` against a repository on a target. ``t7004`` reads the
  unit files, ``t7001`` checks argument validation and the
  ``bpm-index`` fuzz target the index parser.
- ``bpm config update``.
- ``upatch load`` or ``upatch unload`` refusing ``tampered`` for a
  stale ``--expect-chain``. Only ``attest verify`` is tested with that
  option.
- The eventlog section of ``status --show-full`` on a target.
- ``upatch rewrite-rodata`` in ``shirudo-build``, which
  ``kernel-obs`` uses to rewrite its watch lists.
- The ``kernel-cve`` packages, and :src:`tools/put-shields`, which
  builds and pushes them. A copy of an earlier Beefile of them is a
  seed of the ``beefile`` fuzz target.
- The recovery, upgrade and decommissioning procedures of
  :doc:`/operate/maintain/backup-recovery` and :doc:`/operate/maintain/upgrade`.
- Exit statuses. ``t8001``, ``t4003`` and ``t4102`` check a few, but no
  test checks the exit status of every command. No test names the
  failure categories ``already_unloaded``, ``attach_target_missing``,
  ``detach_failed``, ``eventlog_full``, ``kernel_abi_unsupported``,
  ``lsm_denied``, ``signature_unsupported`` or ``verifier_rejected``.
- Completion against the parsers. :src:`completion/shirudo.bash` keeps its
  option lists by hand, and no test compares them with the options the
  commands accept.

Units and boot
~~~~~~~~~~~~~~

- The units on the root file system as installed. The test VM replaces
  the ``ExecStart`` of each of them with the runtime command before the
  tests run, so no test runs one as installed. ``shirudo.service``,
  ``shirudo-keepalive.service`` and ``shirudo-bpm-repo-update.service``
  are never started. ``t8102``, ``t8103``, ``t8104`` and ``t9105``
  start the map-export and tree-sync services with the replaced
  command. ``shirudo-initrd.service`` runs from its template in the
  initrd of every target VM.
- A reboot. No test reboots a guest. Restore at boot and the completion
  of a pending activation run as repeated ``init`` runs and through
  helpers (``t5007``), and ``t4003`` resets a simulated TPM.

Tamper counters
~~~~~~~~~~~~~~~

No test asserts that a refusal moves ``LoadUnsigned``,
``LoadUnverified``, ``LoadKeyringKind``, ``LoadKeyring``, ``MapCreate``,
``MapWrite``, ``MapFdWrite``, ``ProgRun``, ``ExeIdentity``,
``KeyringWrite``, ``PinXattr``, ``SealWrite``,
``SealUnlink``, ``SealRename``, ``SealSetattr``, ``SealXattr``,
``SealLabel``, ``SealPerf`` or ``TpmExtend``. The refusals behind
several of them are tested, the counter is not.

Attach kinds
~~~~~~~~~~~~

- ``tp_btf`` and ``kretprobe`` have no test, offline or on a target.
- kprobe override is checked offline only (``t3008``).
- ``t3119`` runs its cases for a tagged function only on a kernel whose
  BTF carries the tags. On another kernel it checks the refusal instead.
- ``t3120`` covers the sleepable forms on a system call entry point
  only. The test kernel has no ``CONFIG_FUNCTION_ERROR_INJECTION``, so
  no other function takes them there.
- kprobe loads run only on a kernel with a kprobe PMU. The test kernel
  has none, so ``t6116`` leaves out its kprobe case.

Platforms
~~~~~~~~~

- Real TPMs. Every TPM test uses ``swtpm`` in the VM or the libtpms
  simulator helper.
- Architectures. CI builds and runs the unit tests on arm64, and on
  riscv64 under QEMU user emulation after each push to ``main``, with
  the BPF objects built from the BTF of the x86-64 bpf-next kernel. The CI suite also runs unit,
  ``ci-checks`` and host functional tests on arm64 with ``VM=0``.
  Target VM tests, end-to-end tests and fuzzing run on x86-64 only. The
  test VM boots arm64 too, and ``t1007`` checks its arm64 settings without
  booting. riscv64 has no test VM.
- Kernels. CI boots bpf-next only. ``KERNEL=`` boots a release kernel
  by hand.

Parsers and units
~~~~~~~~~~~~~~~~~

- The dm-verity superblock check in :src:`util/config_image.c` has no
  fuzz target. ``t5001`` covers truncation and unsupported fields.
- 31 of the 78 modules in :src:`util/` have no unit suite of their own.

Related
-------

- :doc:`/contribute/testing/testing` to run the tests and write one
- :doc:`/security/threat-model` for the threats and residual risks
- :doc:`/security/tamper-counters` for what each counter means
