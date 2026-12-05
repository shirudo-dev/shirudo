..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Explanation
:audience: Kernel developers, security reviewers

Enforcement in the kernel
=========================

shirudo's enforcement is a set of BPF LSM programs that ``shirudo init``
attaches early in boot. This page explains what they protect, how they
tell shirudo from root, in which order ``init`` attaches them and why,
and ends with a reference table of every hook.

Problem
-------

A signature gate on program loads is not enough on its own. Root could
leave the gate in place and remove what makes it work: unlink the pin
that keeps a link attached, unmount the bpffs that holds the pins, write
a map that a guard reads, unlink the certificate from the keyring, extend
the measurement register with an event of its own choosing, trace the
process that holds authority, or boot another kernel by kexec with this
boot's TPM state. Each of these is an ordinary system call that root is
allowed to make.

A check in userspace cannot refuse any of them, for the reason
:doc:`signed-loader` gives: root does not have to ask. The refusal has to
happen in the kernel, on the call itself. BPF LSM programs do that. Each
one runs at an LSM hook, sees the call's arguments and the calling task,
and returns an error that the kernel hands back to the caller.

Two objects
-----------

The binary embeds two BPF objects. ``bpf2`` (:src:`bpf/bpf2.c`) holds BPF
admission and the guards of shirudo's own kernel state. ``seal``
(:src:`bpf/seal.c`) holds the task marks, the process protection and the
checks on writable state. Both share the LSM helpers and the verity
device records of :src:`bpf/lib/`.
``init`` loads both without a signature, from the binary the
authenticated initrd carries.

The objects share eleven maps, which ``init`` hands from ``bpf2`` to
``seal`` with ``bpf_map__reuse_fd()`` and pins in the private bpffs:

.. list-table::
   :header-rows: 1
   :widths: 22 22 56

   * - Map
     - Pin
     - Contents
   * - ``shirudo_bpffs_sb``
     - ``identity``
     - The record ``init`` freezes: device numbers of the private bpffs
       and of ``/run/shirudo``, the state root device and inode, the runtime
       root hash, the ``.bpf``
       keyring serial and kind, the serials of the enrolled keys, the
       ``.dm-verity`` keyring and key serials, the NV index, the NV
       writer's public modulus and seed, and the ECC endorsement key
       name used to salt authenticated sessions. Created with
       ``BPF_F_RDONLY_PROG``, so the verifier refuses any BPF program
       that writes it; only ``init``'s one update before the freeze
       populates it.
   * - ``shirudo_tasks``
     - ``task_authority``
     - Task storage with each task's mark and exec candidate.
   * - ``shirudo_unlink_grant``
     - ``unlink_grant``
     - Task storage for the inode number of one open upatch directory
       in the private bpffs. A grant lasts until release, removal of
       that directory, successful exec or task exit.
   * - ``shirudo_task_policy``
     - ``task_policy``
     - Task storage with committed policy bits and the exec candidate.
   * - ``shirudo_sock_policy``
     - ``socket_policy``
     - Socket storage for committed policy bits, cloned from listeners
       to accepted sockets.
   * - ``shirudo_devices``
     - ``devices``
     - The dm-verity devices recorded as runtime, config or program
       image, up to 128, a program image with what its programs are
       allowed.
   * - ``shirudo_roots``
     - ``config_roots``
     - Task storage with the config or program root an authorized task
       expects to map next, and what a program image is allowed.
   * - ``shirudo_images``
     - ``images``
     - The roots the booted config lists as program images and the
       runtime image allows something, up to 16, each with what its
       programs are allowed. Created with ``BPF_F_RDONLY_PROG``.
   * - ``shirudo_programs``
     - ``programs``
     - What the booted config's list grants programs by path, under the
       root of their image and the path inside it, up to 256. Created
       with ``BPF_F_RDONLY_PROG``.
   * - ``shirudo_tamper``
     - ``tamper``
     - One counter per refusal point, see :doc:`/security/tamper-counters`.
   * - ``shirudo_integrity``
     - ``integrity``
     - One counter per way to change or read the running kernel that
       ``bpf2`` refuses, see :doc:`/security/integrity-counters`.

``init`` freezes every one of them against userspace writes except
``shirudo_roots``, which an authorized task writes before each config
or program mapping, and ``shirudo_images`` and ``shirudo_programs``,
which it writes when it records the roots and the path grants of the
booted list. ``bpf2`` also keeps ``shirudo_mnt_rec`` for the bpffs
mount it records, and ``seal`` keeps its two scratch buffers and
``seal_dir_marks``, the inode storage of its marks on files and
directories.

A map no BPF program ever writes, such as ``shirudo_bpffs_sb``, is
created with ``BPF_F_RDONLY_PROG`` as well as frozen: freezing
(``BPF_MAP_FREEZE``) blocks only the syscall side, so without the flag
a BPF program could still write the map's value through a lookup's
return pointer and the verifier would allow it. A map a BPF program
does write, even once, such as ``shirudo_mnt_rec`` or the task, socket
and inode storage maps above, does not take the flag. The same applies
to a map a future change adds: set ``BPF_F_RDONLY_PROG`` at creation
the moment no BPF program writes it, and drop the flag the moment one
does.

Telling shirudo from root
-------------------------

Every guard that allows shirudo what it refuses to everyone else asks one
question: does the calling task have runtime authority? A task has it
when it carries a mark in ``shirudo_tasks`` that a core dump or a uprobe
has not revoked. Figure 1 in :ref:`seal-task-marks` shows how a task
gets, keeps and loses the mark.

The ``bpf()`` hooks have a second discriminator. ``lsm/bpf`` and
``lsm/bpf_prog_load`` receive ``bool kernel``, which is true for calls a
signed loader makes from inside the kernel. Those calls are allowed;
userspace calls are filtered.

A few guards ask a narrower question as well: does the calling task
hold a permission? A labelled program on a program image holds the
permissions that its label and the runtime image's allow line both name
(:doc:`seal`), and no authority. ``device-mapper`` passes the
device-mapper guard of ``lsm/file_ioctl``, and ``bpf`` a part of the
``bpf()`` hooks, as the next section says.

No guard looks at the user ID, a capability or the path of the
executable. Root has all of those, and a path can be replaced.

What the hooks guard
--------------------

The BPF system call
    ``lsm/bpf`` admits a userspace ``BPF_PROG_LOAD`` only for a
    ``BPF_PROG_TYPE_SYSCALL`` program with a signature, and
    ``lsm/bpf_prog_load`` admits it only when the kernel verified it
    against the ``.bpf`` keyring. Map creation, update, delete and
    freeze, test runs, link creation, raw tracepoint attach and pinning
    need runtime authority. Every command shirudo has not classified,
    including ``BPF_LINK_DETACH``, ``BPF_LINK_UPDATE``,
    ``BPF_PROG_DETACH``, ``BPF_BTF_LOAD`` and the batch and
    lookup-and-delete map commands, is refused to every userspace
    caller, shirudo included, so a command a later kernel adds stays
    refused until someone classifies it.

    A task with the ``bpf`` permission loads programs without a
    signature, of these types alone: socket filter, traffic control
    classifier and action, XDP, the cgroup types (skb, sock, sock_addr,
    sockopt, sysctl, device), sock_ops, sk_skb, sk_msg, sk_lookup, flow
    dissector, lirc_mode2 and netfilter. Every other type stays refused
    to it, a type a later kernel adds included. It creates maps of the
    hash, array, LRU, LPM trie, per-CPU, map-in-map, program array,
    perf event array, cgroup array, queue, stack, ring buffer, Bloom
    filter, device, CPU, XSK and socket map types and of socket and
    cgroup storage, updates, deletes from and freezes the maps it
    holds, loads type information, binds a map to a program, and
    creates links and attaches or detaches programs with the attach
    types of the program types above. Test runs, raw tracepoints,
    pinning, ``BPF_LINK_DETACH`` and ``BPF_LINK_UPDATE`` stay refused to
    it: ``lsm/bpf`` sees a descriptor's number, not the program or link
    behind it, and a pathname, not where it leads.

Descriptors and pins
    A descriptor keeps its object alive. A link held open stays attached
    after shirudo unpins it for an unload, a revocation purge or the undo
    of a refused load, and no LSM hook sees a link descriptor being handed
    out. A map descriptor reads what the serializers own and, if
    writable, changes what the guards read. ``lsm/bpf`` therefore refuses
    ``BPF_OBJ_GET``, ``BPF_MAP_GET_FD_BY_ID`` and ``BPF_LINK_GET_FD_BY_ID``
    to a task without runtime authority. ``lsm/bpf_map``, which every
    route to a map descriptor passes, refuses every map descriptor to
    such a task, read-only or writable. ``lsm/file_open`` refuses such a
    task the opening of anything but a directory in the private bpffs,
    since a pin opened as a file reads a map's contents; directories stay
    listable. ``BPF_PROG_GET_FD_BY_ID`` stays allowed for types other than
    XDP. ``lsm/bpf_prog`` keeps XDP descriptors to runtime authority,
    since netlink can attach them without passing through ``bpf()``.
    ``BPF_BTF_GET_FD_BY_ID`` stays allowed. Root without authority cannot read
    shirudo's maps or hold one of its links open by pin or by id.
    ``lsm/file_ioctl`` refuses ``PERF_EVENT_IOC_SET_BPF``, which binds a
    program to a perf event without a ``bpf()`` command, to the same
    tasks.

    The ``bpf`` permission changes none of that for an object that is
    not its holder's. The hooks that guard descriptors see the object
    and not the command that asked, so ``lsm/bpf`` notes in the task's
    mark that a holder's ``BPF_MAP_CREATE`` or ``BPF_PROG_LOAD`` is
    under way, and ``lsm/bpf_map`` and ``lsm/bpf_prog`` hand the holder
    a descriptor only for the object that call creates, an XDP program
    included. The note is cleared at the start of every ``bpf()`` call
    and when it is used. By id a holder gets no map, no link and, other
    than a task without any permission, no program of any type: it may
    attach what it holds, and a program taken by id could be a signed
    one, to run where its signer never attached it.

The private bpffs and /run/shirudo
    The pins are the only reference that keeps the enforcement links and
    the upatch links attached once ``init`` exits. The inode hooks of
    ``bpf2`` refuse unlink, rmdir, mkdir, symlink, hard link, rename and
    extended attribute changes in the private bpffs and in the
    ``/run/shirudo`` tmpfs to tasks without runtime authority. The mount
    hooks refuse to every caller, shirudo included, the unmount, move,
    remount and mount-over of the bpffs, and any unmount that would take
    the recorded bpffs mount down with it, through its subtree or through
    mount propagation.

Keyrings and the register
    ``lsm/key_permission`` refuses write, setattr, unlink and
    unpossessed search on the ``.bpf`` and ``.dm-verity`` keyrings and the
    keys ``init`` recorded, so root cannot remove a trust anchor.
    ``lsm/tpm_command`` refuses ``TPM2_NV_Extend`` of shirudo's NV index
    to tasks without runtime authority, so a signature from the
    TPM-held writer key is not enough to change the register.

Images and device mapper
    ``lsm.s/bdev_setintegrity`` records which dm-verity devices hold the
    runtime image, the config image and the program images, the mount
    hooks refuse to unmount, move or cover the first two, and
    ``lsm/file_ioctl`` allows a task with neither runtime authority nor
    the ``device-mapper`` permission only the read-only device-mapper
    control commands. A root the booted config lists as a program image
    is recorded on every mapping that enforces it, whoever made the
    mapping, and no mount hook guards one another task made.

Exec and processes
    ``seal`` grants and inherits the task mark, keeps ptrace and
    task-bound perf events away from marked tasks and counts a signal to
    one from a task without authority. ``bpf2`` runs every
    runtime executable in secure-exec mode, so the dynamic loader ignores
    ``LD_PRELOAD`` and the other unsafe variables, and refuses
    ``PR_SET_MM_EXE_FILE`` and ``PR_SET_MM_MAP`` to tasks without
    authority. ``seal`` refuses a task with runtime authority executable
    memory that does not come from the runtime image.

Kexec
    A kexec hands the machine to a kernel and initrd of the caller's
    choosing with the TPM as it is, so the evidence of this boot would
    vouch for whatever runs after. ``lsm/kernel_load_data`` and
    ``lsm/kernel_read_file`` refuse every kexec image and initramfs to
    every caller.

Lockdown
    ``lsm/locked_down`` refuses, to every caller, what the kernel's
    lockdown in integrity mode refuses, the ways root has to change the
    running kernel, and ``/proc/kcore``, which that mode leaves
    readable, an unsigned module among them. The hibernation check is
    refused without a count, as every read of ``/sys/power/state`` makes
    one, and ``lsm/file_open`` refuses a write of the
    ``HibernateLocation`` EFI variable, from which the next boot's
    initrd would resume. The kernel's lockdown LSM, where it runs,
    decides first, and covers the boot before ``init``. A task with the
    ``bpf`` permission is under all of it, and ``lsm/locked_down``
    refuses it ``LOCKDOWN_BPF_READ_KERNEL`` on top: the verifier asks
    that for the task that loads a program before it gives the program
    ``bpf_probe_read_kernel()`` or ``bpf_probe_read_kernel_str()``. A
    task with runtime authority holds no permission, so the signed
    programs it loads keep those helpers.

Writable state
    ``seal`` refuses changes to labeled inodes under
    ``/var/lib/shirudo`` to tasks without runtime authority.
    :doc:`seal` explains the labels.

Attach order
------------

``init_lsm()`` in :src:`builtin-init.c` brings the enforcement up in this
order:

#. Load ``bpf2``.
#. Fill the identity map and freeze it.
#. Seed the bootstrap mark for its own process through a pidfd, freeze
   ``shirudo_tasks``, ``shirudo_devices``, ``shirudo_tamper``,
   ``shirudo_task_policy``, ``shirudo_sock_policy`` and
   ``shirudo_integrity``, and pin them with ``shirudo_roots``,
   ``shirudo_images`` and ``shirudo_programs``. Pin the identity map.
#. Attach ``task_prctl``, ``bprm_check_security``, ``inode_rmdir``,
   ``inode_rename``, ``inode_mkdir``, ``inode_symlink``, ``inode_link``,
   ``kernel_load_data``, ``kernel_read_file`` and ``locked_down``.
#. Attach ``file_ioctl``, ``file_ioctl_compat``, ``bdev_setintegrity``
   and ``bdev_free_security``.
#. Attach ``inode_unlink``, ``inode_setxattr``, ``inode_removexattr``,
   ``key_permission`` and ``tpm_command``.
#. Attach the mount guards ``sb_umount``, ``move_mount``, ``sb_mount``,
   ``sb_remount`` and the ``file_open`` recorder, open the bpffs root so
   the recorder notes the mount, and freeze that record.
#. Load ``seal`` on the shared maps, freeze its two scratch maps, and
   attach its twenty-nine hooks, then ``mmap_file`` and
   ``file_mprotect``.
#. Attach ``lsm/bpf_map``, then ``lsm/bpf_prog``, then
   ``lsm/bpf_prog_load``, then ``lsm/bpf``.

``init`` pins every link as it attaches it, before the next fallible
step. A link that is not pinned detaches when ``init`` exits, and a
crash would leave an attached link nobody owns.

The order follows from three constraints. First, ``init`` loads the two
objects without a signature, and ``lsm/bpf`` and ``lsm/bpf_prog_load``
refuse an unsigned load of their program type to every caller, ``init``
included, so they attach last. Second, every guard reads the identity map, so the map
is complete and frozen before the first guard attaches; no guard ever
decides on a half-written record. Third, the
bpffs mount must be immutable before admission goes live, so the mount
guards and the bpffs inode guards attach before the seal and the
admission gates. ``init`` itself passes every guard on the way because
its bootstrap mark is in place before the first one attaches.

When any step fails, ``init`` unpins every link it attached and removes
the map pins, so no partial enforcement survives a failed ``init``. A
crash skips that cleanup. When it came before the identity map was
pinned, the next ``init`` removes the map pins it left. When it came
later, every later ``init`` in the same boot refuses before it loads
anything, with ``init: authenticated image settings: <error>``, and the
guards attached so far stay until the next reboot.

Order at run time
-----------------

The order in which programs run on one hook is the reverse of the order
in which they attached. The kernel's BPF trampoline puts a new program at
the head of the list, and for an LSM hook that returns a value, a
non-zero return ends the list. Where ``bpf2`` and ``seal`` share a hook
(``bprm_check_security``, ``file_open``, ``inode_unlink``,
``inode_rmdir``, ``inode_rename``, ``inode_setxattr``,
``inode_removexattr``, ``inode_mkdir``, ``inode_symlink``,
``inode_link``), the ``seal``
program runs first, and when it refuses, its errno and counter are the
ones the caller sees. A traced exec of a runtime file, for example, fails with
``EACCES`` from ``seal`` rather than ``EPERM`` from ``bpf2``.

The BPF LSM is one LSM among those the kernel runs. The kernel stops at
the first LSM that refuses, and each shirudo program returns an earlier
refusal unchanged. shirudo's verdicts can only add refusals to those of
SELinux, AppArmor, Smack or Yama; they never turn one of their refusals
into a permission.

Counters
--------

Most refusals increment a counter in ``shirudo_tamper``, a map
``init`` freezes against userspace writes and pins as ``tamper``.
``shirudo status`` reads it back. The counters, their meanings and what
an operator does about each are in :doc:`/security/tamper-counters`. The
table below names the counter of each refusal and says where a refusal
is not counted.

Hook reference
--------------

The programs of ``bpf2`` and those of ``seal`` have a table each.
"Authority" means runtime authority as above. The last column says
what the program does when it cannot decide: when a read fails, when
storage cannot be allocated, or when the record it needs is missing.

Hooks in bpf2
~~~~~~~~~~~~~

.. list-table::
   :header-rows: 1
   :widths: 22 44 16 18

   * - Hook
     - Refuses, and allows
     - Errno and counter
     - Cannot decide
   * - ``lsm/bpf``
     - With ``kernel`` false: a program load of another type than
       ``BPF_PROG_TYPE_SYSCALL``, or without a signature size, to every
       caller. Map create, update, delete and freeze, test run, link
       create, raw tracepoint open, object pin, object get, map and link
       fd by id, to a task without authority. Every unclassified command to every
       caller. Allows every call with ``kernel`` true and the read-only
       commands: map lookups, ``GET_NEXT_ID``, ``PROG_GET_FD_BY_ID``,
       ``BTF_GET_FD_BY_ID``, ``OBJ_GET_INFO_BY_FD``, ``PROG_QUERY``,
       ``TASK_FD_QUERY``. Allows a task with the ``bpf`` permission a
       program load of a type listed for it, a map create of a type
       listed for it, map update, delete and freeze, ``BTF_LOAD``,
       ``PROG_BIND_MAP``, and link create, ``PROG_ATTACH`` and
       ``PROG_DETACH`` with an attach type of a listed program type.
     - ``EACCES``: ``LoadNotLoader``, ``LoadUnsigned``,
       ``MapCreate``, ``MapWrite``, ``ProgRun``, ``ProgAttach``,
       ``ObjPin``, ``ObjGet``, ``BpfCommand``
     - Closed: unclassified commands are refused.
   * - ``lsm/bpf_prog_load``
     - A userspace load the kernel did not verify, verified against
       another keyring kind than ``.bpf``, or with a non-zero keyring
       serial other than the frozen one. Allows ``kernel`` true, and a
       program of a listed type that a task with the ``bpf`` permission
       loads, whatever its signature.
     - ``EACCES``: ``LoadUnverified``, ``LoadKeyringKind``,
       ``LoadKeyring`` (never reached: the kernel records serial 0 for
       ``.bpf``)
     - Closed: no frozen keyring serial refuses every load, uncounted.
   * - ``lsm/bpf_map``
     - Every map descriptor to a task without authority, but the one
       for the map that the ``BPF_MAP_CREATE`` of a task with the
       ``bpf`` permission is creating.
     - ``EACCES``: ``MapFdWrite`` (writable), ``ObjGet``
       (read-only)
     - Closed.
   * - ``lsm/bpf_prog``
     - An XDP program descriptor to a task without authority, including
       acquisition by program ID. Other program types stay allowed. A
       task with the ``bpf`` permission gets the descriptor of the
       program its own ``BPF_PROG_LOAD`` is loading and of no other
       program, whatever its type.
     - ``EACCES``: ``ObjGet``; uncounted for a program of another type
       than XDP that a task with the ``bpf`` permission asks for
     - Closed.
   * - ``lsm/file_open``
     - Opening a non-directory inode of the private bpffs, through any
       mount of it, to a task without authority. Records the bpffs mount
       when the bootstrap task opens its root. Opening a
       ``HibernateLocation`` EFI variable for writing, to every caller.
     - ``EACCES``: ``ObjGet``. ``EPERM`` for the EFI variable:
       ``HibernateLocation``
     - Closed.
   * - ``lsm/file_ioctl``, ``lsm/file_ioctl_compat``
     - ``PERF_EVENT_IOC_SET_BPF`` on any file,
       ``XFS_IOC_ATTRMULTI_BY_HANDLE`` on an XFS file system, which
       changes attributes past every xattr hook, and every device-mapper
       control command except ``DM_VERSION``, ``DM_LIST_DEVICES``,
       ``DM_DEV_STATUS``, ``DM_DEV_WAIT``, ``DM_TABLE_DEPS``,
       ``DM_TABLE_STATUS``, ``DM_LIST_VERSIONS`` and
       ``DM_GET_TARGET_VERSION`` on the control device (10:236), to a
       task without authority. A task that holds the ``device-mapper``
       permission may issue every device-mapper control command.
     - ``EACCES``: ``PerfAttach``, ``XattrHandle``. ``EPERM``
       for DM, uncounted
     - Closed: unknown DM commands are refused.
   * - ``lsm/inode_unlink``, ``lsm/inode_rmdir``, ``lsm/inode_mkdir``,
       ``lsm/inode_symlink``, ``lsm/inode_link``, ``lsm/inode_rename``,
       ``lsm/inode_setxattr``, ``lsm/inode_removexattr``
     - The operation in the private bpffs or the ``/run/shirudo`` tmpfs
       to a task without authority. Rename checks both directories.
       On any file system, unlink, rmdir and rename refuse such a task
       the mount point of the recorded bpffs mount or of a mount above
       it, which the kernel would detach or move in every namespace.
     - ``EPERM``. In the bpffs: ``PinUnlink``, ``PinEntry``
       (mkdir, symlink, link), ``PinRename``, ``PinXattr``. A mount
       point: ``BpffsUmountAbove``. Rmdir by a runtime task outside its
       grant counts as ``PinUnlink``.
     - On the private bpffs a runtime task also needs a per-task grant
       to unlink or remove an upatch directory or its children. The
       ioctl hooks issue and release the grant on the open directory.
       Removing that directory or committing an exec clears it.
       Renames are refused after bootstrap.
   * - ``lsm/sb_umount``
     - To every caller: unmounting the bpffs, an unmount whose subtree or
       propagation reaches the recorded bpffs mount, unmounting
       ``/run/shirudo``, unmounting the runtime image. Unmounting a
       config image to a task without authority.
     - ``EPERM``: ``BpffsUmount``, ``BpffsUmountAbove``; image
       and ``/run/shirudo`` refusals uncounted
     - Host PID 1 may detach the recorded initrd root once a matching
       bpffs mount survives on the target root. A walk beyond 1024
       mounts, 32 levels or 4 masters is refused.
   * - ``lsm/sb_pivotroot``
     - To every caller: a pivot in the namespace containing the recorded
       bpffs. Host PID 1 may pivot from the recorded initrd root to the
       recorded target root. That exception ends with the handoff, and
       PID 1's later pivots are refused like any other: a return to
       ``/run/initramfs`` at shutdown and a soft reboot into
       ``/run/nextroot``, see :doc:`/operate/plan/interoperability`.
     - ``EPERM`` and ``BpffsUmountAbove``.
     - A pivot in another mount namespace proceeds.
   * - ``lsm/move_mount``
     - To every caller: moving the bpffs, the ``/run/shirudo`` mount or
       the runtime image, or moving a mount onto the bpffs or the runtime
       image. Moving a mount above the bpffs, which takes the bpffs
       along, to every caller but host PID 1 on the initrd root. Moving
       a mount onto a path in ``/run/shirudo``, and moving a config
       image or onto one, to a task without authority.
     - ``EPERM``: ``BpffsMount``; others uncounted
     - Closed.
   * - ``lsm/sb_mount``
     - A mount onto the bpffs or runtime image. A legacy propagation
       change on the bpffs or its ancestry other than to shared, which
       every caller may request, with the host PID 1 exception for the
       initrd handoff. A legacy ``MS_MOVE`` onto any mount of the
       recorded bpffs's mount namespace, which reaches the hook without
       its source, with the same PID 1 exception; ``move_mount(2)``
       moves a mount there. After the handoff the exception is over, and
       PID 1's request to make ``/`` private at shutdown or for a soft
       reboot is refused. A mount onto a
       path in ``/run/shirudo`` or on a config image to a task without
       authority. The source of a bind is not checked.
     - ``EPERM``: ``BpffsMount``; others uncounted
     - Closed.
   * - ``lsm/sb_remount``
     - Remounting the bpffs, ``/run/shirudo`` or a recorded image, to
       every caller. A listed root that another task mapped is not
       guarded, here or in the three hooks above.
     - ``EPERM``: ``BpffsMount``; others uncounted
     - Closed.
   * - ``lsm.s/bdev_setintegrity``
     - Records a dm-verity device as runtime when its SHA-256 root equals
       the frozen runtime root and the mapping is a runtime task's own
       or one that enforces the root, or as config or program image when it
       equals the root an authorized task staged as that kind for this
       mapping, a program image with the permissions staged beside the
       root; the staged root is used once. Records any other mapping of
       a root in ``shirudo_images`` as a program image with that root's
       permissions, when the table that resumes is one ``verity`` target
       that is neither in logging mode nor checks a block at most once.
       Refuses a second record for a
       recorded device, a root it
       cannot read, disk sequence 0 and a full record map.
     - ``EPERM``, ``EACCES``, ``ENOMEM``, uncounted
     - Other mappings get no record and so no authority, and neither
       does a mapping of a listed root whose table it cannot read.
   * - ``lsm/bdev_free_security``
     - Removes the device record.
     - None
     - The kernel can skip this call; lookups also compare the device
       number and disk sequence.
   * - ``lsm/key_permission``
     - Write, setattr, unlink, and search through an unpossessed
       reference, on the ``.bpf`` keyring, the ``.dm-verity`` keyring and
       its key, and the keys enrolled in ``.bpf``, to a task without
       authority. Allows view, read, link and possessed search, and every
       other key.
     - ``EACCES``: ``KeyringWrite``
     - Open before ``init`` records a keyring serial.
   * - ``lsm/tpm_command``
     - ``TPM2_NV_Extend`` of shirudo's NV index to a task without
       authority. A command shorter than 10 bytes, an ``NV_Extend``
       shorter than 18 bytes, or one it cannot read, to every caller.
       Allows every other command.
     - ``EACCES``: ``TpmExtend``
     - Closed for malformed commands.
   * - ``lsm/task_prctl``
     - ``PR_SET_MM`` with ``PR_SET_MM_EXE_FILE`` or ``PR_SET_MM_MAP`` to
       a task without authority. Answers the enforcement probe, option
       ``0x53520001``, with errno 1002.
     - ``EPERM``: ``ExeIdentity``
     - Closed.
   * - ``lsm/bprm_check_security``
     - Sets secure-exec for every exec of a runtime file, and refuses a
       traced one. The ``seal`` program on this hook runs first.
     - ``EPERM``: ``ExecTraced``
     - A file not recorded as runtime gets no secure-exec, and no mark.
   * - ``lsm/kernel_load_data``, ``lsm/kernel_read_file``
     - Every kexec kernel image and initramfs, by either system call, to
       every caller.
     - ``EPERM``: ``Kexec``
     - Unconditional.
   * - ``lsm/locked_down``
     - Every lockdown reason of integrity mode, an unsigned module
       included, and ``LOCKDOWN_KCORE``, to every caller.
       ``LOCKDOWN_BPF_READ_KERNEL`` to a task with the ``bpf``
       permission.
     - ``EPERM``: the integrity counter of the reason;
       hibernation and the kernel-read helpers uncounted
     - Unconditional; the kernel's lockdown LSM decides first.

Hooks in seal
~~~~~~~~~~~~~

.. list-table::
   :header-rows: 1
   :widths: 22 44 16 18

   * - Hook
     - Refuses, and allows
     - Errno and counter
     - Cannot decide
   * - ``lsm.s/bprm_check_security``
     - Stages the mark candidate: trusted when the file is a direct, not
       overlay, inode on a recorded runtime device. For a direct inode
       on a recorded program image, or the one inode behind a file of
       an overlay that has no upper layer, it stages the permissions
       that the file's ``security.bpf.shirudo.allow`` label names, or
       that ``shirudo_programs`` grants the file's path inside its
       image, and that the device record names as well, and makes the
       exec a secure exec. Refuses a candidate
       with authority or permissions that is traced, shares its
       ``fs_struct`` with another process or has a seccomp filter, and
       an allow label that is not 8 bytes or cannot be read.
     - ``EACCES``: ``ExecTraced``, ``ExecShared``;
       seccomp uncounted
     - Closed: no task storage refuses the exec with ``ENOMEM``.
   * - ``lsm.s/bprm_committed_creds``
     - Commits the staged candidate as the task's mark, with its
       permissions and the program image they came from, when an exec
       succeeds, and clears a revocation.
     - None
     - No task storage leaves the task without authority.
   * - ``lsm.s/bprm_creds_for_exec``, ``lsm.s/bprm_check_security``,
       ``lsm.s/bprm_committed_creds``
     - Seed with the task's committed bits, accumulate the original
       executable and each interpreter, then commit. An absent policy or
       a file system without xattrs contributes zero bits; a policy value
       other than 8 bytes, or one that cannot be read, refuses the exec.
     - ``EACCES``, uncounted
     - Failed exec leaves committed policy unchanged.
   * - ``lsm/socket_post_create``
     - Copies nonzero committed task policy bits into socket storage.
       ``BPF_F_CLONE`` carries listener storage to accepted sockets.
     - ``ENOMEM``, uncounted
     - No storage is needed when the task has no policy bits.
   * - ``lsm/task_alloc``
     - Copies a parent's mark and permissions, with its revocation, and
       any committed policy bits to the child.
     - ``ENOMEM``, uncounted
     - Closed: no storage for the mark or the bits refuses the fork.
   * - ``lsm/task_kill``
     - A signal other than 0 to a marked task from a task without
       authority. Let through, root may end a command that hangs and
       systemd stops the runs its timers start, and counted, so that a
       load stopped between its pins and its extend shows before the
       next command undoes what it left.
     - None; counts ``SealSignal``
     - Which signal is an attack: a stop by root and one by systemd
       count alike (R2). The kernel's own signals and the freezer pass
       no hook.
   * - ``lsm/task_setrlimit``
     - A change of a marked task's resource limits by another task
       without authority, ``prlimit``, which could have the kernel
       signal it. The task resets its own limits when it starts.
     - ``EPERM``: ``SealRlimit``
     - Closed.
   * - ``lsm/ptrace_access_check``
     - Every ptrace access mode against a task with a mark or
       permissions, which covers
       attach, ``/proc/<pid>/mem``, ``pidfd_getfd()``,
       ``process_vm_readv()`` and the read-mode ``/proc`` files such as
       ``exe``, ``environ`` and ``maps``.
     - ``EACCES``: ``SealPtrace``, attach mode only
     - Closed.
   * - ``lsm/mm_read_access``
     - A read-only access to the memory of a task with a mark or
       permissions that
       ``mm_access()`` would grant ``CAP_PERFMON`` after the ptrace check
       refused it: ``environ``, ``maps``, ``smaps``, ``pagemap``.
     - ``EACCES``, uncounted
     - Closed, with carried patch 0024.
   * - ``lsm/perf_event_alloc``
     - A perf event bound to a task with a mark or permissions.
       CPU-wide events have no task
       and are not checked.
     - ``EACCES``: ``SealPerf``
     - Not applicable.
   * - ``lsm/mmap_file``
     - An executable mapping in a task with runtime authority, other
       than the bootstrap task, that is writable or does not come from a
       runtime file, and one in a task with permissions that is writable
       or does not come from its own program image, direct or through
       an overlay that has no upper layer.
     - ``EACCES``, uncounted
     - Closed.
   * - ``lsm/file_mprotect``
     - In the same tasks: making an executable mapping writable, or making
       executable a mapping that was not, or that is not from a runtime
       file or, for a task with permissions, its own program image.
     - ``EACCES``, uncounted
     - Closed.
   * - ``lsm.s/file_open``
     - A write open of a labeled file to a task without authority. On a
       directory open, and on a read open by an authorized task, records
       or clears the mark from the label; a write open only records it.
     - ``EACCES``: ``SealWrite``
     - :ref:`The label verdict <seal-label-verdict>`.
   * - ``lsm.s/inode_unlink``, ``lsm.s/inode_rmdir``,
       ``lsm.s/inode_setattr``, ``lsm.s/inode_removexattr``
     - The operation on a labeled inode to a task without authority.
       Setattr covers truncate, chmod, chown and timestamps. Removing the
       seal or the policy label or the ancestor mark is refused on any
       inode without authority.
     - ``EACCES``: ``SealUnlink``, ``SealSetattr``,
       ``SealXattr``, ``SealLabel``
     - :ref:`The label verdict <seal-label-verdict>`.
   * - ``lsm.s/inode_set_acl``, ``lsm.s/inode_remove_acl``,
       ``lsm.s/inode_file_setattr``
     - A POSIX ACL change or a change of the inode flags (``chattr``) on
       a labeled inode to a task without authority.
     - ``EACCES``: ``SealXattr``, ``SealSetattr``
     - :ref:`The label verdict <seal-label-verdict>`.
   * - ``lsm.s/inode_setxattr``
     - Setting ``security.bpf.shirudo``,
       ``security.bpf.shirudo.policy`` or
       ``security.bpf.shirudo.ancestor`` on any inode, and any other name
       on a labeled inode, to a task without authority.
     - ``EACCES``: ``SealLabel``, ``SealXattr``
     - :ref:`The label verdict <seal-label-verdict>`.
   * - ``lsm.s/inode_rename``
     - A labeled source, a labeled destination directory or a labeled
       inode it would replace, or a source or replaced directory that
       carries the ancestor mark, to a task without authority.
     - ``EACCES``: ``SealRename``, ``SealEntry``
     - :ref:`The label verdict <seal-label-verdict>`.
   * - ``lsm.s/inode_create``, ``lsm.s/inode_mkdir``,
       ``lsm.s/inode_symlink``, ``lsm.s/inode_mknod``,
       ``lsm.s/inode_link``
     - A new entry in a labeled directory to a task without authority,
       read from the entry's parent dentry, and a hard link of a labeled
       inode anywhere. Each refreshes the directory's mark.
     - ``EACCES``: ``SealEntry``
     - :ref:`The label verdict <seal-label-verdict>`.
   * - ``lsm/inode_init_security``
     - Labels a new inode under a marked directory, inside the creation,
       and marks the new inode. Refuses the creation when it cannot add
       the label.
     - ``EACCES``, uncounted
     - Cannot read: the entry hook of the same operation refreshed the
       parent's mark from its label just before.
   * - ``lsm.s/inode_copy_up``
     - The overlay copy-up of a labeled inode, by anyone.
     - ``EPERM``: ``SealCopyUp``
     - As :ref:`the label verdict <seal-label-verdict>`, but a label,
       any other read error and a failure to allocate the scratch
       buffer refuse every caller.
   * - ``lsm.s/inode_post_setxattr``, ``lsm.s/inode_post_removexattr``
     - Refresh an inode's mark from its label after the change.
     - None
     - No label, or a label of another length, removes the mark; a
       failed read leaves it.

The label verdict the ``seal`` rows name is the table of
:ref:`seal-label-verdict`, which says what each result of a label read
decides and why.

Limits
------

The hooks decide only what reaches them. These paths do not:

- The ``kernel`` argument is true for every ``bpf()`` call through a
  kernel pointer, including BPF that kernel code loads with
  ``kern_sys_bpf()``, such as a light skeleton in a module.
- ``BPF_PROG_GET_FD_BY_ID`` stays open except for XDP descriptors,
  which ``lsm/bpf_prog`` guards. ``lsm/bpf`` and
  ``lsm/file_ioctl`` refuse the ``bpf()`` attach commands and the perf
  ioctl to tasks without authority; other kernel interfaces that take a
  program descriptor are not hooked here.
- The hooks decide when a descriptor is made, not when it is used. A
  task with the ``bpf`` permission attaches and writes through whatever
  descriptor it holds, also one it inherited over an exec or received
  over a socket, which a task without the permission could have taken
  by id for a program of another type than XDP.
- ``LOCKDOWN_BPF_READ_KERNEL`` covers ``bpf_probe_read_kernel()`` and
  ``bpf_probe_read_kernel_str()``. A program of a holder still reads the
  kernel objects its type hands it typed pointers to, any address
  through the ``bpf_rdonly_cast()`` kfunc, and the user memory of the
  task it runs in through ``bpf_probe_read_user()``; no lockdown reason
  and no hook covers those.
- A task with the ``bpf`` permission cannot open by id what it loaded or
  created in an earlier process, pin, or tell its own link from another
  for ``BPF_LINK_DETACH``. Opening those would take a record of which
  objects such a task made, kept at ``lsm/bpf_map_create`` and
  ``lsm/bpf_prog_load`` and dropped at the two free hooks.
- On the pinned kernel, propagation changes through ``mount_setattr(2)``
  have no LSM hook. The source of a bind or legacy move is absent from
  ``lsm/sb_mount``, which refuses the legacy move for that reason.
- A perf event bound to a task before that task execs the runtime image
  survives the exec, and CPU-wide events and probes on the runtime
  binary are not checked.
- ``lsm/tpm_command`` sees commands written to ``/dev/tpm0`` and
  ``/dev/tpmrm0``. A TPM reached around the kernel's TPM character
  devices is outside it. The hook is not in bpf-next;
  :doc:`kernel-patches` describes the patch the test kernel carries.
- ``shirudo_roots``, ``shirudo_images``, ``shirudo_programs`` and the
  inode marks are not frozen, by design. Device records are limited to
  128.
- ``lsm.s/bdev_setintegrity`` sees a mapping when it resumes. One made
  before ``init`` attached the hook has no record, whatever its root.
- Several refusals are uncounted, as the table shows.

:doc:`seal` lists the gaps of the writable-state seal, and
:doc:`/security/threat-model` gives the residual risks.

Related
-------

- :doc:`/concepts/background/bpf-lsm` for how BPF LSM programs work
- :doc:`signed-loader` for the load path these hooks guard
- :doc:`/security/tamper-counters` for the counters
