# app-sandbox

The `app-sandbox` package installs the `app-sandbox` upatch, which puts
applications in sandboxes. A sandbox restricts every task that executed
one of its files, and the tasks those start, in three things:

- what it executes: its own files and those of the policies it names;
- where it connects and sends: the networks it names;
- which files it creates, renames and opens for writing or truncates:
  none whose name matches a pattern it denies.

The package ships sandboxes for Apache httpd and PHP-FPM that keep a web
application from writing the PHP files it serves, from starting other
programs and from reaching beyond private networks: what an attacker
who found a hole in the application does first. Replace them with
sandboxes for your own applications.

Its tree entry names the PHP2Shell advisories, CVE-2026-109618 and
CVE-2026-109619, as `fixes`, so that a backend that reads the tree
counts a node that loaded the upatch as shielded against them. The
sandboxes do not close the hole in PHP: a request can still run the
attacker's code in the application. They keep that code from leaving a
PHP file behind, from running another program and from connecting out.
Upgrade PHP as well.

A sandbox restricts and never grants: a task in it keeps every limit it
had. It is not a boundary against root outside the sandbox, and a file
replaced after the load is a new file without the label until the next
reconcile pass, see "Limits".

## Define a sandbox

A sandbox has two parts, both in `sandbox.toml`. A policy gives it a
name, one of 64 policy bits and the executables that put a task in it:

```toml
[policy.apache]
bit = 0x1
paths = ["/usr/sbin/apache2", "/usr/sbin/httpd"]
```

A path is absolute and at most 255 bytes long. Its last component may
be a pattern, as in `/usr/sbin/php-fpm*` for the PHP-FPM of any
version, with `*` for any run of bytes and `?` for any one byte: the
target labels every regular file of the directory that matches it. Two
policies cannot share a bit, and the package holds up to 64 paths.

The rules of the sandbox are a table of that name:

```toml
[networks]
localnet = ["127.0.0.0/8", "10.0.0.0/8", "::1/128"]

[sandbox.apache]
exec = ["apache-helpers"]
network = ["@localnet", "192.0.2.10/32"]

[sandbox.apache.deny]
create = ["*.php"]
rename = ["*.php"]
write = ["*.php"]
```

| Key | Without it | With it |
|---|---|---|
| `exec` | The task executes anything. | It executes only files labeled with its own policy or with one of the policies listed, each a `[policy.<name>]` table. `exec = []` allows its own files alone. |
| `network` | The task connects anywhere. | It connects and sends only to the networks listed, IPv4 or IPv6 in CIDR form, or `@<name>` for a list of `[networks]`. An IPv4 network also covers its IPv4-mapped IPv6 form. It creates no raw and no packet socket. `network = []` allows no IP peer. |
| `deny.create` | | It creates no file, directory, device, symbolic link or hard link with a matching name. |
| `deny.rename` | | It renames no file from or to a matching name. |
| `deny.write` | | It opens no file with a matching name for writing and does not truncate one. |

A pattern is matched against the last component of the path. It is the
name itself, or holds one `*` for any run of bytes, and `?` for any one
byte, with at most 32 bytes on each side of the `*`.

A script is executed with its interpreter, and the kernel asks for
both: a sandbox with `exec` runs a script only when the script and its
interpreter are each labeled with a policy the sandbox allows.

The package holds up to 32 sandboxes with `exec`, 128 networks and 64
patterns. A task in two sandboxes, one that executed files of both, is
held to the rules of each.

A policy without a `[sandbox.<name>]` table restricts nothing by
itself: it names files that a sandbox may execute.

`gen_policy.py` turns `sandbox.toml` into two variables of the upatch
when `shirudo bpm build` runs: `sandbox_policy`, the rules the programs
read, and `sandbox_files`, the paths of the policies, which the attach
script `app-sandbox.lua` returns as the labels of its plan
(`Documentation/upatches/write/attach-scripts.rst`). It fails the build
for a sandbox without a policy, a path, a network or a pattern it
cannot read and a table it does not know. Read back what a build holds
with:

```sh
shirudo bpm info data app-sandbox-<version>.bee upatches/app-sandbox.upatch
```

## Build and publish

Build in a directory that holds shirudo's BPF headers and a `vmlinux.h`
(see `Documentation/start/guides/publish-package.rst`):

```sh
shirudo bpm build upatches/app-sandbox --version 1.0.0 --keys-dir <keys>
shirudo bpm push app-sandbox-1.0.0.bee oci://<registry>/<namespace>/app-sandbox --keys-dir <keys>
shirudo bpm tree append app-sandbox-1.0.0.bee oci://<registry>/<tree> --keys-dir <keys>
```

The Beefile has a tree entry without a selector, with the advisories
above as its `fixes`, so every node that syncs the tree loads the
upatch; on a node without the applications it labels nothing and
restricts nothing. Add a selector to load it only where they run:

```toml
[upatches.tree.selector.labels]
role = ["web"]
```

`tools/put-shields`, and `make shields` with it, publishes the package
with the other shields of `upatches/`.

`--rodata-input sandbox=<file>` builds with other policies and rules,
and `shirudo bpm config update` signs new ones into a package already
built, without compiling it again.

## What a load does

The load labels each path of a policy that exists on the target with
its policy bit, in the `security.bpf.shirudo.policy` xattr, and each
reconcile pass labels the files that lack their bit, which a timer
starts 60 seconds after the previous one. shirudo gives a task the bits
of every file it executes, and its children inherit them, so a task
enters a sandbox at its next `execve()` of a labeled file: restart the
application after the first load. An unload leaves the labels, which
restrict nothing once the upatch is gone, and so does a policy that a
config update takes a path out of.

Every refusal is `EACCES`.

## Try it with Apache

`demo/` in the source of this package holds a web server to try the
`apache` sandbox on: Apache httpd with PHP from the official
`php:8.4-apache` image, a site on port 8443 and `attack.php`, which
does from inside PHP what an attacker would next. `demo/build.sh` writes
the image's file system to an archive, and `demo/apache.sh` unpacks it
on a target and runs Apache from it in a chroot, with `/usr/sbin/apache2`
a hard link to its binary. `Documentation/start/guides/system-hardening.rst`
walks through it.

## Limits

- A file that appears at a path after the load, and one that replaces
  a labeled file, as a package upgrade does, is without the label until
  the next reconcile pass, whether a path or a pattern names it.
  `shirudo status` names it under `BinariesCovered` as `no policy
  label` until then. An application that starts from the file in
  between is in no sandbox: restart it once the file has its label.
- The file rules name files, not their contents: a descriptor that was
  open for writing before the task entered the sandbox, or that another
  process passes to it, still writes.
- The network rules cover `connect()` and the address of `sendmsg()`
  and `sendto()` on IPv4 and IPv6 sockets. Other address families pass,
  and so does what a task receives or accepts.
- Root outside a sandbox can remove nothing of it, as only shirudo's
  runtime sets the label, but a task that root starts from an unlabeled
  file is in no sandbox.

## Kernels and cost

The programs keep no state of their own: they read the task's policy
bits and the rules, which never change after the load, so they are
right on every preemption model.

A task in no sandbox pays one task-storage lookup at each hook, and
none when it opens a file for reading. The hooks are the LSM hooks of
`execve()`, `connect()`, `sendmsg()`, `socket()`, the creation, linking
and renaming of a directory entry, an open for writing and a change of
size. A task in a sandbox pays a scan of the rules on top: at most 128
networks, or 64 patterns of at most 64 bytes.

The paths of the policies take 17 KiB of the upatch's `.rodata`, which
the kernel holds while the upatch is loaded. No program reads them.
