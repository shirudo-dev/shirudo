# tls-pqc-kex

The `tls-pqc-kex` package installs the `tls-pqc-kex` upatch, which makes
nginx and Apache httpd refuse a TLS handshake whose key exchange has no
ML-KEM. The servers keep their configuration. The load labels their
binaries, and a server that starts from a labeled binary is under the
policy, so each needs one restart after the first load. The upatch
counts, by server and key exchange, the handshakes that passed and the
ones it blocked.

A session whose key exchange rests on an elliptic curve or a finite
field alone can be recorded today and decrypted once a quantum computer
breaks that exchange. A group with ML-KEM (FIPS 203) closes that for
the session keys. With the upatch loaded, a server completes a
handshake only in TLS 1.3 and only with one of these groups:

| Group | TLS group |
|---|---|
| `X25519MLKEM768` | 0x11ec |
| `SecP256r1MLKEM768` | 0x11eb |
| `SecP384r1MLKEM1024` | 0x11ed |
| `MLKEM512`, `MLKEM768`, `MLKEM1024` | 0x0200, 0x0201, 0x0202 |

It refuses every other group, X25519, X448, the NIST curves and the
finite-field groups among them, and TLS 1.2 and older, which has none
of the groups above.

The probes go into `libssl.so.3` at offsets that belong to one build of
the library, and the package holds them in a table of the builds it
knows, `attach/libssl.lua`. The table has two builds of the
`libssl.so.3` of Ubuntu 26.04 on x86-64: `libssl3t64` 3.5.5-1ubuntu3.7,
on which the upatch was tried with nginx 1.28.3 and Apache httpd 2.4.66,
and 3.5.5-1ubuntu3.8, on which `testing/end2end/t9115-tls-pqc-kex.sh`
runs it under `openssl s_server`. "Another build of libssl" says how to
add one.

Each server can be configured to the same policy: nginx with
`ssl_protocols TLSv1.3` and `ssl_ecdh_curve X25519MLKEM768`, Apache
httpd with `SSLProtocol TLSv1.3` and `SSLOpenSSLConfCmd Groups
X25519MLKEM768`. A configuration does not depend on the build of
libssl, costs nothing per handshake and takes effect with a reload. The
upatch is for the machines that do not have that configuration yet: it
applies to every virtual host without a change to a server's
configuration, its load is measured like that of every upatch, and its
counters show the key exchanges it turns away.

The upatch removes key exchanges and adds none: a server whose OpenSSL
has no ML-KEM completes no handshake once it is loaded. Certificates
and their signatures stay as they are. See "Limits".

## How it works

OpenSSL asks a security callback before it uses a protocol version, a
group, a cipher or a key, and leaves out what the callback refuses.
nginx and `mod_ssl` set no callback of their own, so both run the
default one of OpenSSL, `ssl_security_default_callback()`.

The upatch attaches a `uprobe` program to the entry of that function.
For a question about a protocol version other than TLS 1.3, or about a
group without ML-KEM, the program sets the result register to 0 and the
instruction pointer to the function's own `ret`. The kernel continues
the task there, so OpenSSL gets a refusal from a callback that never
ran. Every other question reaches the callback unchanged.

OpenSSL then answers the client as a server configured that way does:

- A client that offers no group the server still accepts gets the
  alert `handshake_failure`.
- A client that offers only TLS 1.2 or older gets the alert
  `protocol_version`.
- A client that sends a key share for X25519 and lists `X25519MLKEM768`
  among its groups is asked for another key share, with a
  `HelloRetryRequest`, and completes with ML-KEM.

The program acts in the tasks that carry the policy bit of a server.
The attach script of the upatch
(`Documentation/upatches/write/attach-scripts.rst`) names the servers in
`attach/servers.lua`, each with the path of its binary and a bit, and
returns them as the labels of its plan:

```lua
servers = {
	{ path = "/usr/sbin/apache2", bit = 0x1 },
	{ path = "/usr/sbin/nginx", bit = 0x4 },
}
```

The load labels each binary with its bit, in the
`security.bpf.shirudo.policy` xattr. shirudo gives a task the bits of
every file it executes, and the tasks it starts inherit them, so a
server enters the policy when it executes the labeled binary, on every
port and virtual host it serves. The name of a task plays no part. A
program named `nginx` that runs from another file keeps its behavior,
and so does every other program that loads the same library.

A bit means the same to every upatch on a target. Apache httpd has the
bit it has in the `app-sandbox` package, and nginx a bit that package
leaves free.

A second program, at the entry of `ossl_statem_fatal()`, where OpenSSL
ends a handshake, counts the handshakes that ended on a refusal.

Both functions are static, so no symbol of the library names them, and
the two programs are in the section `uprobe`, which names no binary.
The attach script says where they go. `attach/libssl.lua` has the paths
of the library and, under the GNU build ID of each build it knows, what
the upatch needs of that build, here with the values of `libssl3t64`
3.5.5-1ubuntu3.7:

| Field | Value | Holds |
|---|---|---|
| `security_callback` | `0x35920` | the file offset of `ssl_security_default_callback()` |
| `security_callback_bytes` | 32 bytes in hex | what the file holds at that offset |
| `statem_fatal` | `0xbaa40` | the file offset of `ossl_statem_fatal()` |
| `statem_fatal_bytes` | 32 bytes in hex | what the file holds at that offset |
| `callback_ret` | `0x8b` | the distance from the entry of the callback to its `ret` |
| `connection_server` | `0x78` | the offset of `server` in `struct ssl_connection_st` |

`attach()` in `attach/attach.lua` reads the build ID of the library on
the node with `shirudo.build_id()` and returns two links for every
build of the table, each with the path, the build ID, the offset and
the bytes shirudo is to find there. The link of the first program
carries the last two values as its cookie, which the program reads with
`bpf_get_attach_cookie()`, so one signed object serves every build.

- shirudo puts a link into the file at the path when the file has the
  link's build ID and holds the link's bytes at the offset. It leaves
  out the link of a build the node does not have.
- A node without the library gets no probe and no error.
- A node whose library has a build the table lacks fails the load, or
  the reconcile pass, with `libssl build <build ID> at <path> is not in
  libssl.lua`.
- A link stays for as long as the plan names it, also when the path
  names another file by then. That is why the plan names every build
  and not the one it found alone: a server that started before an
  upgrade of libssl still runs the old file.

`export()` in the same file returns the body of the log record that the
map export sends for the upatch: each path, the build ID found there,
and the probes shirudo holds or the build at the path refused, each
with its build, its state and whether that is the build at the path.

## What the servers need

- OpenSSL 3.5 or later, the first release with ML-KEM in TLS.
- A group with ML-KEM in the server's list of groups. The default list
  of OpenSSL 3.5 has `X25519MLKEM768`, and a server without an
  `ssl_ecdh_curve` directive (nginx) or an `SSLOpenSSLConfCmd Groups`
  or `Curves` line (Apache httpd) uses that list. A server whose list
  names classical groups alone completes no handshake once the upatch
  is loaded.
- Clients with TLS 1.3 and one of the groups above. A client on OpenSSL
  3.5 offers `X25519MLKEM768` unless told otherwise.
- A restart after the first load. A server that was running then
  executed its binary before the label was there and carries no bit. A
  reload does not give it one, as nginx and Apache httpd start their
  new workers without executing the binary again. An unload leaves the
  labels and the bits, so a later load applies to the running servers
  at once.

## Build and publish

Build the package in a directory that holds shirudo's BPF headers and a
`vmlinux.h` (see `Documentation/start/guides/publish-package.rst`):

```sh
shirudo bpm build upatches/tls-pqc-kex --version 1.0.0 --keys-dir <keys>
shirudo bpm push tls-pqc-kex-1.0.0.bee oci://<registry>/<namespace>/tls-pqc-kex --keys-dir <keys>
```

The builder reads no libssl. The table of builds is in the upatch it
signs, and each target compares its own library with it.

A target installs the package with `shirudo bpm install
<source>/tls-pqc-kex`.

To load by hand as under "Try it", take the upatch and its unload
directive out of the package:

```sh
tar -xOf tls-pqc-kex-1.0.0.bee tls-pqc-kex-1.0.0/upatches/tls-pqc-kex.upatch >tls-pqc-kex.upatch
tar -xOf tls-pqc-kex-1.0.0.bee tls-pqc-kex-1.0.0/upatches/tls-pqc-kex.unload.upatch >tls-pqc-kex.unload.upatch
```

The Beefile has no `[upatches.tree]` entry, so `tools/put-shields`
leaves the package out. To roll the package out through a upatch tree,
add an entry with a selector for the x86-64 nodes whose libssl the
table knows, as `Documentation/start/guides/post-quantum-tls.rst` does
on the test VM: the load fails on a node with another build.

### Another build of libssl

Another build of OpenSSL 3.5 on x86-64 is one more entry in
`attach/libssl.lua` and a new version of the package. The object stays
the same. Read the build ID of the library first:

```console
operator$ readelf -n <libssl.so.3> | grep 'Build ID'
    Build ID: 9512711d8b820c749301e4109ee03871a32a8404
```

The values of the entry come from the library and its debug symbols,
which a distribution serves by build ID, Ubuntu at
`https://debuginfod.ubuntu.com/buildid/<build ID>/debuginfo`:

```sh
nm libssl.debug | grep -E ' (ssl_security_default_callback|ossl_statem_fatal)$'
readelf -SW libssl.so.3 | grep ' \.text '
objdump -d --start-address=0x<callback> libssl.so.3 | grep -m1 -w ret
llvm-dwarfdump --name=ssl_connection_st --show-children libssl.debug |
	grep -m1 -A6 '("server")'
od -An -v -tx1 -j $((0x<offset>)) -N 32 libssl.so.3 | tr -d ' \n'
```

- `nm` prints the address of each function. `readelf` prints the
  address and the file offset of `.text`: where they are equal, as in
  the build above, the address of a function is its file offset, and
  where they differ, subtract the difference. These are
  `security_callback` and `statem_fatal`.
- `objdump` prints the first `ret` after the entry of the callback.
  `callback_ret` is its address minus that of the entry: 0x359ab minus
  0x35920 in the build above. Check that it lies before the next
  function.
- `connection_server` is the `DW_AT_data_member_location` that
  `llvm-dwarfdump` prints for `server`.
- `od`, run once for each of the two offsets, prints
  `security_callback_bytes` and `statem_fatal_bytes`.

shirudo compares the build ID and the bytes of an entry with the file
before it attaches. An entry whose offsets were read from another build
is refused on the node: the links are left out, the measurement register
and the eventlog record a `link_refused` event, and `shirudo upatch get
tls-pqc-kex` shows both links as `skipped` with the reason. shirudo
cannot check `callback_ret` and `connection_server`. A wrong
`callback_ret` continues the server at another instruction and can
crash it at its first handshake. A wrong `connection_server` leaves the
counters wrong and the refusals right. So try a new entry on a test
machine as below before it is published.

A node that runs the package shows what a new version would do there
before it is loaded. `shirudo upatch plan tls-pqc-kex --record <path>`
on the node writes what the script read, the build ID of the library
among it, also when the script fails for a build the table lacks.
`shirudo upatch replay <tls-pqc-kex.upatch> <recording>` on the
operator host then prints the plan of the new upatch for that node
(`Documentation/reference/cli/upatch-replay.rst`).

The program names registers of x86-64. Another architecture needs
its own, in a kernel that lets a `uprobe` program write them.

## Try it

A machine with both servers as Ubuntu 26.04 packages them, nginx on
port 443 and Apache httpd on port 8443, each with a self-signed RSA
certificate. Before the load, both complete a handshake on X25519 and
in TLS 1.2:

```console
target# curl -vsk -o /dev/null --curves X25519 https://127.0.0.1/ 2>&1 | grep 'SSL connection'
* SSL connection using TLSv1.3 / TLS_AES_256_GCM_SHA384 / x25519 / RSASSA-PSS
target# curl -vsk -o /dev/null --tls-max 1.2 https://127.0.0.1:8443/ 2>&1 | grep 'SSL connection'
* SSL connection using TLSv1.2 / ECDHE-RSA-AES256-GCM-SHA384 / x25519 / RSASSA-PSS
```

Load the upatch with `shirudo upatch load tls-pqc-kex.upatch`, which
puts the two probes into the library and labels the two binaries.
`shirudo upatch get tls-pqc-kex` lists the probes under `Uprobe links`,
and the links of the table's other builds as `skipped`.
Read the labels:

```console
target# python3 -c 'import os, sys
for path in sys.argv[1:]:
	print(path, os.getxattr(path, "security.bpf.shirudo.policy").hex())' /usr/sbin/nginx /usr/sbin/apache2
/usr/sbin/nginx 0400000000000000
/usr/sbin/apache2 0100000000000000
```

The servers that were running carry no bit, so nginx still completes a
handshake on X25519. Restart both:

```console
target# curl -vsk -o /dev/null --curves X25519 https://127.0.0.1/ 2>&1 | grep 'SSL connection'
* SSL connection using TLSv1.3 / TLS_AES_256_GCM_SHA384 / x25519 / RSASSA-PSS
target# systemctl restart nginx apache2
```

nginx completes a handshake with ML-KEM and refuses the others:

```console
target# curl -vsk -o /dev/null https://127.0.0.1/ 2>&1 | grep 'SSL connection'
* SSL connection using TLSv1.3 / TLS_AES_256_GCM_SHA384 / X25519MLKEM768 / RSASSA-PSS
target# curl -sSk -o /dev/null --curves X25519 https://127.0.0.1/
curl: (35) TLS connect error: error:0A000410:SSL routines::ssl/tls alert handshake failure
target# curl -sSk -o /dev/null --curves P-384:X25519 https://127.0.0.1/
curl: (35) TLS connect error: error:0A000410:SSL routines::ssl/tls alert handshake failure
target# curl -sSk -o /dev/null --tls-max 1.2 https://127.0.0.1/
curl: (35) TLS connect error: error:0A00042E:SSL routines::tlsv1 alert protocol version
```

So does Apache httpd:

```console
target# curl -vsk -o /dev/null https://127.0.0.1:8443/ 2>&1 | grep 'SSL connection'
* SSL connection using TLSv1.3 / TLS_AES_256_GCM_SHA384 / X25519MLKEM768 / RSASSA-PSS
target# curl -sSk -o /dev/null --curves X25519 https://127.0.0.1:8443/
curl: (35) TLS connect error: error:0A000410:SSL routines::ssl/tls alert handshake failure
target# curl -sSk -o /dev/null --curves P-384:X25519 https://127.0.0.1:8443/
curl: (35) TLS connect error: error:0A000410:SSL routines::ssl/tls alert handshake failure
target# curl -sSk -o /dev/null --tls-max 1.2 https://127.0.0.1:8443/
curl: (35) TLS connect error: error:0A00042E:SSL routines::tlsv1 alert protocol version
```

The counters show the eight handshakes, each server under its policy
ID:

```console
target# shirudo upatch map tls-pqc-kex kex --json |
	jq -r '.[0].sum.dataPoints[] | [.attributes[].value.stringValue, .asInt] | join("|")' |
	column -t -s '|'
apache  secp384r1         blocked  1
apache  x25519            blocked  1
apache  X25519MLKEM768    passed   1
apache  TLS 1.2 or older  blocked  1
nginx   secp384r1         blocked  1
nginx   x25519            blocked  1
nginx   X25519MLKEM768    passed   1
nginx   TLS 1.2 or older  blocked  1
```

After `shirudo upatch unload tls-pqc-kex.unload.upatch` the servers
accept X25519 and TLS 1.2 again. The labels stay on the binaries.

## Counters

`kex` is a per-CPU hash map. Its key is a key exchange and the policy
bits of the task that ran the handshake, its value the handshakes that
passed and the ones the upatch blocked. The decoder `decoders/kex.lua`
sums the CPUs and names the key exchange and, from the bits, the
server, so `shirudo upatch map tls-pqc-kex kex --json` prints one
metric, `tls_pqc_kex.handshakes`, with a data point for each `server`,
`key_exchange` and `verdict`. The map export sends the same metric to
an OTLP collector (`Documentation/reference/cli/upatch-map.rst`).

| Verdict | Counts |
|---|---|
| `passed` | handshakes in which the server took a group with ML-KEM from the client, under the first such group. One that fails later for another reason, a certificate the client rejects for instance, stays counted. |
| `blocked` | handshakes OpenSSL ended because the upatch refused: under the first group of the client it refused, which is the client's first key share where the server supports that group, or under `TLS 1.2 or older` for a client that offered no TLS 1.3. |

A handshake with a `HelloRetryRequest` counts once, as passed. A group
the server does not list never reaches the callback, so a handshake
that fails for it is not counted. The counters cover the handshakes a
server answers, not the connections it opens itself, and start at 0
with each load.

In a run of 800 handshakes against each server, 16 at a time, the
counters matched what the clients sent: 400 passed, 300 blocked under
the first key share and 100 under `TLS 1.2 or older`.

## Limits

- The upatch removes and never adds. Without what "What the servers
  need" lists, the servers complete no handshake.
- It decides the key exchange alone. The servers keep their RSA or
  ECDSA certificates, so the authentication of a handshake is as
  before. It was tried with an RSA-2048 certificate on both servers and
  an ECDSA P-256 one on nginx.
- A connection that was open at the load keeps its keys. A session
  ticket from before the load resumes only in a handshake with a key
  share of a group above.
- A connection a server opens as a TLS client, to an upstream for
  instance, falls under the same policy: nginx then offers TLS 1.3 with
  the groups above alone, and `proxy_pass` to an upstream without them
  answers 502.
- It has no mode that counts without refusing.
- An upgrade of libssl replaces the file, and the probes stay in the
  old one. The next reconcile pass, which a timer starts 60 seconds
  after the previous one, puts them into the new file when the table
  has its build, and `shirudo status` names the file under
  `BinariesCovered` as `a link of its plan is not attached` until then.
  A server that the upgrade restarts onto the new file before that pass
  runs without the policy: restart it again after the pass.
- After an upgrade to a build the table lacks, the script gives no
  plan, and each reconcile pass leaves the probes of the upatch where
  they are, in the old file. The journal has the build ID, `shirudo
  status` reports the failed script under `PlansApplied`, and the map
  export sends no link record for the upatch. A server restarted onto
  the new file runs without the policy until a version of the package
  with that build is loaded.
- A probe holds its file. A library that an upgrade replaced stays
  allocated until its build leaves the table or the upatch is unloaded.
- A server is under the policy only once it executed a labeled file.
  The load labels the paths of `attach/servers.lua` that exist then. A
  file that replaces a labeled one, as an upgrade of the server's
  package does, is a new file without the label until the next
  reconcile pass, which a timer starts 60 seconds after the previous
  one, and `shirudo status` names it under `BinariesCovered` as `no
  policy label` until then. A server that the upgrade restarts onto the
  new file before that pass runs without the policy: restart it again
  once the file has its label.
- A server at another path, `/usr/sbin/httpd` for instance, is not
  labeled until the path is in `attach/servers.lua`. A server with a bit
  of its own takes a free one, which also goes into `POLICY_SERVERS` in
  the source and into `servers` in `decoders/kex.lua`.
- Every task a server starts carries its bit. A program it starts, a
  piped logger or a CGI program for instance, falls under the policy
  when it uses this libssl, and counts under the server.
- A server linked statically with OpenSSL or built on another TLS
  library does not run this code at all.
- It is no boundary against whoever administers the server. Root can
  neither detach the programs nor change a label, but a server started
  from a copy of its binary, which carries no label, or with another
  copy of libssl, through `LD_LIBRARY_PATH` for instance, runs without
  the policy.
- The counters assume TLS over TCP. HTTP/3 was not tried.

## Kernels and cost

A target needs `CONFIG_UPROBE_EVENTS` and a kernel that lets a `uprobe`
program write the registers of the task, on x86-64.

The upatch is written for preemptible RCU, so it is right on every
preemption model. Under that model a run of another task can come
between on the same CPU, so the programs update the per-CPU counters
with atomic adds. What a program remembers of a handshake is in task
storage, which only runs of that task reach. The policy bits are in
task storage of shirudo, which the programs read and never write.

The probe at the callback costs a breakpoint trap for every question
OpenSSL asks, those about ciphers, signature algorithms and keys
included, for which the program returns after one comparison. In the
test VM, a KVM guest with two CPUs, a client that opened full
handshakes one after another got about 6,900 in 9 seconds from nginx
without the upatch and about 6,000 with it, and about 6,500 and 6,000
from Apache httpd: around a tenth fewer. The cost falls on handshakes.
A request on a connection that is open asks the callback nothing.

`kex` holds 128 entries of 16 bytes for every possible CPU, taken at
the load. A server task that ran a handshake holds 16 bytes of task
storage.
