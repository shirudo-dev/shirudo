# metrics-bridge

The `metrics-bridge` package allows upatches that don't have direct eBPF
map access to report counters and gauges. A reporter only needs access to
the `stat()` system call in combination with an access key that is
authorized. The metrics are exported as regular OTLP metrics.

A Java agent cannot open a pinned map, because the BPF LSM refuses
`BPF_OBJ_GET` to every task but shirudo, and the target has no listening
socket for an application to report to. A path lookup needs neither. A
upatch of any kind can make one, in any language, from inside a
container, with the standard library alone. Nothing in this upatch
enforces.

## Report a metric

A report is a `stat()` of this path:

```text
/.shirudo-m/v1/<kind>/<key>/<name>/<n>
```

| Part | Content |
|---|---|
| `kind` | `c` adds `n` to a counter, `g` sets a gauge to `n` |
| `key` | 16 lowercase hexadecimal characters, which the operator gave the reporter |
| `name` | 1 to 47 characters of `a-z`, `0-9`, `_` and `.`, and it begins with the prefix of the key |
| `n` | 1 to 18 decimal digits |

The path never exists, so the call fails with `ENOENT`, creates no file
and needs no permission. It works on a read-only file system and from a
process that has dropped every privilege. The upatch matches the whole
path. A path that begins any other way is ignored. A path that begins
with the prefix and breaks a rule above is counted as rejected. A path
that follows the rules but carries a key that is not listed, or a name
outside the prefix of its key, is counted as unauthorized and kept
nowhere.

From a shell, Python and Java, with the key in `KEY`:

```sh
stat /.shirudo-m/v1/c/$KEY/jobs.done/1
```

```python
try:
    os.stat(f"/.shirudo-m/v1/c/{KEY}/jobs.done/1")
except OSError:
    pass
```

```java
new java.io.File("/.shirudo-m/v1/c/" + KEY + "/jobs.done/1").exists();
```

Use `stat()`. The upatch attaches to the kernel function that copies a
path in from user space, and which calls reach it depends on the kernel.
On kernel 7.0.0, `stat`, `lstat`, `statx`, `open`, `readlink`, `chdir`,
`truncate`, `statvfs`, `getxattr` and `execve` reach it, and `access`,
`unlink`, `mkdir`, `rmdir`, `rename`, `utime` and `chmod` do not. A
report through a call that does not reach it is lost without a trace.
`File.exists()` of Java is a `stat`.

## Compatibility

A report is one system call on a fixed string. It works wherever a
process can call `stat()`: nothing is linked, loaded or opened, and the
reporter needs no capability, no socket and no file.

| Runtime | Call | Run against the upatch |
|---|---|---|
| sh, BusyBox sh | `stat`, `test -e` | yes |
| Python | `os.stat()` | yes |
| Perl | `stat()` | yes |
| Java | `File.exists()` | yes, by `java-pqc-tls` on JDK 21 and 25 |
| C and C++, dynamic or static | `stat()`, `statx()` | yes |
| Go, Node.js, Rust, .NET | `os.Stat`, `fs.statSync`, `fs::metadata`, `File.Exists` | no |

`test/run-tests.sh` runs the first, second, third and fifth rows. The
runtimes of the last row end in a call of the same family, but they were
not run against the upatch.

The same holds in these situations, each of which `test/run-tests.sh`
runs when the host has the tool:

- A statically linked binary, which needs no library at all.
- A user with every capability dropped and `no_new_privs` set.
- A container with a read-only root file system, `--cap-drop ALL`, no
  network and a user that is not root, from an image that holds one
  static binary. Its reports carry the cgroup id of the container.
- A chroot, and a user, mount and PID namespace. The upatch reads the
  string that the caller passes, before the kernel resolves it, so the
  root and the mounts of the caller do not matter.

A report is lost, and counted nowhere, in these cases:

- The path is not the exact absolute string. A relative path, a doubled
  slash or a path behind a symlink does not match.
- A seccomp profile blocks the call. The reporter gets the error of the
  profile and not `ENOENT`.
- The kernel call does not reach the hook, as listed above.

A reporter ignores the result of the call, because it always fails.

### Backward compatibility

The path carries a format version, `v1`. A reporter built for `v1`
works with every build of the upatch that handles `v1`, and no end date
is set for it. A change that would break such a reporter gets a new
version in the path, and the upatch accepts both while reporters move. A
path in a version the upatch does not know is ignored and not rejected,
so a newer reporter does no harm on a node with an older upatch.

A reporter and the upatch need no common kernel version. The reporter
makes the same call on every kernel, and a node without the upatch
answers it with `ENOENT`. Only the upatch depends on the kernel, and it
needs 7.0 or later to load. What ties a reporter to a build of the
upatch is its key, which the upatch has to list, and its names, which
stay under its prefix.

## Give a reporter a key

The upatch holds a table of up to 8 pairs, each a key and the prefix of
the names that key may report. The table is part of the upatch, so it
changes only with a new signed build. The source tree holds no key,
because the tree is public: a build without keys has an empty table, and
every well-formed report counts as unauthorized.

1. Generate a key for each reporter:

   ```sh
   od -An -tx1 -N8 /dev/urandom | tr -d ' \n'
   ```

2. Write `upatches/metrics-bridge/metrics-bridge-reporters.h`, which git
   ignores, with a line for each pair:

   ```c
   METRIC_REPORTER("0123456789abcdef", "pqctls.")
   ```

   A key may have several lines, one for each prefix it may report. An
   empty prefix lets a key report every name. A prefix has at most 23
   characters. The build stops when a key is not 16 characters, a prefix
   is too long or the header has more than 8 lines. A key with a
   character outside `0-9` and `a-f` builds and never matches a report.

3. Build the package with `shirudo bpm build`, which compiles the source
   where it stands and so finds the header beside it. With
   `shirudo build`, name the directory of the header with
   `--extra-cflags -I<dir>`.

4. Build the reporter with the same key. `java-pqc-tls` takes it from
   `PQCTLS_METRICS_KEY`:

   ```sh
   PQCTLS_METRICS_KEY=0123456789abcdef upatches/java-pqc-tls/build.sh 0.1.0
   ```

To change a key, build both with the new key and roll them out together.
List the old and the new key in the header while the reporters change
over, because a reporter with a key that is no longer listed counts as
unauthorized, which `metric_stats` shows.

The keys are in the read-only data of the loaded program, which the map
export does not send, and the program stores no key in its maps.

## Read the metrics

```sh
sudo shirudo upatch map metrics-bridge metrics --json --peek
sudo shirudo upatch map metrics-bridge metric_stats --json --peek
```

`metrics` holds one entry for each cgroup and name. The decoder exports
a counter as the monotonic sum `shirudo.app.<name>` and a gauge as the
gauge of that name, each with the data point attribute `cgroup_id`, the
cgroup of the reporting process, which names the service or container. A
counter counts from the load of the upatch. A reporter that reports the
same name as a counter and as a gauge makes two metrics of one name.

`metric_stats` becomes the monotonic sum `shirudo.metrics_bridge.reports`
with the attribute `outcome`:

| Outcome | Meaning |
|---|---|
| `accepted` | the report was added to the table |
| `rejected` | the path began with the prefix and broke a rule of the path |
| `unauthorized` | the path followed the rules, and its key is not listed or its name is outside the prefix of its key |
| `dropped` | the table was full and the report named no metric in it |

The table holds 512 entries. A report for a metric already in it still
counts when the table is full. The map export sends both maps every
interval, as `Documentation/operate/run/telemetry.rst` describes.

## Install the package

```sh
PACKAGE=oci://registry.example.com/shirudo/metrics-bridge:0.1.0
sudo shirudo bpm install "$PACKAGE"
```

The Beefile has a tree entry for `metrics-bridge`, without a selector, so a
signed upatch tree can take it to every node that syncs the tree.

## Limits

- A key is a token that the reporter carries, and anything that holds it
  can report with it. It is in the reporter's package and in the signed
  upatch, so restrict who can pull both from the registry. It is in the
  path of every call, which `strace` and root's tracing show. A reporter
  that runs inside an application, such as a Java agent in its JVM,
  shares the key with the code of that application. The key limits which
  upatch may report which names. It does not show that a reported value
  is right: a metric is what the reporter reports, not what the kernel
  measured. The cgroup id is the only attribution the kernel adds. Make
  no security decision from these metrics.
- The 512 entries are shared by every reporter. A reporter that makes up
  names can fill the table, and the reports of the others for new names
  are then dropped.
- The upatch is written for preemptible RCU, the weakest model, which
  distribution kernels run, and is right on every model. Each value that
  CPUs share is changed with an atomic.
- The kernel skips a run of an `fexit` program while another BPF program
  runs on the CPU. A report that meets a skipped run is lost, and neither
  `rejected`, `unauthorized` nor `dropped` counts it. `shirudo status`
  shows the skipped runs the kernel counts.
- A gauge is the last value reported, in whatever order the reports
  arrive. A reader gets a table of independent entries, not one
  snapshot: it can see a counter before and a gauge after the same
  event.
- The table is a hash map keyed by cgroup and name, and not an arena with
  a serializer as `kernel-obs` has, so it is not drained by a read and
  has no interval. Names of a cgroup that no longer exists stay in it
  until the upatch is unloaded.
- The hook is `fexit/getname_flags`, which takes `(filename, flags)` from
  kernel 7.0 on. A kernel that gives the function another prototype
  refuses the load.

## Cost

The program runs on every path lookup of the host and returns after one
read of 15 bytes and a compare when the path does not begin with the
prefix. On the test VM (aarch64, 4 CPUs, kernel 7.0.0-44-generic, an
`fexit` probe with no program as the floor), `os.stat` of an existing file
took 550 ns without the upatch, 640 ns with an empty `fexit` program on
`getname_flags`, and 660 ns with the program before it checked keys. The
key check runs only for a path that begins with the prefix, so these
measurements hold for ordinary lookups. A report takes the time of an
ordinary lookup plus the parse, the compare against at most 8 keys and
one map update, which was not measured.

`kernel.bpf_stats_enabled=1` raised the call to about 2.8 us on that VM,
so measure with it off.

## Test

`test/run-tests.sh` compiles the program as `shirudo-build` does, with a
header of test reporters, loads it with `bpftool` and drives it with
`stat()` calls from `sh`, Python and `find`, as root on any Linux host
that has clang 23, `bpftool`, `jq`, `python3` and `luajit`:

```sh
sudo upatches/metrics-bridge/test/run-tests.sh
```

It checks counters and gauges, every rule of the path, keys that are
not listed, the prefix of a key and a key with two prefixes, a build
without reporters, the near misses of the prefix, reporters in the
situations of the compatibility section, ordinary work that must not
report, the cgroup of the caller, eight processes that report
in parallel, the decoders under the restrictions of shirudo's Lua
sandbox with the instruction count of a full table, and a full table.
`decode.lua` runs a decoder that way without shirudo. The script does not
use the signed loader. The target test `t3126-metrics-bridge` loads the
package, built with test reporters, through shirudo and reads it with
`shirudo upatch map`.
