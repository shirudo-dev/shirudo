# metrics-bridge

The `metrics-bridge` package counts the counters and gauges that JVMs
report through `java-agent`, the agent that runs every Java shield, and
exports them as regular OTLP metrics. A shield reports with
`ctx.metrics()`, which makes a `stat()` of a path that never exists.

A JVM cannot open a pinned map, because the BPF LSM refuses `BPF_OBJ_GET`
to every task but shirudo, and the target has no listening socket for an
application to report to. A path lookup needs neither. Nothing in this
upatch enforces.

## Report a metric

A report is a `stat()` of this path:

```text
/.shirudo-m/v2/<kind>/<nonce>/<name>/<n>
```

| Part | Content |
|---|---|
| `kind` | `c` adds `n` to a counter, `g` sets a gauge to `n` |
| `nonce` | 32 lowercase hexadecimal characters, which `java-agent` draws once in each JVM |
| `name` | 1 to 47 characters of `a-z`, `0-9`, `_` and `.` |
| `n` | 1 to 18 decimal digits |

The path never exists, so the call fails with `ENOENT`, creates no file
and needs no permission. It works on a read-only file system and from a
process that has dropped every privilege. The upatch matches the whole
path. A path that begins any other way is ignored. A path that begins
with the prefix and breaks a rule above is counted as rejected.

The upatch attaches to the kernel function that copies a path in from
user space, and which calls reach it depends on the kernel. On kernel
7.0.0, `stat`, `lstat`, `statx`, `open`, `readlink`, `chdir`, `truncate`,
`statvfs`, `getxattr` and `execve` reach it, and `access`, `unlink`,
`mkdir`, `rmdir`, `rename`, `utime` and `chmod` do not. `File.exists()`
of Java is a `stat`.

## Which reports count

The upatch keeps a slot for each JVM, in task storage of the process:

1. A process gets an empty slot when it maps `libjvm.so` executable, as
   every JVM does as it starts. A load of the upatch gives one to each
   process that has it mapped already.
2. The first report of the process with a well-formed path binds the
   nonce of that path in the slot. `java-agent` sends
   `c/<nonce>/agent.enroll/1` as it starts, before the application runs,
   so its nonce binds first. That report binds and counts nowhere.
3. From then on a report counts only with the nonce bound. A process
   with no slot, a report with another nonce and a name the upatch does
   not allow are counted as unauthorized and kept nowhere.
4. An exec takes the slot away. A child that a JVM forks shares the
   mapping but never mapped `libjvm.so` itself, so it has no slot.

`java-agent` keeps its nonce across an update of the agent in a running
JVM, so the implementation that follows reports under the nonce bound.
After a load of the upatch, the JVMs running have empty slots again, and
the next report of each binds the nonce it carries, which for a JVM that
runs the agent is the agent's.

The upatch allows these names, each from `java-pqc-tls`:

| Name | Kind | Values |
|---|---|---|
| `pqctls.agent_loaded` | counter | 1 |
| `pqctls.agent_attached` | counter | 1 |
| `pqctls.bc_loaded` | counter | 1 |
| `pqctls.bc_load_failed` | counter | 1 |
| `pqctls.sslcontexts` | counter | 1 |
| `pqctls.pin_rewrites` | counter | 1 |
| `pqctls.mode_strict` | gauge | 0 or 1 |

A shield that reports another name needs a build of the upatch that
allows it.

## Read the metrics

```sh
sudo shirudo upatch map metrics-bridge metrics --json --peek
sudo shirudo upatch map metrics-bridge metric_stats --json --peek
```

`metrics` holds one entry for each cgroup and name. The decoder exports
a counter as the monotonic sum `shirudo.app.<name>` and a gauge as the
gauge of that name, each with the data point attribute `cgroup_id`, the
cgroup of the reporting process, which names the service or container. A
counter counts from the load of the upatch.

`metric_stats` becomes the monotonic sum `shirudo.metrics_bridge.reports`
with the attribute `outcome`:

| Outcome | Meaning |
|---|---|
| `accepted` | the report was added to the table |
| `rejected` | the path began with the prefix and broke a rule of the path |
| `unauthorized` | the path followed the rules, and the process has no slot, the nonce is not the one bound, or the name or value is not allowed |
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

- The nonce is in the JVM's memory and in the path of every report,
  which `strace` and root's tracing show. The application's code runs in
  the same process and can report as the JVM, with the nonce or, before
  the agent's first report binds one, with a nonce of its own: that
  happens when the agent is attached to a JVM that runs already, and
  after a load of the upatch. Another process cannot report for the JVM,
  with or without the nonce, because the slot is the reporting process's
  own. A metric is what the JVM reports, not what the kernel measured.
  The cgroup id is the only attribution the kernel adds. Make no security
  decision from these metrics.
- A process becomes a JVM to the upatch by mapping a file named
  `libjvm.so` executable, which any process can do.
- The 512 entries are shared by every JVM of the node, one for each
  cgroup and name.
- The upatch is written for preemptible RCU, the weakest model, which
  distribution kernels run, and is right on every model. Each value that
  CPUs share is changed with an atomic, and the nonce of a slot is
  published with a release store that a report reads with acquire.
- The kernel skips a run of an `fexit` program while another BPF program
  runs on the CPU. A report that meets a skipped run is lost, and neither
  `rejected`, `unauthorized` nor `dropped` counts it. `shirudo status`
  shows the skipped runs the kernel counts.
- A gauge is the last value reported, in whatever order the reports
  arrive. A reader gets a table of independent entries, not one
  snapshot.
- The table is a hash map keyed by cgroup and name, and not an arena with
  a serializer as `kernel-obs` has, so it is not drained by a read and
  has no interval. Names of a cgroup that no longer exists stay in it
  until the upatch is unloaded.
- The hook is `fexit/getname_flags`, which takes `(filename, flags)` from
  kernel 7.0 on. A kernel that gives the function another prototype
  refuses the load.

## Cost

The program on `getname_flags` runs on every path lookup of the host and
returns after one read of 15 bytes and a compare when the path does not
begin with the prefix. On a test VM (aarch64, 4 CPUs, kernel
7.0.0-44-generic), `os.stat` of an existing file took 550 ns without the
upatch, 640 ns with an empty `fexit` program on `getname_flags`, and 660
ns with this program's prefix check. A report adds the parse, the nonce
compare and one map update, which were not measured. The program on
`mmap_file` compares the name of each file mapped executable with
`libjvm.so`; its cost was not measured either.

`kernel.bpf_stats_enabled=1` raised the call to about 2.8 us on that VM,
so measure with it off.

## Test

`test/run-tests.sh` compiles the program as `shirudo-build` does, loads
it with `bpftool` and reports from a Python process that maps a file
named `libjvm.so`, as root on a Linux host with clang 23, `bpftool`,
`python3` and `luajit`:

```sh
sudo upatches/metrics-bridge/test/run-tests.sh
```

It checks that the first report binds the nonce, that reports under it
count, and that a report under another nonce, from a child, or from a
process that maps no `libjvm.so` does not, then runs the decoder with
the instruction count of a full table. The target test
`t3126-metrics-bridge` loads the signed upatch through shirudo, checks
the same, and checks that a load of the upatch lets a running JVM bind
its nonce again.
