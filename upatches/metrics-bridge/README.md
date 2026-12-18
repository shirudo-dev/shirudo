# metrics-bridge

The bridge collects counters and gauges from enrolled Java shields. It reads
reports at `fexit/getname_flags`, before the kernel resolves the path. It
records the caller's cgroup and exports the metrics through OTLP.

## Install and enroll

Install `metrics-bridge`, `java-watch`, and `java-pqc-tls` as signed packages.
The builds take no nonce input. On a target with Python 3.9 or newer and a
JDK that supports the Attach API, enable enrollment:

```sh
sudo systemctl enable --now shirudo-java-shield-enroll.timer
```

Each run consults `java-watch`. It selects JVMs that can see the installed
sealed shield JAR and runs a local attach with a target-issued nonce. A JVM
that already loaded the shield at startup or through a manual attach accepts
the nonce without installing the shield again. The same reconciler can be
run with `--pid` to enroll one JVM. A container needs the installed JAR at
`/run/shirudo-java/java-pqc-tls.jar` in its mount namespace and a JVM that
permits attach.

`java-watch` retains enrollment in task storage for the process lifetime.
On a bridge reload, the next run restores the bridge's registration with the
same nonce. Process exit or replacement by exec retires the registration.

## Report a metric

```text
/.shirudo-m/v2/<kind>/<nonce>/<name>/<n>
```

`kind` is `c` for a counter and `g` for a gauge. The nonce is 32 lowercase
hexadecimal digits. The name contains 1 to 47 characters from `a-z`,
`0-9`, `_` and `.`. The value is 1 to 18 decimal digits. The bridge checks the
nonce against the caller's process registration. It accepts increments of
one for the `java-pqc-tls` counters and values of zero or one for
`pqctls.mode_strict`. The shield also sends an enrollment acknowledgment,
which the bridge records for the issuer.

The caller normally receives `ENOENT`. The report creates no file. It
works with a read-only filesystem and no privilege. A syscall filter can
deny the lookup before the bridge sees it.

## Read the metrics

```sh
sudo shirudo upatch map metrics-bridge metrics --json --peek
sudo shirudo upatch map metrics-bridge metric_stats --json --peek
```

The bridge keeps one metric value per cgroup and metric. The decoder exports
`shirudo.app.<name>` with the data-point attribute `cgroup_id`. Counters start
at the load of the bridge. Gauges keep the last accepted value.

`shirudo.metrics_bridge.reports` counts the report outcomes `accepted`,
`rejected` (malformed path), `unauthorized` (wrong registration or metric),
and `dropped` (full map). The map holds 512 series. A series stays in the map
until the bridge unloads, including after its cgroup goes away.

## Limits

The nonce authorizes a report from the registered JVM. Its application code
can read the nonce and make reports as that JVM. The syscall path is also
visible to a task with permission to trace the process. The bridge checks
the process identity on each report, so copying a nonce to a different
process gives it no authorization. Treat values as application telemetry.

A JVM can exit before the next enrollment pass or before it permits attach.
The kernel can also skip nested runs of the `fexit` hook. Both can reduce the
number of reports collected.

The upatch uses atomics for values shared by CPUs and supports preemptible
RCU. The tests in `test/run-tests.sh` exercise a bridge outside shirudo on a
Linux host with root, clang 23, bpftool, Python 3.9 and LuaJIT. The target
test `t3124-metrics-bridge` exercises a signed upatch and verifies that
reloading the bridge keeps the target-issued nonce valid.
