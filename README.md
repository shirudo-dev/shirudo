<p align="center">
<a href="https://shirudo.dev">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="Documentation/logos/shirudo-horizontal-for-dark-back.png">
  <img src="Documentation/logos/shirudo-horizontal-for-light-back.png" width="350" alt="shirudo">
</picture>
</a>
</p>
<p align="center">
BPF security platform for Linux.
<br/>
Restricts <code>bpf()</code> to signed loaders and measures every upatch load and unload in the TPM.
<br/>
<br/>
<a href="#about">About</a>
·
<a href="#download">Download</a>
·
<a href="https://docs.shirudo.dev">Documentation</a>
·
<a href="CONTRIBUTING.md">Contributing</a>
·
<a href="https://docs.shirudo.dev/contribute/code/develop-locally.html">Developing</a>
·
<a href="https://shirudo.zulipchat.com">Chat</a>
</p>

## About

shirudo is a BPF-based security platform for Linux. After boot-time
initialization, it restricts BPF program loads from userspace to signed
loaders. Operators ship signed micropatches, called
[upatches](https://docs.shirudo.dev/upatches/learn/concepts.html),
and verify a target's measured upatch state with TPM-signed evidence.

A upatch is a BPF program or a Java agent. A BPF upatch loads and
unloads without a reboot. It can block a vulnerable code path until the
machine runs a fixed kernel, enforce a policy for containers, or
observe the system, as the included
[`kernel-obs` package](upatches/kernel-obs/README.md) does. A Java
upatch is a `java.lang.instrument` agent that JVMs load when they
start.

One binary serves two roles. The operator holds the ML-DSA-87 signing
key, builds and signs upatches and publishes them to an OCI registry. A
target holds only the public certificate, pulls and verifies what the
operator published, and runs no daemon. Every target operation is a
one-shot command, run by hand or by systemd.

shirudo (Japanese シールド, pronounced “shee-roo-doh”) means “shield”.

For more, see
[What is shirudo](https://docs.shirudo.dev/start/what-is-shirudo.html).

## Download

shirudo has no release yet. The
[Build packages](https://github.com/shirudo-dev/shirudo/actions/workflows/packages.yml)
workflow builds `.deb`, `.rpm` and tar packages for x86-64 on every
push to `main`, and keeps them in the artifacts of its run. A release
tag publishes its packages on
[GitHub Releases](https://github.com/shirudo-dev/shirudo/releases).
Every package comes with a Software Bill of Materials in
[SPDX](https://spdx.dev/) format.

[Install shirudo](https://docs.shirudo.dev/start/install.html) says
which package goes on the operator host and which on a target, and
[Upgrade shirudo and the kernel](https://docs.shirudo.dev/operate/maintain/upgrade.html)
how to replace them on a target.

## Documentation

See the [documentation](https://docs.shirudo.dev/). The
[Quickstart](https://docs.shirudo.dev/start/quickstart.html)
takes a upatch through its whole life on a local VM with a software
TPM.

## Contributing and developing

Read [Contributing to shirudo](CONTRIBUTING.md) before you open an
issue or a pull request. It sets the rules every contribution follows,
among them one open pull request per external contributor and a
`Signed-off-by:` line on every commit. A new feature or a design change
starts as a GitHub issue or a discussion in
[#ideas-design](https://shirudo.zulipchat.com/#narrow/channel/659583-ideas-design).

[Develop locally](https://docs.shirudo.dev/contribute/code/develop-locally.html)
sets up both roles on one machine, and
[Commits and sign-off](https://docs.shirudo.dev/contribute/code/contributing.html)
says how to write, test and submit a change.

## Roadmap and status

shirudo is pre-release, and its commands, formats and settings still
change. Production targets require a Linux kernel with the
signed-loader ABI and shirudo's kernel patches, plus a TPM 2.0. See the
[system requirements](https://docs.shirudo.dev/operate/plan/system-requirements.html).

[![Build packages](https://github.com/shirudo-dev/shirudo/actions/workflows/packages.yml/badge.svg?branch=main)](https://github.com/shirudo-dev/shirudo/actions/workflows/packages.yml)
[![CI suite](https://github.com/shirudo-dev/shirudo/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/shirudo-dev/shirudo/actions/workflows/tests.yml)
[![Sanitizers](https://github.com/shirudo-dev/shirudo/actions/workflows/sanitizers.yml/badge.svg?branch=main)](https://github.com/shirudo-dev/shirudo/actions/workflows/sanitizers.yml)
[![Proofs](https://github.com/shirudo-dev/shirudo/actions/workflows/proofs.yml/badge.svg?branch=main)](https://github.com/shirudo-dev/shirudo/actions/workflows/proofs.yml)
[![CodeQL](https://github.com/shirudo-dev/shirudo/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/shirudo-dev/shirudo/actions/workflows/codeql.yml)
[![Documentation](https://github.com/shirudo-dev/shirudo/actions/workflows/docs.yml/badge.svg?branch=main)](https://github.com/shirudo-dev/shirudo/actions/workflows/docs.yml)<br/>
[![Coverity Scan Build Status](https://scan.coverity.com/projects/33401/badge.svg)](https://scan.coverity.com/projects/shirudo-dev-shirudo)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/17035/badge)](https://www.bestpractices.dev/projects/17035)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/shirudo-dev/shirudo/badge)](https://scorecard.dev/viewer/?uri=github.com/shirudo-dev/shirudo)
[![Zulip](https://img.shields.io/badge/zulip-join_chat-brightgreen.svg)](https://shirudo.zulipchat.com)

| Area                                           | Status  |
| ---------------------------------------------- | :-----: |
| Signed BPF from boot                           | Done    |
| Measured upatch state and TPM-signed evidence  | Done    |
| Pull-based delivery from OCI registries        | Done    |
| Java agent upatches                            | Done    |
| Telemetry over OTLP                            | Done    |
| Deferred mitigations                           | Open    |
| Kernel patches in bpf-next                     | Open    |
| arm64 and riscv64 at the level of x86-64       | Partial |
| Post-quantum TPM keys                          | Open    |

### Signed BPF from boot

On a production target, `shirudo init` runs from the initrd, before
other workloads start. It enrolls the operator's certificate into the
kernel's `.bpf` keyring, seals the keyring and attaches its BPF LSM
programs. From then on the kernel admits a BPF program load from
userspace only for a loader whose signature verifies against that
keyring, also for a process with `CAP_SYS_ADMIN`, and the LSM programs
refuse the commands that detach or replace loaded programs. If `init`
fails, the boot continues without enforcement, and only
`shirudo status` and attestation show it.

The [threat model](https://docs.shirudo.dev/security/threat-model.html)
states where each mechanism stops.

### Measured upatch state and TPM-signed evidence

Every upatch load and unload, upatch tree operation and key revocation
extends a per-boot register in the TPM, anchored in PCR 9.
`shirudo attest` returns evidence that the TPM signs, and the operator
checks it offline with `shirudo attest verify` against the certificate
and the artifacts it shipped. See
[Attest a target](https://docs.shirudo.dev/start/guides/attest-target.html).

### Pull-based delivery from OCI registries

The operator publishes signed packages with `shirudo bpm push`, and
upatch trees with `shirudo bpm tree create` and
`shirudo bpm tree append`. Targets pull them with one-shot commands
that systemd timers run, by default about once a minute, and check
every signature before a load. A `.upatch` file copied to a target by
any other means loads through the same signature check. shirudo has no
push channel and no listening socket. See
[Deliver packages](https://docs.shirudo.dev/operate/run/deliver-packages.html).

### Java agent upatches

The operator signs a Java agent into a upatch as it does a BPF program.
On the target, shirudo checks the signature in userspace, writes the
jar sealed under `/run/shirudo-java`, measures the load and restores it
at boot. JVMs that a systemd user manager starts load the agent through
`JAVA_TOOL_OPTIONS` when they start; other JVMs need the `-javaagent`
option in their own unit or command line. An agent is a mitigation
inside the application. Root, or the user who starts a JVM, can start
it without the agent. See
[Java agent upatches](https://docs.shirudo.dev/upatches/write/java-agents.html).

### Telemetry over OTLP

When an endpoint is configured, targets send the contents of upatch
maps and a status keepalive to an OpenTelemetry collector over OTLP.
The TPM quotes each keepalive. `tools/backend` holds an example backend
on ClickHouse. See
[Monitor and export telemetry](https://docs.shirudo.dev/operate/run/telemetry.html).

### Deferred mitigations

The threat model lists the mitigations that are in scope and not built
yet, among them rollback prevention for signed config, a detach from
the signed unload directive in kernel context, and enforcement links
that stay alive without the bpffs mount. See
[Deferred mitigations](https://docs.shirudo.dev/security/threat-model.html#deferred-mitigations).

### Kernel patches in bpf-next

Targets need a bpf-next kernel with the signed-loader ABI and the BPF
LSM, plus the patches under [`kernel/patches`](kernel/patches). None of
them is in bpf-next yet.
[Carried kernel patches](https://docs.shirudo.dev/internals/kernel-patches.html)
describes each.

### arm64 and riscv64 at the level of x86-64

shirudo's code is written for x86-64, arm64 and riscv64. CI runs every
test tier on x86-64, including the tests that boot a target VM with a
software TPM, and builds the packages there. On arm64, CI runs the unit
tests and the host tests, and the test VM boots locally. For riscv64 it
runs the unit tests under QEMU user emulation, and no riscv64 target
has booted shirudo yet.
[Arch support](https://docs.shirudo.dev/contribute/arch-support.html)
lists the gaps in shirudo and in the kernel.

### Post-quantum TPM keys

shirudo signs everything it ships with ML-DSA-87, and its TLS
connections use a hybrid key exchange with ML-KEM. The TPM keys are
classical: the attestation key is ECDSA P-384, because the TPM 2.0
chips in deployed machines implement no post-quantum algorithm.
Version 185 of the TPM 2.0 library specification adds ML-DSA
attestation keys and ML-KEM endorsement keys, and tpm2-tss and the
kernel have to change before shirudo can use them. See
[Post-quantum cryptography](https://docs.shirudo.dev/concepts/background/pqc.html).

## Bug reports

Report a bug as a
[GitHub issue](https://github.com/shirudo-dev/shirudo/issues), after you
reproduce it on `main`.
[Report a bug](https://docs.shirudo.dev/operate/troubleshoot/bug-report.html)
lists what to attach: the version, `shirudo status --json --show-full`,
the pre-flight checks of `shirudo init --check-only`, the report of the
command that failed, and the journal and kernel messages of the boot.

A suspected vulnerability, such as a way to load BPF that no trusted
key signed, to detach enforcement or to make evidence verify for a
state the target is not in, goes to the maintainers privately, as
[SECURITY.md](SECURITY.md) describes. If a command refused with
`tampered`, keep the evidence and do not reboot the target before it
is safe, as
[Respond to a tampered target](https://docs.shirudo.dev/operate/troubleshoot/incident-tampered.html)
describes.

> [!WARNING]
>
> The files hold values that identify your hosts and your
> infrastructure, among them the host name, the machine and boot IDs,
> the TPM's endorsement key, the fingerprints of your signing keys,
> registry hosts and the OTLP endpoint. Replace each value with one
> placeholder, the same everywhere it appears, before you attach the
> files. Never attach
> `/etc/shirudo/shirudo.conf`, which carries `tpm.owner_auth`,
> `/etc/shirudo/bpm/environment` or `/etc/shirudo/map-export.env`,
> which carry registry and collector credentials, or the operator's key
> directory.

## License

shirudo is licensed under the [BSD-2-Clause License](LICENSE). BPF
programs are dual-licensed BSD/GPL. Each source file holds an SPDX
license identifier. The tree vendors a few source files from
third-party projects under different but compatible licenses; those
files retain their original SPDX identifier and copyright notices.
