<p align="center">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="Documentation/logos/shirudo-horizontal-for-dark-back.png">
  <img src="Documentation/logos/shirudo-horizontal-for-light-back.png" width="350" alt="shirudo">
</picture>
<br/>
<a href="https://shirudo.dev">website</a> ·
<a href="https://docs.shirudo.dev">docs</a> ·
<a href="https://shirudo.zulipchat.com">chat</a>
</p>

shirudo is a BPF-based security platform for Linux. Operators ship
signed micropatches, called [upatches](https://docs.shirudo.dev/upatches/learn/concepts.html),
and verify a target node's measured upatch state where they got deployed
with TPM-signed evidence.

upatches contain BPF programs which are deployed on the target nodes,
but they are not limited to just BPF. For example, they can contain
kernel Livepatches or various userspace runtime patching code as well.
After boot-time initialization of shirudo, the latter locks down the
target node for integrity, enforces signed BPF, and protects its
deployed upatch assets.

shirudo (Japanese シールド, pronounced "shee-roo-doh") means "shield".

upatches have various use cases:

- Blocking or replacing a vulnerable path inside the Linux kernel, or\
  userspace runtime (e.g. C/C++, Go, Java, and other application code)
- Enforcing policies and building custom sandboxes for containers,\
  Kubernetes Pods, LLM agents, and other applications
- Locking down and hardening the Linux kernel
- Observing process executions, network activity, privilege changes, etc
- Delivering mitigations to embedded and edge devices with long update cycles

shirudo is suppported for x86-64, arm64, and riscv64. The operator and
target may use different architectures. See [architecture support](https://docs.shirudo.dev/contribute/arch-support.html).

[![The operator host builds, signs and pushes to an OCI registry. The target pulls, its kernel checks the signature and runs the loader, its TPM extends the register and signs evidence, which the operator verifies.](Documentation/images/start-how-it-works.svg)](https://docs.shirudo.dev/start/how-it-works.html)

The operator builds and signs upatches and pushes them to an OCI
registry. Each target node pulls them with one-shot commands without
a daemon or a listening socket. The target's kernel verifies each
Livepatch, or BPF loader against the sealed BPF keyring before the
loader runs. shirudo itself verifies userspace-only upatches.

Every change to the loaded upatches extends a per-boot TPM register,
and shirudo attest returns evidence that the operator can verify
offline. From the initrd on, shirudo's guards protect its runtime and
state from root on the target node. The latter never holds the
operator's signing key. [How it works](https://docs.shirudo.dev/start/how-it-works.html)
follows the figure step by step, and the
[threat model](https://docs.shirudo.dev/security/threat-model.html)
states how to manage attacker-related risks.

## Getting started

The [documentation](https://docs.shirudo.dev/) covers deployment,
operation, writing upatches and the security design.

As a quickstart [try shirudo in a local VM](https://docs.shirudo.dev/start/quickstart.html)
or try shirudo in a browser by open the [online getting-started lab](https://labs.isovalent.com/#/lab/shirudo-getting-started).

## Join the community

Ask questions in the
[#help channel](https://shirudo.zulipchat.com/#narrow/channel/659552-help)
of [shirudo's Zulip](https://shirudo.zulipchat.com), and discuss ideas
and design changes in
[#ideas-design](https://shirudo.zulipchat.com/#narrow/channel/659583-ideas-design).
Everyone who takes part follows the [Code of Conduct](CODE_OF_CONDUCT.md).

There are [rules](CONTRIBUTING.md) for contributing, plus a
[contribution guide](https://docs.shirudo.dev/contribute/code/contributing.html)
for writing, testing and submiting changes.


## Releases

[main](https://github.com/shirudo-dev/shirudo/commits/main/) is the
development branch. Development packages are available as run artifacts
from the [Build packages](https://github.com/shirudo-dev/shirudo/actions/workflows/packages.yml)
workflow. Release tags publish their packages on
[GitHub Releases](https://github.com/shirudo-dev/shirudo/releases).

For upgrades of shirudo and the kernel on a target, consult
[Upgrade shirudo and the kernel](https://docs.shirudo.dev/operate/maintain/upgrade.html).

### Software Bill of Materials

Every package comes with a Software Bill of Materials (SBOM) in
[SPDX](https://spdx.dev/) format.

## Project status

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

## License

shirudo is licensed under the [BSD-2-Clause License](LICENSE). BPF
programs are dual-licensed BSD/GPL. Each source file holds an SPDX
license identifier. The tree vendors a few source files from
third-party projects under different but compatible licenses; those
files retain their original SPDX identifier and copyright notices.
