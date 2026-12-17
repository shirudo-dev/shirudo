---
name: pre-submit
description: Runs the checks CI runs on a series of shirudo commits before handing it over, and the proofs CI runs only once a series is on main. Covers each commit built on its own, checkpatch, sign-offs, Coccinelle, sparse, SPDX and the documentation check, both compilers, the sanitizer and fuzz runs, the proofs that read the code the series changed, and the VM families the change reaches. Use before saying a change is ready, after rebasing or reordering a series, and to reproduce a CI failure.
---

# Pre-submit checks

CI runs these on every pull request (`.github/workflows/`, with the
scripts in `.github/scripts/`). Run them on the series before handing it
over, and again on the commits a fixup or rebase rewrote. The
`testing` skill covers running the tests and reading their results.

When changing CI dependencies or references, check `.github/dependabot.yml`
and add any uncovered manifest directory for a supported ecosystem.
GitHub Actions dependency updates do not update container images named in
workflow `container:` fields or `docker run` commands. For every new
image reference, keep its readable tag and append `@sha256:<digest>`.
Use the image index digest for a multi-architecture image. Refresh workflow
digests manually from the registry.

## Where to run

- `build-commits.sh` restores the starting checkout after the builds
  finish or fail. Use a dedicated `git worktree` for that script, the
  Coccinelle loop below and builds with another compiler. Keep edits
  and VM bundle builds in their own checkouts.
- A worktree has no `artifacts/`, so its build reads the host's kernel
  BTF: set `BPF_VMLINUX_BTF=<checkout>/artifacts/bpf-next-kernel-debs/vmlinux.btf`
  when the host kernel lacks the signed-loader ABI.
- Objects of another `CC` or `SANITIZE` stay behind and break the link:
  `make clean` or `make -B` when switching.
- Every compiler check takes clang 23. CI's
  `.github/scripts/install-clang.sh` makes `/usr/bin/clang` that one;
  where the host's is older, pass `CC=clang-23` and build
  `shirudo-build` with `SHIRUDO_CLANG_PATH=/usr/bin/clang-23`.

## Each commit of the series

Start in a detached worktree at the series head. Fetch the target branch.
For a pull request, set `base_ref` to the commit printed by
`gh pr view <number> --json baseRefOid --jq .baseRefOid`. For a local
series, use its target branch, as shown for `origin/main` below.

```sh
base_ref=origin/main
base=$(git rev-parse --verify "$base_ref^{commit}")
head=$(git rev-parse --verify HEAD)
range="${base:?}..${head:?}"
.github/scripts/build-commits.sh "${range:?}"
.github/scripts/check-style.sh "${range:?}"
.github/scripts/check-dco.sh "${range:?}"
(
	trap 'git checkout -q --detach "${head:?}" || exit' EXIT
	trap 'exit 1' HUP INT TERM
	commits=$(git rev-list --reverse "${range:?}") || exit
	while IFS= read -r c && [ -n "$c" ]; do
		git checkout -q --detach "$c" || exit
		make coccinelle || exit
	done <<-EOF
	$commits
	EOF
)
```

The Coccinelle loop restores the series head when it finishes, fails or
receives an interrupt. Check its exit status before going on.

`check-style.sh` runs the kernel's checkpatch.pl in strict mode over the
C each commit touches and over its message, with the userspace
exceptions the script lists, and refuses the netdev block-comment
opener. `check-dco.sh` wants a one-line subject, a body beyond the tags
and the author's sign-off from a real address; a noreply address or a
`[bot]` is refused as author, signer or co-developer, and so is a name
that is not a given name and a surname, capitalized. See the `commits`
skill for the expected sign-off diagnostics.

## The head of the series

Run these checks at the pinned series head. In a fresh shell, set `base`
and `head` again. The changed-file checks use the diff from their merge
base to the head. To reproduce a pull request CI failure, use the base
and checkout commit from that run. CI normally checks a merge commit.

```sh
changes="${base:?}...${head:?}"
.github/scripts/check-sparse.sh
.github/scripts/check-spdx.sh
.github/scripts/check-unused.sh
git diff --name-only --diff-filter=d "${changes:?}" -- '*.sh' |
	xargs -r shellcheck -S error    # Lint's ShellCheck; also any extensionless script changed

scan-build-23 --status-bugs --exclude vendor make ANALYZE=1  # from a clean tree
make -C Documentation check         # DOCS_CONTAINER=0 without podman or docker
make -B && make -B shirudo-build && make -B quote-check &&
	make -B -f Makefile.shirudo test-helpers
make -B CC=clang && make -B CC=clang shirudo-build &&
	make -B CC=clang quote-check &&
	make -B -f Makefile.shirudo CC=clang test-helpers
make tests VM=0 BACKEND=0 SANITIZE=address,undefined # CC=gcc and CC=clang,
                                                     # one worktree each
make tests VM=0 BACKEND=0 SANITIZE=thread CC=clang   # and TSan in a third
sh .github/scripts/msan-deps.sh &&                   # MSan, a worktree of
	sh .github/scripts/msan-tests.sh 60          # its own
make -C testing fuzz FUZZ_SECONDS=60
make proofs-cbmc CHANGED="${changes:?}"              # affected CBMC proofs
make proofs-lean4
make -C testing backend                              # after a change to
                                                     # tools/backend
make -C tools/xtop tests                             # after one to tools/xtop;
                                                     # not in make tests
```

Run `make -C testing functional/<family>` for each family the change
touches.

A warning fails every build. Fix it rather than silence it; `WERROR=0`
is only for a compiler newer than the tree while its new warnings get
fixed. `check-sparse.sh` refuses a little- or big-endian field read or
written without `le32_to_cpu()`, `cpu_to_le32()` or their kin, and
`check-spdx.sh` the wrong license tag for a file's kind,
`check-unused.sh` an extern function whose last caller went, and
scan-build what clang's static analyzer proves on some path: a NULL or
uninitialized value used, a leak, a use after free, a store never read.

CI runs the proofs only every night on main, in the `Proofs` workflow,
so this run is the only one a series gets before it lands, and the only
one at all of a proof `testing/proofs/cbmc/ci-skip.list` names, which CI
leaves out. `CHANGED` takes what `git diff` takes and runs the CBMC
proofs whose harness reads a file changed there, all of them after a
change to `proof.h`, `run.sh` or `proofs.list`. A proof that fails, or that passes
and no longer states what the changed code does, is brought back in
step in the series, with its row in
`Documentation/contribute/testing/proof-coverage.rst`; so is a Lean 4
model that the page links to the changed C by review, which no run
checks: read it against the change (`git grep -n '<function>()'
testing/proofs/lean4` finds it). A proof out of step with the code
is a security bug, as the `security-audit` skill has it; the `proofs`
skill says how to fix one.

The clang and TSan legs of the `Sanitizers` workflow also run only after
a push to main, and the `afl-fuzz` workflow only every night, so the
clang and TSan runs above are the only ones a series gets before it
lands.

## Fixing a commit of the series

Fold a fix into the commit it belongs to rather than adding one on top:

```sh
git commit --fixup=<commit>
GIT_SEQUENCE_EDITOR=: git rebase -q -i --autosquash <base>
```

Fold only a commit not on `origin/main` yet, after `git fetch origin`
(`git merge-base --is-ancestor <commit> origin/main` exits 1); one
already there gets the fix on top, with `Fixes:`. Then run the checks
again on the commits that changed. Messages follow the `commits` skill.
