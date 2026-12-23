---
name: port-from-main
description: Ports the commits main lands after rusting's base onto rusting, where the userspace is Rust. Covers finding the commits not yet carried, telling a cherry-pick from a port, mapping a C file to its Rust module, deciding whether a C change needs Rust at all, carrying its tests, pages and skill lines along, the commit message that records the main commit, and the order of ports and refactors. Use when asked to port, carry or catch up with main's changes on rusting, or to check whether rusting has a change main made.
---

# Port from main

rusting is main at a base commit, `git merge-base origin/main
origin/rusting`, with the userspace rewritten in Rust on top. main keeps
landing C, so the same change has to reach rusting a second time, by
hand. A change main has and rusting lacks is a difference in behavior
between the two trees, and the security fixes among them are the ones
that matter most: a refusal main added that rusting never got is a hole
in rusting only.

## Find what is not carried

A commit reaches rusting in one of two ways, and each leaves the main
commit's hash in the message:

- A **cherry-pick** (`git cherry-pick -x`) for a change that applies as
  it is: BPF, kernel patches, shell tests, pages, CI. Git adds
  `(cherry picked from commit <hash>)`.
- A **port** for a change to code that is Rust on rusting. Its body
  opens with `Ports main's <hash> (<main's subject>).`

A commit carried without either, and one that needs no Rust change
with no port to name it in, has a line of the same form in
`carried.list` beside this skill, which says where it went or why it
needs nothing. A commit that holds only such lines changes no file, and
GitHub's rebase merge drops it, so the lines go in that file instead.

List main's commits that none of these names:

```sh
base=$(git merge-base origin/main origin/rusting)
{ git log --format=%b $base..origin/rusting
  git show origin/rusting:.agents/skills/port-from-main/carried.list; } |
	sed -n -e 's/^(cherry picked from commit \([0-9a-f]\{40\}\))$/\1/p' \
	    -e "s/.*Ports main's \([0-9a-f]\{9,40\}\).*/\1/p" |
	cut -c1-9 | sort -u >carried
git rev-list --no-merges --reverse $base..origin/main |
	while read -r c; do
		grep -qx "$(echo "$c" | cut -c1-9)" carried ||
			git log -1 --format='%h %s' "$c"
	done
```

The list can still hold commits that were carried: a cherry-pick made
from a pull request's branch names that branch's hash, not main's. For
each commit the list shows, look for it on rusting before porting it:
`git log --oneline $base..origin/rusting --grep='<main's subject>' -F`,
then the words of its subject, then the code. Only a commit you found
no trace of is missing.

## Map C to Rust

| On main | On rusting |
|---|---|
| `builtin-<command>.c` | `rust/src/builtin/<command>.rs` or `rust/src/builtin/<command>/` |
| `util/<m>.c`, `util/<m>.h` | `rust/src/util/<m>.rs`, or `rust/src/util/<m>/` with `mod.rs` |
| `include/shirudo/string.h` and the string basics of `util/` | `rust/src/text.rs` |
| `util/log.c` | `rust/src/log.rs` |
| `tools/shirudo-build/*.c` | `rust/src/shirudo_build/` |
| `shirudo.c` | `shirudo.rs` and `rust/src/builtin/commands.rs` |
| `testing/unit/<m>.c` | `rust/src/util/<m>/tests.rs` (the `unit-tests` skill) |
| a fuzz target of `testing/fuzz/` | the module's `fuzz.rs` (the `fuzz-target` skill) |
| a CBMC harness of a C file that is gone | the module's `kani.rs`, or nothing where no Rust proof covers it yet (the `proofs` skill) |

A name that does not match is found by a function or a message the
change touches: `git grep -n '<message text>' rust/src`.

## Decide what the port is

Read the C commit for what it changes in behavior, not for its lines.

- **A change of behavior** is ported whole: a new refusal, a new
  check, a new error, a new message or a changed one, a new option, a
  new exit status or failure category, a new record or field. The Rust
  prints the same text and exits with the same status as main's binary,
  since the pages and the tests are shared.
- **A fix of a C hazard the Rust cannot have** needs no code: a
  `strscpy()` result now checked where the Rust takes a slice, a
  poisoned libc function, a `__must_check`, an `ARRAY_SIZE()`, a
  `(void)` cast, an analyzer's false path. Check that the Rust really
  cannot have it, then carry only the tests and pages the commit
  changes, in a commit whose body says `Ports main's <hash> (<main's
  subject>): no Rust change, because <why>.`
- **A fix whose hazard the Rust has in its own form** is ported in that
  form. A NUL refused among counted bytes is a NUL check on the slice
  where the Rust makes a C string or compares text; an unchecked length
  is a `try_from()`; a descriptor leaked on a path is an `OwnedFd`.
- **A refactor of C** is ported only when the Rust has the same
  duplication or shape the refactor removes. Otherwise name it in the
  body of the next port, `Ports main's <hash> (<main's subject>): no
  Rust change, because <why>.`, so that the list of the first section
  stops showing it.

Write the Rust in the shape the `coding` skill gives, not the C's: a
port is no reason to add a raw pointer, a `c_int` status or an
out-parameter. Make the C's calls in the C's order where the order is
observable, the system calls, the TPM commands, the register events,
the files written, and say so in the message.

## Carry the rest along

A port is one logical change, so its commit carries everything main's
commit changed with it:

- the shell tests and fixtures, cherry-picked as they are where they
  apply;
- the unit cases, rewritten as `#[test]` cases in the module's
  `tests.rs`;
- the pages of `Documentation/`, copied from main where they describe
  shared behavior, and adapted where a page names a C file or function;
- the lines of `.agents/skills/` that name what changed;
- a proof's harness or its row in `proof-coverage.rst` where the C
  commit changed one and a Rust proof covers the code.

## The commit

The `commits` skill gives the form. A port adds:

- The subject is main's subject, unchanged where it still describes
  the change, so that a search by subject finds it.
- The body opens with `Ports main's <hash> (<main's subject>).`, with
  the hash of the commit on main, never of a pull request's branch.
- What differs from main's commit, and why: a part not ported because
  the Rust cannot have the hazard, a form the Rust takes instead, a test
  the host cannot reach.
- What ran: the builds, `cargo fmt --check`, the four clippy modes of
  `.github/scripts/check-rust-lints.sh`, the unit tests with their
  count, and the families of shell tests; and what did not run and why.

One C commit is one port. A series of main whose commits only make
sense together may become one port that names every hash, one
`Ports main's` line each, and says why they go together.

## Order

- Port in main's order. A later commit often assumes an earlier one,
  and a port out of order writes code the next port has to rewrite.
- Port before you refactor. A structural change to a module, a move, a
  rename, a split of a long function or a change to its signatures
  (`layout.md` and `shape.md` of the `coding` skill), waits until no
  commit waiting in the list touches that module's C file. A refactor
  made first leaves the next port matching C that no longer looks like
  the Rust.
- A security fix goes first, out of order if it must, with the
  commits it needs before it.

## Check

- The command's output and exit status match main's binary for the
  cases the C commit's tests cover: run that family of shell tests on
  rusting (the `testing` skill).
- The `pre-submit` skill's checks pass on the series.
- After the series, the list of the first section no longer shows the
  commits it carried.
