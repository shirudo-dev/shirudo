# Lay out the crate

- Which way a dependency points
- A module and its root
- One place decides
- Where a helper lives
- Names
- Moves

Most of `rust/src/` kept the layout of the C it replaced: one module
for each old `util/<m>.c`, side by side in a flat `util/`, and a
command's module holding whatever its C file held. New code is laid
out by these rules. A module a change touches is brought to them when
the change needs it, in a commit of its own before the change.

## Which way a dependency points

The crate has three layers, and a `use` points down them only:

```
builtin/        the commands, one module each
   |
util/, text.rs  what more than one command needs
   |
sys/, ffi.rs    the C library, libcurl, LuaJIT, tpm2-tss, OpenSSL
```

- `util/` never names `crate::builtin`. When util code needs what a
  command has, the command's code is not the command's: move it into
  `util/` and let the command call it. `util/image_keys.rs` calls
  `builtin::keys::revoke_image()` and `revoke_check()`, and
  `util/attest/fuzz.rs` calls `builtin::attest::cmd_attest()`; those two
  edges are why `builtin/mod.rs` declares `keys` and `attest`
  `pub(crate)`, where every other command module is private.
- A fuzz entry point sits beside the code it drives: a command's in its
  module of `builtin/`, a parser's in its `util/<m>/fuzz.rs`.
- Nothing outside `shirudo_build/` names `crate::shirudo_build`. The
  operator's builder and signer ship only in `shirudo-build`, and AGENTS.md
  makes that an invariant; only the linker's `--gc-sections` keeps it out
  of the target binary, so the rule is the `use` lines. Code both halves
  need goes in `util/`, never the other way.
- One feature never reaches into another's internals. When two
  modules of `util/` each import the other, their shared part is a third
  module, or belongs to the one the other depends on.

## A module and its root

Code that belongs together lives in a directory with one root, and the
root says what the rest of the crate may use, as `util/bpm_oci/mod.rs`
does:

```rust
mod auth;
mod client;
mod http;
mod manifest;
mod refs;

pub(crate) use client::{Buffer, Client, manifest_layers};
pub(crate) use manifest::parse_manifest;
pub(crate) use refs::url;
```

- The submodules are private. The root re-exports by name the items
  callers outside it use, and the callers name them there:
  `bpm_oci::Client`, never `bpm_oci::client::Client`.
- Each item has one path. No `pub use ...::*` and no `as` that gives an
  item a second name; a re-export under another name means one of the
  two names is wrong, so rename the item.
- A module that callers use as a namespace for small functions stays
  `pub(crate) mod` where flattening it into its parent would put two
  functions under one name.
- Visibility is the narrowest the callers allow: private, then
  `pub(super)`, then `pub(crate)`. A bare `pub` is for what the `main()`
  objects, `helpers/` and the fuzz targets call; elsewhere it is
  `pub(crate)` written longer, and says nothing.
- Code that only tests call once an item went private is compiled only
  for the tests, `#[cfg(test)]`, or deleted.

## One place decides

A rule about input is applied in one place, which every path through
the code passes:

- An input several handlers read is read once, by the code that routes
  to them, and handed to each as a value. Four copies of reading the
  same two headers become one struct the router fills (the backend's
  `operator::Credentials` in PR 540).
- A format has one reader. A store, a record or a reply that parses its
  input by hand next to the shared parser is a copy; use the shared one
  and keep the checks that are the caller's own after it.
- Several entry points that open with the same steps in the same order,
  taking a lock, then a scratch directory, then writing an input file,
  share a private `prepare()` that keeps that order and those failures.
  Work that cannot fail moves before it.

## Where a helper lives

- A helper that knows a protocol, a file format or a command's output
  lives with the code that speaks it, not in a generic module that
  happens to be its first caller. A command runner keeps no knowledge
  of what the commands print; an HTTP client keeps no hash helper
  (`sha256_hex()` of `util/bpm_oci/http.rs` is a hash helper, and
  belongs in `util/hex.rs` with its kin).
- A module of `util/` with one user belongs to that user. `util/` is
  for what a second place needs; a command's private machinery moves
  into the command's directory, operator-only code into
  `shirudo_build/`.
- Machinery several commands drive is not a command's. The upatch load
  and unload engine sits in `builtin/upatch/`, and `bpm`, `keys` and
  `init` reach into it there; such an engine belongs in `util/` behind
  a root of its own.

## Names

- A file is named for its role, and siblings with the same role across
  features take the same name: `store.rs` for what reads and writes
  records, `proto.rs` for wire documents, `policy.rs` for the decision,
  `names.rs` for name rules.
- A module that does more than its name says gets renamed, and the
  pages and skills that name it follow in the same commit
  (`git grep -n '<old name>' Documentation .agents/skills`).
- A name made from the C file it replaced (`crypto_openssl`,
  `bpf_sys`) is renamed once no C commit waiting to be ported touches
  that file: the `port-from-main` skill maps a C file to its module by
  name, and a rename while ports are pending sends them to the wrong
  place.

## Moves

A move is a refactor, and its commit says so:

- Only paths, `use` lines and module comments change. Say that in the
  message, and name every text that does change, a log line or a reply.
- One feature per commit, with a table of old and new paths in the
  message when more than two files move.
- A new directory says in its commit why no existing one fits, as
  "Where a file goes" in SKILL.md requires.
- Say which tests ran and which could not, and why.
- `git show --color-moved` is how a reviewer reads the diff; say so
  when the move is large.
