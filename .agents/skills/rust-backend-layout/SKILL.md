---
name: rust-backend-layout
description: Decides where code goes in shirudo's backend crate under tools/backend/servers. Covers the order of its areas and the layering test that holds it, what goes in runtime/, lib.rs as an index of targeted re-exports, private modules, the mod.rs form, when the crate would become a workspace, and when a trait or a move earns its place. Use when adding a module, a file or an import across areas of the backend crate, or when moving code in it; async work follows the rust-backend-async skill.
paths:
  - "tools/backend/servers/**"
---

# Backend crate layout

`tools/backend/servers` is one crate that builds four services: the
enrollment, tree, upatch and SBOM services. Its modules follow the
crates a later split would make, so that a reader finds a service's
code under one directory and the split moves directories without
untangling imports.

## The areas and their order

The top of `src/` holds one module per area, and an area imports only
the areas below it:

| Area | May import |
|---|---|
| `runtime` | no other area |
| `operator` | `runtime` |
| `tenant` | `operator`, `runtime` |
| `tree` | `tenant`, `operator`, `runtime` |
| `upatch` | `tree`, `tenant`, `operator`, `runtime` |
| `enroll` | `tenant`, `operator`, `runtime` |
| `sbom` | `operator`, `runtime` |

`tests/layering.rs` holds the same table in `ORDER` and fails, naming
the file, on a reference that breaks it and on a module in no area.
Change the test and this table in the same commit.

The order is who depends on whom. Every operator call passes the gate
in `operator`, so each service that takes one sits above it. The tenant
records, machines, AWS accounts and tenant tokens, are what the tree
service registers and enrollment reads, so `tenant` sits below both.
The upatch service publishes the trees that the tree service keeps, so
`upatch` sits above `tree`.

When new code needs an area above its own, either the code or what it
needs is in the wrong area. Move the shared piece down, to the lowest
area that all its users sit above, as the tenant records sit in
`tenant/` below the two services that use them. Do not add a callback,
trait or hook that lets a lower area call a higher one: the tree
service clears its cached answers on a tenant change because the tenant
routes run in its own `Service`, and a hook between two services would
hide that a retired token stops getting answers.

A test counts too. An assertion in `tenant` about a value of `enroll`
goes in `enroll`, beside the value.

## Shared code

Code that more than one area needs and none owns goes in
`src/runtime/`: the server and its per-source limit, the ClickHouse
client, the command runner, a program's options, the clock, and the
readers of hex, names, strict JSON and TPM names. Code that one area
alone uses stays in that area, however general it looks.

Do not add a module named after no area, such as `common`, `util` or
`helpers`. Its name says nothing about where a reader should look, it
collects code with no owner, and the layering test refuses it at the
top of `src/`.

## lib.rs and visibility

`lib.rs` is an index: its `mod` lines and a `pub use` of each item the
programs under `src/bin/`, the tests and the fuzz targets name. It
re-exports the public modules of `runtime` so that those callers write
`backend_servers::hex`, not the path inside the crate.

A module is private unless code outside it uses it. Each area's
`mod.rs` re-exports, item by item, what the rest of the crate takes
from it, so the list shows what the area gives the others. An item has
one public path: no glob re-export and no `as` alias, so that a search
for its name finds every use.

## Files

A module with submodules is a directory with a `mod.rs`, as `operator/`,
`tree/` and `runtime/` are. Split a file when a part of it has another
owner or changes for another reason, never because of its length: a
long file whose parts change together, such as `upatch/service.rs`,
stays one file.

## Modules before crates

The areas are modules of one crate, not crates of a workspace. One
crate builds and tests with one cargo command, one lock file and
`.github/scripts/check-backend-servers.sh`, and the layering test holds
the order that separate crates would. Make it a workspace once the
service boundaries stop moving and a module cannot meet a need: a
service built or released on its own, a dependency that one service
needs and the others must not link, or build times. Each area then
becomes a crate with its own `Cargo.toml`, and `crate::<area>` becomes
that crate's name.

## Traits and moves

Add no trait for a type with one implementation. The command runner and
the stores are concrete types, and a test stands in at their edge,
ClickHouse's HTTP interface or `test/stub-shirudo.sh`, not with a mock
of the type. A trait has a reason where the tree holds two
implementations, as `Ec2` has `SdkEc2` and the tests' stand-in.

A module that keeps much behind a small interface moves whole. The
operator gate, with its token checks, key sets and membership read, is
the one module `operator/`; splitting it by file to fit another layout
would spread one decision across areas.
