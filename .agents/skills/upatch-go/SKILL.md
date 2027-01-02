---
name: upatch-go
description: Writes and builds Go BPF upatches and changes shirudo's Go library under bpf/go/. Use with the upatch skill when working on a .bpf.go upatch, a fixture of testing/fixtures/go/ or the library and its C shim.
paths:
  - "**/*.bpf.go"
  - "bpf/go/**"
---

# Go upatches

Follow the upatch skill for attach kinds, fmod_ret rules, target
kernels, cost, signing and loading; this skill covers what differs for
Go. `Documentation/upatches/write/go-upatches.rst` is the reference, and
the package comment of `bpf/go/doc.go` sums it up. The support is
experimental.

## Write the program

Write one file, `<name>.bpf.go`, of package `main`, that imports
`unsafe` and `github.com/shirudo-dev/shirudo/bpf/go` (package `bpf`)
and ends with `func main() {}`, whose body is empty or keeps a decoder
manifest as below. Declare no license: the
library's shim, `bpf/go/shim/shim.c`, gives every object `Dual BSD/GPL`.
Tag the file `// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause`.
Give package variables constant initial values and write no `init()`: a
BPF object has no code that runs before its programs, and the build
refuses start-up code that calls the library or uses a variable a
program uses.

- A program is `//go:section <section>` and `//export <c_name>` on a
  `func(ctx unsafe.Pointer) int32`, `int64` for a hook whose kernel
  function returns `long`. `//export` gives the name shirudo looks for:
  `shirudo_serialize__<map>`, `shirudo_test__<id>`. TinyGo drops a
  function with a section and no `//export`, and a map or setting no
  program uses, without a message.
- Read the arguments of tp_btf, fentry, fexit, fmod_ret and lsm programs
  with `bpf.Arg(ctx, n)` and `bpf.ArgPointer(ctx, n)`, `n` a constant.
  The lsm and fmod_ret result so far is the slot after the last
  argument. A kprobe or uprobe program reads `(*bpf.PtRegsX86)(ctx)`,
  which is undefined in a build for an arm64 or riscv64 `vmlinux.h`.
- Read a kernel struct field through a function without a body named
  `//export core_read.<struct>.<member>`, or `core_load.` for a pointer
  the verifier knows the type of, whose result a kfunc or
  `bpf.SkStorageGet` takes. Give the result the size of the field.
  Follow the C version: a direct dereference is `core_load.`, a
  `BPF_CORE_READ()` is `core_read.`.
- A map is a package variable with `//go:section .maps` and
  `//go:linkname <var> <c_name>`, of a struct with libbpf's
  pointer-to-array fields: `type_ *[bpf.MapTypeHash]int32`,
  `max_entries *[N]int32`, `map_flags`, `key *K`, `value *V`, and
  `map_extra *[bpf.ArenaMapExtra]byte` for an arena. Without the
  linkname the map is `main.<var>`, which shirudo does not pin. A map
  of maps ends with `values [0]*<struct of the inner map>`.
- A decoder manifest is a `.rodata` variable set to
  `bpf.LuaDecoder(...)`. No program reads it, so keep it with
  `func main() { volatile.LoadUint32(&<var>.Magic) }`. Check the built
  upatch with `shirudo upatch info`: a dropped manifest gives no message.
- A setting is a `.rodata` package variable with a linkname, read with
  `runtime/volatile`; a plain read folds into the code and ignores a
  value written into the object. The build refuses an assignment to
  one. A Beefile sets it with a `[[upatches.rodata]]` entry under the
  `.bpf.go` source, which `bpm build --experimental-go` compiles.
- Use `bpf.FetchAdd*`, `bpf.LoadAcquire*` and `bpf.StoreRelease*`, not
  `sync/atomic`, whose loads and stores llc refuses and whose `Add`
  returns the new value. The `bpf-concurrency` skill says where code
  needs each; its Coccinelle rules read the C shim and not the Go, so
  review the Go by hand.
- Keep records in an arena: `shirudo_test__<id>` allocates pages with
  `bpf.ArenaAllocPages`, publishes the address in a package variable
  with `bpf.StoreReleaseUint64`, and hooks read it with
  `bpf.LoadAcquireUint64` and reach the memory through `bpf.NewArena`
  and the `Arena` methods, which check range and alignment and bind the
  program to the arena map. `testing/fixtures/go/arena-records.bpf.go`
  is the template: two tables switched as
  `upatches/kernel-obs/obs_table.h` switches them, emptied with
  `Arena.SwapUint64`, each record published with
  `Arena.StoreReleaseUint64` and read with `Arena.LoadAcquireUint64`,
  and a serializer over `bpf.SerialChunk`.

## Stay inside the subset

The build refuses an object with an undefined symbol and names the
function: `runtime.alloc` for a heap allocation, `__bpf_trap` for a
bounds, nil or division check the optimizer kept, `__multi3` and its
kin for 128-bit arithmetic. Then:

- Keep a local variable whose address the program takes at 256 bytes
  or less; TinyGo puts a larger one on the heap. Run the build's TinyGo
  with `-print-allocs=.` to find the line.
- Test an index, pointer or divisor before the access, and a pointer
  parameter of a function kept out of line against nil.
- Test what `bpf.MapLookupElem` returns against nil before the access.
  The build does not see a missing test, because TinyGo adds no check
  for a pointer that comes from an `unsafe.Pointer`. The verifier
  refuses the program at load.
- No goroutines, channels, `defer` or floating point, which stop TinyGo
  or llc, and no Go maps, string concatenation or `append` the compiler
  cannot size, which allocate on the heap.
- A Go function the optimizer leaves out of line becomes a BPF-to-BPF
  call; with six arguments, a struct of four fields or two or three
  results it loads on the 7.4 kernel.
- `bpf_loop` has no wrapper: TinyGo refuses an `//export` function as a
  func value ("cannot use an exported function as value"). Use
  `bpf.IterNum`, and call `Destroy` on every path after `New`.

## Build and check

```sh
shirudo build --experimental-go <name>.bpf.go --keys-dir <keys> -o <name>.upatch
gofmt -l <files>
```

The helper runs the TinyGo, Go and `bpf-go-build` that its build named
(`SHIRUDO_TINYGO_PATH`, `SHIRUDO_GO_PATH`, `SHIRUDO_BPF_GO_BUILD_PATH`)
and refuses another TinyGo release than `SHIRUDO_TINYGO_VERSION`. It
takes the library from `bpf/go` of the checkout that holds the source
or the current directory, else from `$(sharedir)/shirudo/bpf/go`.
`go vet` on a program stops at the library's functions without a body
("missing function body") and at `runtime/volatile`, which only TinyGo
has, so gofmt is the check that applies.

t3024 runs a TinyGo stub. After a change to a fixture, to `bpf/go/` or
to `vendor/bpf-rs/bpf-go/`, run the fixtures through a real TinyGo, as
the `Go upatches` job of CI does:

```sh
make -f Makefile.shirudo bpf-rs-driver
TINYGO=<tinygo> KERNEL_DIR=<dir> OBJECTS_DIR=<objects> testing/fixtures/go/run.sh
make -C testing vm-test-upatch TEST_FILTER='^t3132-' TEST_VM_GO_OBJECTS=<objects>
```

The last command runs the tests of the C upatches against signed Go
versions on a target; `<objects>` is an absolute path of a directory
that exists. `run.sh` builds each fixture of `testing/fixtures/go/` and
each `.bpf.go` of `upatches/` twice, compares the two objects, checks
that a fixture holds the programs, maps and settings the script lists
for it and an example exactly those of the `.bpf.c` beside it, and loads
them in a guest of the kernel whose `bzImage` is in `<dir>`,
`artifacts/bpf-next-kernel-debs` for the bpf-next kernel. A new fixture
gets its names in `names()` of the script.

## Change the library

- A helper, kfunc, atomic or arena access goes through the shim: the Go
  side declares a function without a body with `//export
  __shirudo_go_<name>`, and `shim.c` defines `__shirudo_go_<name>` as a
  global `__attribute__((always_inline))` function, which the build
  inlines and drops. Never declare a helper by its kernel name in Go.
- Declare a kfunc in `shim.c` with `__ksym`: the build refuses every
  other undefined symbol.
- The shim follows the `coding` skill; Go files are `gofmt` clean. Every
  file is `GPL-2.0 OR BSD-2-Clause`, which `.github/scripts/check-spdx.sh`
  checks for `bpf/go/` and every `*.bpf.go`.
- Exercise a new function in a fixture of `testing/fixtures/go/` and
  run `testing/fixtures/go/run.sh` with `KERNEL_DIR`: a function no
  program calls leaves no code for the verifier to check.
- Update `go-upatches.rst`, the package comment and this skill with the
  change.

## Move the TinyGo pin

Dependabot does not see TinyGo, so the pin moves by hand.

1. Download the release archive from
   https://github.com/tinygo-org/tinygo/releases and compare its SHA-256
   digest with the one the release page gives for it. Set
   `TINYGO_SHA256` in `.github/scripts/go-upatches.sh` to the digest of
   the amd64 archive.
2. Set `SHIRUDO_TINYGO_VERSION` in `Makefile.version`, and change every
   other place that names the old release or the LLVM it bundles:

   ```sh
   git grep -n '<old release>\|LLVM <old major>\|llvm=' -- Documentation \
   	testing/fixtures/tinygo-stub vendor/bpf-rs/bpf-go
   ```

   `testing/fixtures/tinygo-stub/program.ll` and
   `vendor/bpf-rs/bpf-go/tests/fixtures/tinygo.ll` are lines of the
   pinned release's IR. Compare them with what the new release writes
   for the same program, and change them where a form changed.
3. Build the helper and the driver for the new TinyGo, then run `cargo
   test -p bpf-go` in `vendor/bpf-rs`, `testing/fixtures/go/run.sh` with
   `KERNEL_DIR`, and t3024 with a helper built for the stub, as
   `Documentation/contribute/testing/testing.rst` shows. A pass that
   meets a line of another form fails the build at that line.
4. Measure again what `Documentation/internals/go-bpf-contract.rst`
   states about the release: the instruction counts of the fixtures at
   both optimization levels and the build time.
