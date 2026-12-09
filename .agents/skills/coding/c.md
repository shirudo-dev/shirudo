# The remaining C

- Where C remains
- Style and conventions
- The C forms of shape.md
- Coccinelle and sparse

## Where C remains

These rules apply to BPF C in `bpf/` and `upatches/`, C fixtures, and
the remaining C test and build helpers, including
`testing/helper/test-tpm-command.c` and `testing/unit/pin_grant.c`.
They do not apply to Rust or vendored sources. The command and package
builder are Rust; new shared userspace logic belongs there, not in a
new C file. Keep C headers, tests and callers in sync when an interface
changes, and release resources on every error path.

The kernel's coding style, `Documentation/contribute/code/coding-style.rst`,
sets the layout: tabs eight wide, 80 columns where it reads well and
never past 100, K&R braces.

## Style and conventions

- C is plain C, zero-initialised with `= {}`.
- Integers are `__u8` to `__u64` and `__s8` to `__s64`, from
  `vmlinux.h` in BPF; `__u64` prints with `%llu`. A library interface
  that takes another type keeps it, and BPF spells hook arguments as the
  kernel's prototypes do. `check-style.sh` refuses `uint32_t` and its
  kin.
- `ret` holds a return code and `err` an errno kept beside the value a
  function returns, and there are no `(void)` casts.
- Locals go in reverse-Christmas-tree order, longest line first, except
  where an initializer needs an earlier local.
- A C string from outside gets a length bound before `strlen()` or
  another call that searches for its terminator. Counted bytes stay
  counted until a checked conversion makes them a C string.
- Block comments open with `/*` and close with `*/` on lines of their
  own, every line between starting with ` *`; `//` is for SPDX alone.
- Every file a BPF object compiles is `GPL-2.0 OR BSD-2-Clause`, with
  `char _license[] SEC("license") = "Dual BSD/GPL";`.
- BPF code is CO-RE, built for `-mcpu=v4`; upatch code follows the
  `upatch` and `bpf-concurrency` skills.

## The C forms of shape.md

- Around a resource, a wrapper takes and releases and an inner function
  does the work with plain returns, instead of a ladder of `goto`
  labels:

  ```c
  int record_load(const char *path, struct record *out)
  {
  	int fd, ret;

  	fd = open(path, O_RDONLY | O_CLOEXEC);
  	if (fd < 0)
  		return -errno;
  	ret = record_read(fd, out);
  	close(fd);
  	return ret;
  }
  ```

- Free in the function that allocated. A helper makes all of its
  allocations or none, and hands over ownership by clearing the pointer
  it gave away. Make the cleanup accept what a failed constructor
  returns, so that freeing whatever came back is always right.
- A table indexed by its enum uses designated initializers,
  `[KIND_LOAD] = "load"`, not one that depends on the order of its
  lines; no negative enumerator as a sentinel.
- `const` on what a function only reads, a union instead of a cast, and
  a constant of the type it is compared with.
- Compare bytes as `unsigned char` or with `memcmp()`; never rely on
  `char` being signed. A range check subtracts from the limit:

  ```c
  if (off > size || len > size - off)
  	return -EINVAL;
  ```

- A constant table inside a function is `static const`, or the compiler
  copies it to the stack, which a BPF program has 512 bytes of.
- A function private to its file is `static`, which lets the compiler
  inline it.
- `strcmp()`, `strlen()` and `strchr()` read up to a terminator and take
  no length: what makes a call right is where its argument came from. A
  buffer `read()`, `recv()`, `readlink()` or `getxattr()` filled has no
  terminator until the code writes one, and a fixed-size field is a
  string only once `memchr(field, '\0', sizeof(field))` found a NUL in
  it.

## Coccinelle and sparse

- `testing/coccinelle/banned.cocci` reports C calls to functions shirudo
  does not use, including `rand()` and its kin, `strtok()`, temporary-file
  functions, `vfork()`, `alloca()`, `setjmp()` and `longjmp()`, obsolete
  time and signal functions, user and group database lookups, and
  `abort()` or `assert()` outside tests. Use `getrandom()` for secrets,
  reentrant (`_r`) forms for hidden state, and `nanosleep()` or
  `sigaction()` for obsolete interfaces. Test sources may use functions
  they exercise.
- Use `strscpy_literal()` to copy a string literal into a fixed array.
  It rejects a literal that does not fit at build time. The
  `literal_strscpy.cocci` rule reports a literal passed to `strscpy()`.
- Do not cast an unused parameter to `void`. The build disables
  `-Wunused-parameter`; remove unused variables, and check results marked
  `__must_check`.
- For multi-byte fields in C formats and protocols, use the `__le16`,
  `__le32`, `__le64`, `__be16`, `__be32`, and `__be64` types, and the
  kernel byte-order helpers in BPF code. `make sparse` checks maintained
  C sources and leaves vendored sources out.
- The `read_unterminated` and `file_as_string` Coccinelle rules catch C
  buffers used as strings before a terminator check. A fixed-size field,
  a pointer with a length and a digest still need review.
