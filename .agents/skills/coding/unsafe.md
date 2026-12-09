# Unsafe code and the C it calls

- Where `unsafe` belongs
- A foreign function and its wrapper
- What C owns
- Global state
- Zeroed values
- Callbacks and unwinding
- Check

Safe Rust is the crate's promise that a caller cannot break memory
safety whatever it passes. Every `unsafe` block and every `unsafe fn` is
a place where the code, not the compiler, keeps that promise. Keep
those places few, small and at the edge with C, and make each one
checkable by reading it alone.

## Where `unsafe` belongs

- An `unsafe fn` is for the edge with C: a function whose caller must
  make something true that the types cannot say, which its `# Safety`
  states. A function only Rust calls, with Rust types, is safe. A
  `pub(crate) unsafe fn` that takes `*const u8` and a length from Rust
  callers is a slice written the long way: take `&[u8]`, and drop the
  `unsafe`.
- A safe function never dereferences a raw pointer it was given, however
  its callers use it today. If the pointer must come in, the function is
  `unsafe` and says what the pointer must point at.
- An `unsafe` block covers the one operation that needs it. A block
  around twenty `printf()` calls, or around the safe code between two
  calls, hides which line the `// SAFETY:` comment is about. Split it,
  or give the operation a safe wrapper and drop the block.
- When a safe form exists beside an unsafe one, the callers move to the
  safe form and the unsafe one goes in the same series: `obj_get()` of
  `rust/src/util/bpf_sys.rs` beside `bpf_obj_get()`, `sha256()` beside
  `sha256_init()`, `sha256_update()` and `sha256_final()`.

## A foreign function and its wrapper

- A function of `rust/src/sys/` that the crate calls in more than one
  place gets one safe wrapper beside its declaration, and every caller
  calls that. The wrapper takes Rust types, checks what C would take on
  trust (a length that fits, a string without NUL), and returns a
  `Result` whose error is a negative errno.
- What C hands back becomes a Rust view once, at the wrapper, through
  `rust/src/ffi.rs`: `c_str()`, `slice()`, `bytes_mut()`. Code past the
  wrapper never sees the pointer.
- A C string is made for the call and nowhere else: `CString::new()` of
  the bytes, which refuses an embedded NUL, or a `&CStr` the caller
  already has. Text inside the crate stays `&[u8]` or `&str`.

## What C owns

- An object a C library allocates belongs to a Rust type whose `Drop`
  frees it exactly once, as `MemBio` of `rust/src/util/crypto_openssl.rs`
  frees its BIO; where the `openssl` crate has the type, `X509` in `Cert`,
  use the crate's. The type's constructor is the only place that holds
  the raw pointer before the type does, and it returns
  `Result<Self, c_int>`, so that a failed constructor leaves nothing to
  free and no value of the type is empty. A type that may hold nothing,
  as `Cert::new()` makes it, is a C pointer that may be NULL: every
  method checks again what the constructor could have settled once.
- A descriptor is an `OwnedFd` or a `File`, and a borrowed one a
  `BorrowedFd`. A struct field `fd: c_int` that the code closes by hand,
  or a parameter `fd: c_int` a safe function trusts, is a descriptor
  without an owner: a path that forgets the close leaks it, and a path
  that closes it twice closes someone else's.
- Ownership passes by moving the owner. A value handed to C that C will
  free is released from its owner with `into_raw()` or `into_raw_fd()`
  at the call, and the `// SAFETY:` comment says who frees it now.

## Global state

- No `static mut`, and no `UnsafeCell` in a `static` with an
  `unsafe impl Sync` beside it, which is a `static mut` that clippy does
  not see. `util/image_config.rs` keeps the effective config that way,
  and its safe `set()` and `clear()` change it: nothing but a comment
  stops two threads from racing them.
- A value set once is a `OnceLock`. A counter or a flag is an atomic. A
  value set and reset as the command runs is passed down to who needs it,
  in a struct the command owns.

## Zeroed values

- `mem::zeroed()` and `MaybeUninit::zeroed().assume_init()` are for a
  `#[repr(C)]` type whose C definition takes all zeros as a valid
  value, at the call that hands it to C.
- Never a safe generic over them. `fn zeroed<T>() -> T` in
  `util/dm_verity.rs` compiles for a type with a reference or an enum
  in it, for which zero bytes are undefined behavior, and nothing in its
  signature says so. A Rust type has a constructor, `Default`, or an
  `empty()` as `DmVerity` does.

## Callbacks and unwinding

- A function C calls is `extern "C"`, or `extern "C-unwind"` where a Lua
  error may unwind through it, and its parameters are the raw types C
  passes. It turns them into Rust views first, calls a safe function, and
  turns the `Result` into the status C expects last. The bare `c_int`
  status stays only here.
- A panic aborts (`rust/src/panic.rs`), so a callback never relies on
  unwinding to clean up. A Rust frame a Lua error may unwind through
  holds nothing that must be dropped.

## Check

- Every `unsafe` block has a `// SAFETY:` comment that names the part of
  the callee's contract that makes it sound; clippy's
  `undocumented_unsafe_blocks` fails a block without one, but only a
  reader checks that the comment is true.
- `make -C testing miri` runs the suites in `MIRI_SUITES` under Miri,
  which finds undefined behavior in Rust that calls no C. A new suite of
  pure Rust joins that list. `make -C testing valgrind` runs memcheck
  over the unit tests and fuzz corpora for code that does call C.
