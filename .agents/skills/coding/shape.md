# Shape the code

- Functions
- Interfaces
- Resources and errors
- Data and types
- Strings from outside
- State that changes under you
- Warnings, noise and dead code
- Hot paths
- Refactors

Code that reads well is code a mistake cannot hide in. These choices
keep it that way. The examples are Rust; the BPF C follows the same
rules with the C forms in [c.md](c.md).

## Functions

How long a function may be depends on how hard it is to follow: the
more it branches and nests, the shorter it has to be. A flat `match`
that does one small thing per arm may run long; a function that keeps
several things in flight may not.

Split a function when any of these holds:

- it runs past two screens, about 50 lines;
- it keeps more than 7 to 10 locals alive at once, more than a reader
  can track;
- its body nests more than three levels deep;
- a block in it needs a comment to say what it does, or comments mark
  where one phase ends and the next begins.

Cut it where the work already divides:

- By phase: read and parse, check, then act, each a function the top
  level calls in turn, so that the top level reads as the list of
  steps.
- A loop body that does more than a few lines becomes a function on one
  item, and the loop stays where it was.
- Each arm of a `match` that does more than a line or two becomes a
  handler of its own.
- Around a resource, the owner holds it and an inner function does the
  work, as "Resources and errors" shows.

A good cut leaves each helper a name that says its job and a handful of
parameters. A helper that needs six or more, or that takes most of its
caller's locals, cuts in the wrong place: put the state the steps share
in a struct they take, or cut elsewhere. A helper with one caller is
fine and often right; keep it private to its module. Do not split a
flat `match` or a table only to make it shorter, and do not spread one
step over two functions.

A split is a refactor: one function per commit, a message that says
behavior does not change and how to read the diff (`git show
--color-moved`). A Kani harness names the function it proves, and a
CBMC harness bounds a loop by its function's name (`--unwindset
<function>.<n>:<bound>` in `proofs.list`), so the harnesses that reach
the code follow in the same commit, and the proofs that reach it run
again. Split the functions a change writes or touches; a long function
the change leaves alone is split in a series of its own, not along the
way, and not while a C commit of main that changes it waits to be
ported (the `port-from-main` skill).

## Interfaces

- When callers keep getting an interface wrong, change the interface,
  not each caller. Return what every caller needs, such as the rest of
  the input rather than a length, or the object found under the lock
  rather than a yes and a second lookup. Prefer one entry point to two
  that each have their own problem cases.
- Put a check where it cannot be skipped: in the constructor, in the
  one accessor of a raw field, in the single decoder. A type whose
  constructor checked its input, a `Name` that can only hold a valid
  name, carries the check to every user; a `&[u8]` passed on carries
  nothing, and each user checks again or forgets to.
- Make a special case impossible rather than handled. A counter that
  cannot wrap is a `u64`; an empty slice beats an `Option` of one; a
  state machine is an `enum` whose variants hold only what that state
  has, not a struct of fields some states leave unset.
- A name means one thing and states an odd contract, even when that
  makes it long. When a field's meaning changes, rename it, or give it a
  new type, so that every stale user fails to compile, and delete a
  function whose tempting name invites misuse.

## Resources and errors

- What is acquired is held by an owner that releases it in `Drop`: a
  descriptor in an `OwnedFd` or a `File`, a lock in its guard, an object
  of a C library in its wrapper ([unsafe.md](unsafe.md)). The function
  then returns early with `?` on every failure, and nothing is left
  behind:

  ```rust
  fn record_load(path: &[u8]) -> Result<Record, c_int> {
      let fd = seal::open_read(path)?;
      record_read(fd.as_fd())
  }
  ```

  A `close()` on a return path is the C ladder again, and leaks on the
  path that forgets it. Where the close itself can fail and the caller
  must hear of it, after a write, close through one helper that takes
  the `OwnedFd` and returns the error, rather than a copy of the check
  at each site.
- A function makes all of its changes or none. A helper that builds
  several owned values builds them into locals and returns them
  together; on `?` the locals drop and nothing escapes half made.
  Ownership passes by moving the value, not by a copy and a flag.
- Order a function so that everything that can fail comes before
  anything that cannot be undone. Compute into a local, check it, then
  publish it to shared state, and write an output once.
- A failure is a `Result` whose error is a negative errno of
  `rust/src/errno.rs`, and what a function finds goes in the `Ok`, not
  through a `&mut` beside a `c_int` status. An `std::io::Error` becomes
  an errno through `io::errno_of()`, not a `match` of its own. A
  `Result<_, ()>` loses why it failed; give it the errno.
- One errno for each distinct failure, the one that means it: `ENOTTY`
  for an unknown request, `EAGAIN` for a busy resource, `ENOMEM` only
  for memory.

## Data and types

- The simplest representation that fits: a `u64`, not two `u32`; a
  `bool`, not a bitmap, for two flags; a lookup table, not a `match`, to
  classify bytes; an `enum` and a `match` over it, not an integer kind
  and a chain of `if`s, so that the compiler finds the arm a new variant
  lacks.
- Let the compiler see the real types: a newtype for a value that must
  not mix with another of the same integer type, an `enum` instead of a
  cast between integers, `from_le_bytes()` and its kin instead of a
  cast of a byte pointer, and one named helper for a cast that cannot be
  avoided.
- Keep a length in the type it arrives in, and narrow it only with
  `try_from()`, whose error refuses the input. An `as` is for a value
  that fits by construction, a `u8` into a `u32`; a length cast `as u32`
  next to a bound checked thirty lines up is a truncation the next
  change makes real. Compare bytes as `u8`; never rely on `c_char`
  being signed, which it is not on arm64 and riscv64.
- Compute in the data's own unit and convert only at the edges. A range
  of outside bytes is taken with `get()`, `split_at_checked()`,
  `checked_add()` and their kin, which cannot wrap or panic, and accepts
  an end exactly at the limit:

  ```rust
  let end = off.checked_add(len).ok_or(-EINVAL)?;
  let field = data.get(off..end).ok_or(-EINVAL)?;
  ```

  A fixed-width read of a format goes through one checked reader that
  takes the slice and the offset, not `data[off..off + 4]` at each site.
  A limit gets a name, not a literal whose digits a reader counts.
- A loop ends by construction: an iterator over what is there, a chain
  it walks must strictly advance, and a limit is clamped once before it
  starts.
- A constant table is a `const` or a `static`, not a local array built
  on each call. A return value beats an output parameter wherever one
  value comes back.

## Strings from outside

Bytes from outside come with a length: a registry's or a collector's
reply, a token server's answer, a package and its members, an index or
a tree publication, a `.upatch` file and its sections, the settings
and labels of a config image, evidence, the eventlog and the other
sealed logs, a TPM, netlink or ioctl reply, an xattr value, `/proc`
and sysfs text, the kernel's config. A NUL among them ends a C string
short of the bytes that were read, hashed or signed, so that two
readers take one input differently: `status` listed the eventlog up to
a NUL where the replay refused the whole log, and the registry client
took a token from the first bytes of an answer that was no text.

- Bytes stay `&[u8]`, or a `Vec<u8>` that owns them, from the read to
  the last use. `io::read()` and `read_whole()` return owned bytes;
  search them as bytes:

  ```rust
  let body = io::read(path, max)?;
  let found = body.split(|&b| b == b'\n').any(|line| line == needle);
  ```

- A C string is made only at the call into C that needs one:
  `CString::new()` refuses an embedded NUL and adds the terminator. A
  `&CStr` from outside is taken with `CStr::from_bytes_until_nul()` or
  `from_bytes_with_nul()`, never by trusting a terminator.
- Text is `&str` only after `str::from_utf8()` accepted it, and the
  error refuses the input or the lossy JSON writers write it; never
  `from_utf8_unchecked()` on what came from outside.
- A fixed-size field of a format is a string only once its parser found
  a NUL inside it, `field.iter().position(|&b| b == 0)`, as
  `parse_header()` in `rust/src/util/upatch.rs` does before anything
  reads the name. Two such fields are compared whole, `==` over the
  arrays, as the signed name is with the header's.
- A fixed `[u8; N]` buffer filled by `strscpy()` is C's shape; inside
  the crate a name is a slice or an owned value. Where a fixed buffer
  stays, `strscpy()`'s `-E2BIG` refuses the input; `let _ = strscpy(..)`
  cuts it silently.
- A log of records is walked by the length of its lines, or refused
  whole for a NUL, and a last line without its newline is no record
  (`walk_lines()` of `rust/src/util/eventlog/mod.rs`).
- A name from outside is checked once, by the function that owns its
  rule (`upatch::name_valid()` and its kin), before it reaches a path, a
  digest or a strict JSON writer; until then it is printed through
  `sanitize()` or a lossy writer.
- A digest over several strings delimits or counts each: a tag with its
  NUL, then the fixed-size fields, then at most one field of any length,
  as the chain's upatch event hashes, or one canonical document, as a
  tree operation's digest does. Two strings set side by side hash like
  one string cut elsewhere.

## State that changes under you

- Read a value that can change under you once, into a local, and use
  only the local: a file's size, a map's value, an environment variable.
  In BPF that is `READ_ONCE()`; `volatile` is never the fix.
- Never measure and then fill, or test and then look up again, across a
  window in which the data can change. Size for the maximum once, or
  have the lookup return what it found. A check on a descriptor is not
  a check on the path it was opened by.
- Take the lock a whole operation needs, once, and hold its guard for
  the operation's scope. Do not release and retake it when the caller
  holds on to state, and re-read what may have changed after any guard
  was dropped.
- Process-wide state is a `OnceLock` or an atomic, never a `static mut`
  or an `UnsafeCell` behind `unsafe impl Sync` ([unsafe.md](unsafe.md)).

## Warnings, noise and dead code

- A warning about code a reader also finds hard to follow is fixed by
  making the code clear: return the match from inside the search loop
  rather than break and test the index afterwards. Never a cast, an
  `#[allow]`, a `let _ =` or a dummy value whose only job is to quiet a
  tool. Where no clearer shape exists, start the value at the one the
  code relies on.
- A function whose result must not be dropped is `#[must_use]`; a
  `Result` already is.
- Before adding an annotation or a check that warns, a `#[must_use]`, a
  lint, a Coccinelle rule or an analyzer, fix its existing users in the
  commits before it.
- Print nothing nobody will act on. A warning users cannot respond to
  teaches them that warnings are normal, and then they miss the real
  one.
- Delete rather than keep: a helper with no caller, a variant that is
  dangerous or unused, a debug check that never caught anything, an
  optimization nobody measured to pay off. Disallow what has no reason
  to be allowed; it can come back the day a user needs it.
- No option in place of a decision. A new option defaults off, and
  behavior users rely on, command output, JSON keys and exit statuses,
  is an interface: changing it breaks them.

## Hot paths

BPF programs and upatches run in the kernel's hot paths, where these
matter. The userspace commands rarely do.

- Keep the common path straight-line and cheap, and never make it
  slower for a rare case. Move the rare case into a function of its own,
  `noinline` in BPF C and `#[cold]` in Rust, keep a critical section
  minimal, and test before writing memory other CPUs read rather than
  writing it every time.
- Distrust an optimization until it is measured, and remove the ones
  that do not pay.

## Refactors

- Keep a refactor apart from a behavior change, each in a commit of its
  own, and say in the refactor's message that behavior does not change.
- To untangle code, first rewrite it to a clean base, then add each
  special case back as a helper of its own in the next commit.
- A mechanical change, a rename or a converted call, goes in a commit
  of its own.
- Moving C-shaped code to the rules of SKILL.md's "Rust" section is a
  refactor too: one module per commit, its callers moved to the safe
  form and the C-shaped form deleted in that commit.
- A move of modules follows "Moves" in [layout.md](layout.md).
