---
name: rust-backend-async
description: Use only for async Rust work in shirudo's backend crate under tools/backend/enroll-server. Covers Tokio task ownership, cancellation, command slots, subprocesses, scratch directories, and Hyper shutdown for the enrollment, tree, upatch, and SBOM services.
paths:
  - "tools/backend/enroll-server/**"
---

# Async Rust in the backend

Start in `tools/backend/enroll-server/src`. The shared listener is in
`server.rs`, the command runner and scratch directory handling are in
`command.rs`, and the publication and SBOM job callers are in
`upatch/publisher.rs` and `sbom/jobs.rs`.

## Cancellation and ownership

- At each `select!`, timeout, or spawned task, trace what happens on
  disconnect, timeout, and shutdown. A losing `select!` branch drops
  its future. Dropping a `JoinHandle` detaches the task, so give work
  that outlives the request an owner that can track its completion.
- Keep command admission with the runner. A slot admits one command
  at a time and must cover the work even if its caller stops waiting.
  Preserve the output caps and drain stdout and stderr together. Check
  who terminates and reaps the child on each exit path.
- For a publish or store operation, trace what has already reached the
  registry, ClickHouse, or the SBOM store at every cancellation point.
  Check what a retry observes and how it can finish a partial operation.
  A timed-out caller can leave a completed write behind.

## Blocking work and shutdown

- Keep blocking filesystem calls off Tokio workers, including the
  recursive removal when a `TempDir` drops. Use `tokio::fs` for ordinary
  file I/O and `spawn_blocking` for bounded synchronous work. A started
  blocking closure keeps running after the caller times out. Give it
  ownership of any scratch files or permits it still needs.
- Follow the shared accept loop when changing shutdown. Stop admission,
  signal active Hyper connections to drain, and wait within the drain
  deadline. Check separately what happens to subprocesses and blocking
  tasks after the deadline.

Read [Rust Async Internals](https://github.com/po4yka/rust-skills/blob/main/skills/rust-async-internals/SKILL.md)
for Tokio cancellation and blocking-work details. For connection draining,
see [Hyper's graceful shutdown guide](https://hyper.rs/guides/1/server/graceful-shutdown/).
