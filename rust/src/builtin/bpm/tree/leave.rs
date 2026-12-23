// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! Leaving a tree. A node told to follow another tree than the one its
//! state names takes away what the old tree loaded, measures that it
//! left and drops the old tree's state, so that the sync after it joins
//! the new tree as a node without a state does. The leaving record
//! names the leave before the first of these steps, once a scan has
//! shown that the node can tell what the tree loaded, and goes after the
//! last, and a sync that finds it finishes that leave before anything
//! else, whatever the node is told to follow by then.

use core::ffi::{CStr, c_int};
use std::os::fd::AsFd;

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;

use super::super::cleanup;
use super::super::fetch::{artifact_cached, artifact_fetch, artifact_path};
use super::super::source::{Answer, TreeConfig};
use super::{
    Segment, Source, expected_check, hex_into, report_error, state_start, walk_back, walk_segment,
};
use crate::builtin::bpm::{
    Result, TREE_ARTIFACTS_DIR, TREE_VAR_DIR, error, path, status, strerr, warn,
};
use crate::errno::{E2BIG, EINVAL, EKEYREJECTED, ENOENT, ENOMEM, EPERM};
use crate::sys::libc::{O_DIRECTORY, O_RDONLY, errno, fsync, renameat, unlinkat};
use crate::text::{cstr, strscpy};
use crate::util::bpm_oci::MAX_PACKAGE_BYTES;
use crate::util::bpm_tree::{
    TreeArtifact, TreeLeaving, TreeLeft, TreePublication, TreeState, digest_bytes,
    publication_accepts, publication_expected,
};
use crate::util::bpm_tree_state::{
    event_replay, leaving_read, leaving_write, left_add, left_allows, left_read, left_write,
    pending_read, state_read, state_write,
};
use crate::util::chain::{self, memneq_explicit, sha256_parts};
use crate::util::crypto_openssl::sha256;
use crate::util::hex::sha256_digest_encode;
use crate::util::json::JsonEmit;
use crate::util::measured::MEASURED_MAX;
use crate::util::upatch::{self, FILE_MAX, Upatch};
use crate::util::{eventlog, hex, identity, io, seal, upatch_verify};

/// The name of the tree's directory, and what it is renamed to before
/// it is removed, in BPM_VAR_DIR.
const TREE_DIR_NAME: &CStr = c"upatch-tree";
const TREE_LEFT_DIR_NAME: &CStr = c"upatch-tree.left";
const TREE_LEAVING_NAME: &CStr = c"tree-leaving.json";

/// A upatch a leave takes away: the name it is loaded under, its payload
/// and its type.
struct Item {
    name: Vec<u8>,
    payload: [u8; upatch::PAYLOAD_HASH_LEN],
    ty: u32,
}

/// Whether blob is still what the cache fetched under the name `file`.
fn artifact_intact(file: &[u8], blob: &[u8]) -> bool {
    sha256(blob).is_ok_and(|digest| [&hex::encode(&digest)[..], b".upatch"].concat() == file)
}

/// Whether the upatch `item` names is the tree's to take away: loaded as
/// the tree loaded it, or archived as it without being loaded, which the
/// next boot would restore.
fn item_held(item: &Item) -> Result<bool> {
    if !upatch::name_valid(Some(&item.name)) {
        return Ok(false);
    }
    if upatch_verify::loaded_as(&item.name, item.ty, &item.payload)? {
        return Ok(true);
    }
    upatch_verify::archived_as(&item.name, &item.payload)
}

/// The upatch a tree loaded that `blob` is, if it is still loaded as the
/// tree loaded it, or still archived as it: its item, none when it is
/// neither, -errno when what its name holds cannot be read.
fn item_parse(blob: &[u8]) -> Result<Option<Item>> {
    if blob.len() > FILE_MAX {
        return Ok(None);
    }
    let Ok(u) = Upatch::from_bytes(blob) else {
        return Ok(None);
    };
    if u.is_unload() {
        return Ok(None);
    }
    let item = Item {
        name: u.name().to_vec(),
        payload: u.hdr.payload_sha256,
        ty: u.hdr.ty,
    };
    Ok(item_held(&item)?.then_some(item))
}

/// [`item_parse`] of the artifact the cache holds as `file`. The node
/// keeps no record of who loaded a upatch: what the tree fetched and what
/// is loaded under the same name with the same payload stands for it. An
/// artifact that cannot be read, or is no longer the bytes its name
/// addresses, may be such a record and fails the leave. One that is
/// intact and no upatch never loaded: the cache takes a blob before it is
/// checked. A failure on such an artifact sets `damaged`, for a repair
/// of the cache.
fn item_of(file: &[u8], damaged: &mut bool) -> Result<Option<Item>> {
    let at = path(&[TREE_ARTIFACTS_DIR.as_bytes(), b"/", file])?;
    let found = match io::read(&at, MAX_PACKAGE_BYTES as usize) {
        Err(err) => {
            *damaged = true;
            Err(err)
        }
        Ok(blob) if artifact_intact(file, &blob) => item_parse(&blob),
        Ok(_) => {
            *damaged = true;
            Err(-EKEYREJECTED)
        }
    };

    if let Err(err) = &found {
        error(&[
            b"bpm tree sync: cannot tell whether cached artifact ",
            at.to_bytes(),
            b" is loaded: ",
            strerr(-err),
        ]);
    }
    found
}

/// The upatches a leave unloads, sorted by name, each once. `damaged` is
/// set when the pass failed on an artifact the cache no longer holds
/// whole.
fn items(damaged: &mut bool) -> Result<Vec<Item>> {
    *damaged = false;
    let files = match io::dir_names(TREE_ARTIFACTS_DIR.as_bytes(), |name| {
        name.len() > b".upatch".len() && name.ends_with(b".upatch")
    }) {
        Ok(files) => files,
        Err(err) if err == -ENOENT => return Ok(Vec::new()),
        Err(err) => return Err(err),
    };
    let mut items: Vec<Item> = Vec::new();

    for file in files {
        let Some(item) = item_of(&file, damaged)? else {
            continue;
        };
        // A upatch the tree fetched under two digests is one upatch.
        if items.iter().any(|i| i.name == item.name) {
            continue;
        }
        if items.len() == MEASURED_MAX {
            return Err(-E2BIG);
        }
        items.try_reserve(1).map_err(|_| -ENOMEM)?;
        items.push(item);
    }
    items.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(items)
}

/// Fetch the artifact `a` names again when the cache holds a file under
/// its name that is no longer what was fetched. An artifact the cache
/// does not hold is none the tree loaded.
fn artifact_repair(a: &TreeArtifact) -> Result {
    let Ok((cache, layer)) = artifact_path(a) else {
        return Ok(());
    };
    let gone = std::fs::symlink_metadata(OsStr::from_bytes(cache.to_bytes())).is_err();

    if gone || artifact_cached(&cache, &layer) {
        return Ok(());
    }
    artifact_fetch(a, &cache)
}

fn segment_repair(p: &TreePublication) -> Result {
    p.operations
        .iter()
        .try_for_each(|op| artifact_repair(&op.artifact))
}

/// A cached artifact that is no longer the bytes its name addresses tells
/// a leave nothing about what the tree loaded, and no sync fetches the
/// artifact of an applied operation again. The operations of the tree
/// name each artifact with its repository, so the node reads the tree
/// again where its state says it last synced it, from the first segment,
/// and fetches such a file from there. The publications are held to their
/// signatures and their chain alone: what is fetched is held to the
/// digest in its name, whichever publication named it.
fn cache_repair() -> Result {
    let state = state_read()?;

    if state.endpoint[0] == 0 {
        return Err(-ENOENT);
    }
    warn(&[
        b"bpm tree sync: reading tree ",
        cstr(&state.tree_id),
        b" again at ",
        cstr(&state.endpoint),
        b" for the artifacts its cache no longer holds whole",
    ]);
    let mut src = Source::open(&state.endpoint)?;
    let (p, digest) = src.fetch_checked(cstr(&state.reference))?;
    status(publication_expected(&p, &state.tree_id))?;
    let walk = walk_back(&mut src, &p, &digest, 0)?;
    for seg in walk.iter().skip(1).rev() {
        let (older, _) = walk_segment(&mut src, seg)?;
        segment_repair(&older)?;
    }
    segment_repair(&p)
}

/// [`items`], with a repair of the cache and a second pass when the first
/// one failed on a damaged artifact. The second pass decides: a repair
/// that stopped early may have fetched what the leave needs.
fn items_repaired() -> Result<Vec<Item>> {
    let mut damaged = false;

    match items(&mut damaged) {
        Err(_) if damaged => {}
        done => return done,
    }
    if let Err(err) = cache_repair() {
        warn(&[
            b"bpm tree sync: the artifact cache was not repaired: ",
            strerr(-err),
        ]);
    }
    items(&mut damaged)
}

fn unload() -> Result {
    for item in items_repaired()? {
        let ret = crate::builtin::upatch::leave(&item.name, item.ty, &item.payload);
        if ret < 0 {
            return Err(ret);
        }
    }
    Ok(())
}

/// The record of a leave with room for the register value, as
/// prepare_tree_record() makes one of an operation.
fn prepare_record(
    l: &TreeLeaving,
    event: &[u8; 32],
    line: &mut [u8; 4096],
) -> Result<(usize, usize)> {
    let mut e = JsonEmit::fixed(line);
    eventlog::record_open(&mut e, b"tree_leave", event);
    e.obj_open_key(b"leave");
    e.kv_string(b"tree_id", cstr(&l.tree_id));
    e.kv_int(b"last_seq", l.last_seq);
    e.kv_string(b"projection_root", cstr(&l.projection_root));
    e.obj_close();
    e.key(b"chain");
    let chain_at = e.written() + 1; // after the opening quote
    e.str_value(&[b'0'; 64]);
    e.obj_close();
    if e.err() != 0 {
        return Err(e.err());
    }
    Ok((e.written(), chain_at))
}

/// event = SHA256("shirudo-tree-leave\0" || last_seq || projection_root
/// || tree_id). Measured once for a leave: a run that finds it as this
/// boot's last tree record has made the extend already. After a reboot
/// the leave is measured again, in a register that started from the old
/// tree's root.
fn measure_locked(l: &TreeLeaving) -> Result {
    let mut chain = [0u8; 32];
    let mut line = [0u8; 4096];
    let mut root = [0u8; 32];

    let last = eventlog::tree_leave_last(cstr(&l.tree_id), l.last_seq, cstr(&l.projection_root));
    if last != 0 {
        return if last > 0 { Ok(()) } else { Err(last) };
    }
    hex::decode(cstr(&l.projection_root), &mut root).map_err(|_| -EINVAL)?;
    let event = chain::tree_leave_event(cstr(&l.tree_id), l.last_seq, &root)?;
    // Written out before the extend, as measure_locked() has it.
    let (len, chain_at) = prepare_record(l, &event, &mut line)?;
    status(chain::extend(&event, Some(&mut chain)))?;
    let mut chain_hex = [0u8; 65];
    hex_into(&chain, &mut chain_hex);
    line[chain_at..chain_at + 64].copy_from_slice(&chain_hex[..64]);
    status(eventlog::append(&line[..len]))
}

fn measure(l: &TreeLeaving) -> Result {
    let _lock = eventlog::lock()?;
    measure_locked(l)
}

/// The mark that refuses an older publication of l's tree to a rejoin.
fn mark(l: &TreeLeaving) -> Result {
    let mut left = left_read()?;

    left_add(&mut left, l)?;
    left_write(&left)
}

/// The state of a node on the tree `l` joins, before its first
/// operation, at the first segment the leave checked.
fn join(l: &TreeLeaving) -> Result {
    let mut st = TreeState::default();

    state_start(&mut st, cstr(&l.to));
    st.generation = l.join_generation;
    st.head_seq = l.join_head_seq;
    strscpy(&mut st.manifest_digest, cstr(&l.join_manifest_digest)).map_err(|_| -EINVAL)?;
    state_write(&st)
}

/// The rename takes the whole of the tree's state away at once, and the
/// state written after it names the tree the node joins, at the first
/// segment the leave checked: a sync finds the node on one tree or the
/// other, never on none, and a reboot starts from a zero tree root.
fn commit(l: &TreeLeaving) -> Result {
    let state = identity::state_root_open()?;
    let bpm = seal::open_child(state.as_fd(), c"bpm", O_RDONLY | O_DIRECTORY)?;
    let fd = std::os::fd::AsRawFd::as_raw_fd(&bpm);
    let left_gone = |gone: Result| match gone {
        Err(err) if err == -ENOENT => Ok(()),
        other => other,
    };

    left_gone(cleanup::remove_at(bpm.as_fd(), TREE_LEFT_DIR_NAME))?;
    // SAFETY: an open directory and two NUL-terminated names.
    let renamed = unsafe { renameat(fd, TREE_DIR_NAME.as_ptr(), fd, TREE_LEFT_DIR_NAME.as_ptr()) };
    if renamed != 0 && errno() != ENOENT {
        return Err(-errno());
    }
    // SAFETY: an open directory.
    if unsafe { fsync(fd) } != 0 {
        return Err(-errno());
    }
    left_gone(cleanup::remove_at(bpm.as_fd(), TREE_LEFT_DIR_NAME))?;
    drop(bpm);
    join(l)
}

/// Whether the state is already the one [`join`] writes for `l`.
fn joined(l: &TreeLeaving) -> bool {
    state_read().is_ok_and(|st| cstr(&st.tree_id) == cstr(&l.to))
}

/// The record of the leave removed, once the state names the tree joined.
fn forget() -> Result {
    let state = identity::state_root_open()?;
    let bpm = seal::open_child(state.as_fd(), c"bpm", O_RDONLY | O_DIRECTORY)?;
    let fd = std::os::fd::AsRawFd::as_raw_fd(&bpm);

    // SAFETY: an open directory and a NUL-terminated name.
    if unsafe { unlinkat(fd, TREE_LEAVING_NAME.as_ptr(), 0) } != 0 && errno() != ENOENT {
        return Err(-errno());
    }
    // SAFETY: an open directory.
    if unsafe { fsync(fd) } != 0 {
        return Err(-errno());
    }
    Ok(())
}

/// The steps of a leave, and the phase of the one that failed.
fn steps(l: &TreeLeaving) -> core::result::Result<(), (&'static [u8], c_int)> {
    match std::fs::metadata(TREE_VAR_DIR) {
        Ok(_) => {
            unload().map_err(|err| (&b"leave_unload"[..], err))?;
            measure(l).map_err(|err| (&b"leave_measure"[..], err))?;
            mark(l).map_err(|err| (&b"leave_mark"[..], err))?;
        }
        Err(e) if e.raw_os_error() == Some(ENOENT) => {}
        Err(e) => {
            return Err((&b"leave_commit"[..], -e.raw_os_error().unwrap_or(EINVAL)));
        }
    }
    commit(l).map_err(|err| (&b"leave_commit"[..], err))
}

/// Make, or finish, the leave `l`. A run that stops leaves `l` in place,
/// and the next one makes every step again: an unload finds nothing
/// loaded, the measurement finds its record, the mark is the same and the
/// commit takes away what is left. Once the tree's directory is gone only
/// the commit remains, and once the state names the tree joined only `l`
/// is left to remove: that state's directory is not the left tree's to
/// take away.
fn run(l: &TreeLeaving) -> Result {
    let done = if joined(l) { Ok(()) } else { steps(l) }
        .and_then(|()| forget().map_err(|err| (&b"leave_commit"[..], err)));
    if let Err((phase, err)) = done {
        report_error(phase, None, err);
        return Err(err);
    }
    crate::log::audit(
        &[
            b"bpm tree sync: left tree ",
            cstr(&l.tree_id),
            b" at seq ",
            l.last_seq.to_string().as_bytes(),
            b" for tree ",
            cstr(&l.to),
        ]
        .concat(),
    );
    Ok(())
}

/// Where the node leaves its tree: at its state, or past an operation a
/// sync left in flight when that one counts as applied, which it does
/// with its line in the tree eventlog or its tree_op among this boot's
/// records. The leave then measures the cursor and the root the log
/// holds.
fn point(state: &TreeState) -> Result<TreeLeaving> {
    let mut l = TreeLeaving {
        generation: state.generation,
        last_seq: state.last_seq,
        ..TreeLeaving::default()
    };
    let (mut previous, mut applied) = ([0u8; 32], false);

    strscpy(&mut l.tree_id, cstr(&state.tree_id)).map_err(|_| -EINVAL)?;
    strscpy(&mut l.projection_root, cstr(&state.projection_root)).map_err(|_| -EINVAL)?;
    let pending = match pending_read() {
        Err(err) if err == -ENOENT => return Ok(l),
        pending => pending?,
    };
    if pending.seq <= state.last_seq {
        return Ok(l);
    }
    let digest = digest_bytes(&pending.operation_digest).ok_or(-EINVAL)?;
    hex::decode(cstr(&state.projection_root), &mut previous).map_err(|_| -EINVAL)?;
    let next = sha256_parts(&previous, &digest)?;
    match event_replay() {
        Ok(replay) => {
            if !memneq_explicit(&replay, &next) {
                applied = true;
            } else if memneq_explicit(&replay, &previous) {
                return Err(-EKEYREJECTED);
            }
        }
        Err(err) if err != -ENOENT => return Err(-EKEYREJECTED),
        Err(_) => {}
    }
    if !applied {
        let measured = eventlog::tree_op_measured(pending.seq, cstr(&pending.operation_digest));
        if measured < 0 {
            return Err(-EKEYREJECTED);
        }
        applied = measured != 0;
    }
    if applied {
        l.last_seq = pending.seq;
        hex_into(&next, &mut l.projection_root);
    }
    Ok(l)
}

/// The node can join the tree it is told to follow, checked before it
/// leaves anything: a leave that could not be followed by a join would
/// end with the node's upatches gone and none in their place. The
/// segment that tree starts with, which the walk back ends at.
fn check(cfg: &TreeConfig, state: &TreeState) -> Result<Segment> {
    let mut src = Source::open(&cfg.endpoint)?;
    let (p, digest) = src.fetch_checked(cstr(&cfg.reference))?;

    status(expected_check(&p, cfg))?;
    // A config that names the tree is signed; a service's answer is not.
    if cfg.answer == Answer::Assigned && !publication_accepts(&p, cstr(&state.tree_id)) {
        error(&[
            b"bpm tree sync: tree ",
            cstr(&p.tree_id),
            b" does not accept nodes from tree ",
            cstr(&state.tree_id),
        ]);
        return Err(-EPERM);
    }
    let left: TreeLeft = left_read()?;
    left_allows(&left, &p)?;
    walk_back(&mut src, &p, &digest, 0)?.pop().ok_or(-EINVAL)
}

/// Whether the leave can tell what the tree loaded. Asked before the
/// leave is recorded: a recorded leave is finished before anything else,
/// so one whose scan fails would keep the node from its tree and from
/// any other.
/// A dry run fetches nothing, so it reports a cache the leave would
/// repair as one it cannot read.
fn scan(dry_run: bool) -> Result {
    if dry_run {
        items(&mut false).map(drop)
    } else {
        items_repaired().map(drop)
    }
}

/// Leave the tree of `state` for the one `cfg` names. A dry run that
/// finds the leave to make makes none and gives it: its sync then has no
/// tree to sync.
fn leave(cfg: &TreeConfig, state: &TreeState, dry_run: bool) -> Result<Option<TreeLeaving>> {
    let first = match check(cfg, state) {
        Ok(first) => first,
        Err(err) => {
            error(&[
                b"bpm tree sync: the node follows tree ",
                cstr(&state.tree_id),
                b" and cannot join tree ",
                cstr(&cfg.tree_id),
                b"; it stays",
            ]);
            report_error(b"leave_check", None, err);
            return Err(err);
        }
    };
    let mut l = point(state).inspect_err(|&err| report_error(b"leave_pending", None, err))?;
    scan(dry_run).inspect_err(|&err| {
        error(&[
            b"bpm tree sync: cannot tell what tree ",
            cstr(&state.tree_id),
            b" loaded; the node stays on it",
        ]);
        report_error(b"leave_unload", None, err);
    })?;
    strscpy(&mut l.to, cstr(&cfg.tree_id)).map_err(|_| -EINVAL)?;
    l.join_generation = first.generation;
    l.join_head_seq = first.head_seq;
    strscpy(
        &mut l.join_manifest_digest,
        cstr(&sha256_digest_encode(&first.manifest_digest)),
    )
    .map_err(|_| -EINVAL)?;
    if dry_run {
        crate::log::info(
            &[
                b"bpm tree sync: would leave tree ",
                cstr(&l.tree_id),
                b" at seq ",
                l.last_seq.to_string().as_bytes(),
                b" for tree ",
                cstr(&l.to),
            ]
            .concat(),
        );
        return Ok(Some(l));
    }
    leaving_write(&l).inspect_err(|&err| report_error(b"leave_record", None, err))?;
    run(&l).map(|()| None)
}

/// Finish a leave an earlier sync recorded and did not finish. A dry run
/// finishes none and gives it.
pub(super) fn resume(dry_run: bool) -> Result<Option<TreeLeaving>> {
    let l = match leaving_read() {
        Err(err) if err == -ENOENT => return Ok(None),
        Err(err) => {
            report_error(b"leave_record", None, err);
            return Err(err);
        }
        Ok(l) => l,
    };
    if dry_run {
        crate::log::info(
            &[
                b"bpm tree sync: would finish leaving tree ",
                cstr(&l.tree_id),
                b" for tree ",
                cstr(&l.to),
            ]
            .concat(),
        );
        return Ok(Some(l));
    }
    run(&l).map(|()| None)
}

/// Leave the tree the node follows when the subscription names another,
/// as [`leave`] does.
pub(super) fn told(cfg: &TreeConfig, dry_run: bool) -> Result<Option<TreeLeaving>> {
    if cfg.tree_id[0] == 0 {
        return Ok(None);
    }
    let state = match crate::util::bpm_tree_state::state_read() {
        Err(err) if err == -ENOENT => return Ok(None),
        state => state?,
    };
    if cstr(&state.tree_id) == cstr(&cfg.tree_id) {
        return Ok(None);
    }
    leave(cfg, &state, dry_run)
}
