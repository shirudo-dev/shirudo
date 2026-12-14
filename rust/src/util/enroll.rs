// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The messages a target exchanges with an enrollment service: the
//! request and the answer it writes, the challenge and the result it
//! reads, and the marker of what the service enrolled it as.

use core::ffi::{CStr, c_int};

use crate::errno::{E2BIG, EINVAL, ENOSPC};
use crate::text::cstr;
use crate::util::attest::{self, AttestChallenge, EK_TYPE};
use crate::util::chain::sha256_parts;
use crate::util::config::ENROLL_URL_MAX;
use crate::util::crypto_openssl::base64;
use crate::util::hex;
use crate::util::io::read_fd;
use crate::util::json::{JsonEmit, JsonField, MAX_BYTES, parse_schema};
use crate::util::seal;
use crate::util::tenant;
use crate::util::tpm::PUBLIC_MAX;
use crate::util::tpm_wire::{EK_NAME_LEN, ID_OBJECT_SHA384_LEN, NAME_LEN};
use std::os::fd::AsFd;

pub(crate) const INSTANCE_ID_PATH: &CStr = c"/sys/devices/virtual/dmi/id/board_asset_tag";
/// "i-" and 8 to 17 hex digits.
pub(crate) const INSTANCE_ID_MAX: usize = 19;
pub(crate) const NONCE_LEN: usize = 32;
const SESSION_MAX: usize = 1024;
pub(crate) const NODE_ID_MAX: usize = 255;
pub(crate) const EK_CERT_MAX: usize = 4096;
pub(crate) const TENANT_DIGEST_LEN: usize = 32;

pub(crate) const MARKER_PATH: &[u8] = b"/var/lib/shirudo/enrolled";
const MARKER_MAX: usize =
    2 * NAME_LEN + 1 + NODE_ID_MAX + 1 + ENROLL_URL_MAX + 2 * TENANT_DIGEST_LEN + 1;

pub(crate) const REQUEST_MAX: usize = 8 * 1024;
pub(crate) const CHALLENGE_MAX: usize = attest::CHALLENGE_MAX + 3 * 1024;
pub(crate) const RESULT_MAX: usize = 4 * 1024;
/// The evidence of shirudo attest, at most MAX_BYTES, with the schema and
/// the session around it.
const ANSWER_WRAP: usize = SESSION_MAX + 128;
#[cfg(test)]
const ANSWER_MAX: usize = MAX_BYTES + ANSWER_WRAP;

const SCHEMA_REQUEST: &[u8] = b"shirudo.enroll.request/1";
const SCHEMA_CHALLENGE: &[u8] = b"shirudo.enroll.challenge/1";
const SCHEMA_ANSWER: &[u8] = b"shirudo.enroll.answer/1";
const SCHEMA_RESULT: &[u8] = b"shirudo.enroll.result/1";
const SCHEMA_MAX: usize = 32;

const INSTANCE_DIGITS_MIN: usize = 8;
const INSTANCE_DIGITS_MAX: usize = 17;
const SECRET_MAX: usize = 256;

/// What a target says of itself; the service takes all of it as a hint.
pub(crate) struct Identity {
    pub(crate) aws: bool,
    pub(crate) ak_name: [u8; NAME_LEN],
    /// Empty sends none.
    pub(crate) tenant_token: Vec<u8>,
    /// aws
    pub(crate) instance_id: Vec<u8>,
    /// tpm
    pub(crate) ek_rsa: bool,
    pub(crate) ek_public: Vec<u8>,
    pub(crate) ek_name: Vec<u8>,
    pub(crate) ek_cert: Vec<u8>,
}

impl Default for Identity {
    fn default() -> Self {
        Identity {
            aws: false,
            ak_name: [0; NAME_LEN],
            tenant_token: Vec::new(),
            instance_id: Vec::new(),
            ek_rsa: false,
            ek_public: Vec::new(),
            ek_name: Vec::new(),
            ek_cert: Vec::new(),
        }
    }
}

pub(crate) struct Challenge {
    pub(crate) nonce: [u8; NONCE_LEN],
    /// Opaque to the target, which sends it back as it came.
    pub(crate) session: Vec<u8>,
    pub(crate) challenge: AttestChallenge,
}

/// Why a service refused.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Reason {
    #[default]
    None,
    Policy,
    Verify,
    Rebound,
    Expired,
}

impl Reason {
    const NAMED: [Reason; 4] = [
        Reason::Policy,
        Reason::Verify,
        Reason::Rebound,
        Reason::Expired,
    ];

    pub(crate) fn name(self) -> &'static [u8] {
        match self {
            Reason::None => b"",
            Reason::Policy => b"policy",
            Reason::Verify => b"verify",
            Reason::Rebound => b"rebound",
            Reason::Expired => b"expired",
        }
    }

    fn from_name(name: &[u8]) -> Option<Self> {
        Self::NAMED.into_iter().find(|r| r.name() == name)
    }
}

/// What the service answered. `node_id` is from the service: print it
/// sanitized.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct EnrollResult {
    pub(crate) enrolled: bool,
    pub(crate) ak_name: Option<[u8; NAME_LEN]>,
    pub(crate) node_id: Vec<u8>,
    pub(crate) reason: Reason,
}

/// The EC2 instance ID in the DMI board asset tag `text`, which one
/// newline may end: -EINVAL for anything but "i-" and 8 to 17 lowercase
/// hex digits.
pub(crate) fn instance_id(text: &[u8]) -> Result<Vec<u8>, c_int> {
    let text = text.strip_suffix(b"\n").unwrap_or(text);
    let digits = text.strip_prefix(b"i-").ok_or(-EINVAL)?;

    if !(INSTANCE_DIGITS_MIN..=INSTANCE_DIGITS_MAX).contains(&digits.len())
        || !digits
            .iter()
            .all(|&c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(-EINVAL);
    }
    Ok(text.to_vec())
}

fn kv_hex(e: &mut JsonEmit<'_>, key: &[u8], data: &[u8]) {
    if data.len() > PUBLIC_MAX {
        e.set_err(-E2BIG);
        return;
    }
    e.kv_string(key, &hex::encode(data));
}

fn emit_endorsement(e: &mut JsonEmit<'_>, id: &Identity) {
    e.obj_open_key(b"ek");
    e.kv_string(b"type", if id.ek_rsa { b"rsa" } else { EK_TYPE });
    kv_hex(e, b"public", &id.ek_public);
    if id.ek_name.len() > EK_NAME_LEN {
        e.set_err(-E2BIG);
        return;
    }
    kv_hex(e, b"name", &id.ek_name);
    e.obj_close();
    match base64(&id.ek_cert) {
        Ok(cert) if id.ek_cert.len() <= EK_CERT_MAX => e.kv_string(b"ek_certificate", &cert),
        _ => e.set_err(-E2BIG),
    }
}

/// The document `e` wrote, or its error, -E2BIG for one past its room.
fn emit_finish(e: JsonEmit<'_>) -> Result<Vec<u8>, c_int> {
    e.finish()
        .map_err(|err| if err == -ENOSPC { -E2BIG } else { err })
}

/// The request: -E2BIG when it would pass REQUEST_MAX, -EINVAL for a
/// tenant token out of its form.
pub(crate) fn request_emit(id: &Identity) -> Result<Vec<u8>, c_int> {
    if !id.tenant_token.is_empty() && !tenant::token_valid(&id.tenant_token) {
        return Err(-EINVAL);
    }
    let mut e = JsonEmit::growing(REQUEST_MAX + 1);

    e.obj_open();
    e.kv_string(b"schema", SCHEMA_REQUEST);
    e.kv_string(b"provider", if id.aws { b"aws" } else { b"tpm" });
    kv_hex(&mut e, b"ak_name", &id.ak_name);
    if !id.tenant_token.is_empty() {
        e.kv_string(b"tenant_token", &id.tenant_token);
    }
    if id.aws {
        e.obj_open_key(b"instance");
        e.kv_string(b"id", &id.instance_id);
        e.obj_close();
    } else {
        emit_endorsement(&mut e, id);
    }
    e.obj_close();
    emit_finish(e)
}

/// The token is copied into a document as it came, so its bytes are
/// checked.
fn session_valid(session: &[u8]) -> bool {
    (1..=SESSION_MAX).contains(&session.len())
        && session
            .iter()
            .all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
}

/// The answer, the evidence attest wrote under the session: -EINVAL for a
/// session out of its form or evidence past MAX_BYTES.
pub(crate) fn answer_emit(session: &[u8], evidence: &[u8]) -> Result<Vec<u8>, c_int> {
    if !session_valid(session) || evidence.len() > MAX_BYTES {
        return Err(-EINVAL);
    }
    let mut e = JsonEmit::growing(evidence.len() + ANSWER_WRAP);

    e.obj_open();
    e.kv_string(b"schema", SCHEMA_ANSWER);
    e.kv_string(b"session", session);
    e.kv_raw(b"evidence", evidence);
    e.obj_close();
    emit_finish(e)
}

/// What the parse takes of a challenge reply, the nested credential
/// challenge member by member.
struct ChallengeText {
    schema: [u8; SCHEMA_MAX],
    nonce: [u8; 2 * NONCE_LEN + 1],
    session: [u8; SESSION_MAX + 1],
    kind: [u8; 32],
    ty: [u8; EK_TYPE.len() + 1],
    ek_name: [u8; 2 * EK_NAME_LEN + 1],
    ak_name: [u8; 2 * NAME_LEN + 1],
    blob: [u8; 2 * ID_OBJECT_SHA384_LEN + 1],
    secret: [u8; 2 * SECRET_MAX + 1],
}

/// attest::challenge_parse() owns what a challenge may hold. It takes a
/// document, and the parse hands out a nested one only member by member,
/// so the members are written out again for it to read.
fn challenge_from_text(text: &ChallengeText) -> Result<AttestChallenge, c_int> {
    let mut e = JsonEmit::growing(size_of::<ChallengeText>() + 128);

    e.obj_open();
    e.kv_string(b"kind", cstr(&text.kind));
    e.obj_open_key(b"ek");
    e.kv_string(b"type", cstr(&text.ty));
    e.kv_string(b"name", cstr(&text.ek_name));
    e.obj_close();
    e.kv_string(b"ak_name", cstr(&text.ak_name));
    e.kv_string(b"credential_blob", cstr(&text.blob));
    e.kv_string(b"secret", cstr(&text.secret));
    e.obj_close();
    let doc = e.finish().map_err(|_| -EINVAL)?;
    attest::challenge_parse(&doc).map_err(|_| -EINVAL)
}

/// The service's challenge: -EINVAL for a document that is not one, is
/// past CHALLENGE_MAX, or holds a member out of its form.
pub(crate) fn challenge_parse(doc: &[u8]) -> Result<Challenge, c_int> {
    let mut text = ChallengeText {
        schema: [0; SCHEMA_MAX],
        nonce: [0; 2 * NONCE_LEN + 1],
        session: [0; SESSION_MAX + 1],
        kind: [0; 32],
        ty: [0; EK_TYPE.len() + 1],
        ek_name: [0; 2 * EK_NAME_LEN + 1],
        ak_name: [0; 2 * NAME_LEN + 1],
        blob: [0; 2 * ID_OBJECT_SHA384_LEN + 1],
        secret: [0; 2 * SECRET_MAX + 1],
    };
    let ek = [
        JsonField::string(c"type", |t: &mut ChallengeText| &mut t.ty),
        JsonField::string(c"name", |t: &mut ChallengeText| &mut t.ek_name),
    ];
    let challenge = [
        JsonField::string(c"kind", |t: &mut ChallengeText| &mut t.kind),
        JsonField::object(c"ek", &ek),
        JsonField::string(c"ak_name", |t| &mut t.ak_name),
        JsonField::string(c"credential_blob", |t| &mut t.blob),
        JsonField::string(c"secret", |t| &mut t.secret),
    ];
    let top = [
        JsonField::string(c"schema", |t: &mut ChallengeText| &mut t.schema),
        JsonField::string(c"nonce", |t| &mut t.nonce),
        JsonField::string(c"session", |t| &mut t.session),
        JsonField::object(c"challenge", &challenge),
    ];

    if doc.len() > CHALLENGE_MAX
        || parse_schema(doc, &top, &mut text).is_err()
        || !top.iter().all(JsonField::seen)
        || !challenge.iter().all(JsonField::seen)
        || !ek.iter().all(JsonField::seen)
        || cstr(&text.schema) != SCHEMA_CHALLENGE
        || !session_valid(cstr(&text.session))
    {
        return Err(-EINVAL);
    }
    let mut nonce = [0u8; NONCE_LEN];
    hex::decode(cstr(&text.nonce), &mut nonce).map_err(|_| -EINVAL)?;
    Ok(Challenge {
        nonce,
        session: cstr(&text.session).to_vec(),
        challenge: challenge_from_text(&text)?,
    })
}

/// A name or a URL as a result and the marker hold it: at most `max`
/// bytes and no control byte, so that it stays on a line of its own.
fn line_valid(line: &[u8], max: usize) -> bool {
    line.len() <= max && !line.iter().any(|&c| c < 0x20 || c == 0x7f)
}

/// What a result document gives.
struct ResultText {
    schema: [u8; SCHEMA_MAX],
    status: [u8; 16],
    ak_name: [u8; 2 * NAME_LEN + 1],
    node_id: [u8; NODE_ID_MAX + 1],
    reason: [u8; 16],
}

/// The service's result: -EINVAL for a document that is not one, is past
/// RESULT_MAX, or holds a member out of its form.
pub(crate) fn result_parse(doc: &[u8]) -> Result<EnrollResult, c_int> {
    let mut text = ResultText {
        schema: [0; SCHEMA_MAX],
        status: [0; 16],
        ak_name: [0; 2 * NAME_LEN + 1],
        node_id: [0; NODE_ID_MAX + 1],
        reason: [0; 16],
    };
    let top = [
        JsonField::string(c"schema", |t: &mut ResultText| &mut t.schema),
        JsonField::string(c"status", |t| &mut t.status),
        JsonField::string(c"ak_name", |t| &mut t.ak_name),
        JsonField::string(c"node_id", |t| &mut t.node_id),
        JsonField::string(c"reason", |t| &mut t.reason),
    ];

    if doc.len() > RESULT_MAX
        || parse_schema(doc, &top, &mut text).is_err()
        || !top[..4].iter().all(JsonField::seen)
        || cstr(&text.schema) != SCHEMA_RESULT
        || !line_valid(cstr(&text.node_id), NODE_ID_MAX)
    {
        return Err(-EINVAL);
    }
    let mut parsed = EnrollResult {
        node_id: cstr(&text.node_id).to_vec(),
        ..EnrollResult::default()
    };
    let ak_hex = cstr(&text.ak_name);
    if !ak_hex.is_empty() {
        let mut ak_name = [0u8; NAME_LEN];
        hex::decode(ak_hex, &mut ak_name).map_err(|_| -EINVAL)?;
        parsed.ak_name = Some(ak_name);
    }
    match cstr(&text.status) {
        b"enrolled" => {
            if top[4].seen() || parsed.ak_name.is_none() || parsed.node_id.is_empty() {
                return Err(-EINVAL);
            }
            parsed.enrolled = true;
        }
        b"refused" if top[4].seen() => {
            parsed.reason = Reason::from_name(cstr(&text.reason)).ok_or(-EINVAL)?;
        }
        _ => return Err(-EINVAL),
    }
    Ok(parsed)
}

/// A digest under a tag of its own, so that the marker, which anyone
/// reads, never holds the plain SHA-256 a backend may keep of the token.
/// The tag is hashed with its NUL, as main's sizeof() of it gives.
pub(crate) fn tenant_digest(token: &[u8]) -> Result<[u8; TENANT_DIGEST_LEN], c_int> {
    sha256_parts(b"shirudo-enroll-tenant\0", token)
}

/// What a service enrolled this target as, kept in MARKER_PATH as four
/// lines: the attestation key's name in hex, the node ID, the service's
/// URL and, in hex, the digest of the tenant token the target enrolled
/// with, or of the empty token when it sent none. It is what the service
/// said, and proves nothing.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Marker {
    pub(crate) ak_name: [u8; NAME_LEN],
    pub(crate) node_id: Vec<u8>,
    pub(crate) url: Vec<u8>,
    pub(crate) tenant_digest: [u8; TENANT_DIGEST_LEN],
}

impl Default for Marker {
    fn default() -> Self {
        Marker {
            ak_name: [0; NAME_LEN],
            node_id: Vec::new(),
            url: Vec::new(),
            tenant_digest: [0; TENANT_DIGEST_LEN],
        }
    }
}

/// The marker's text: -EINVAL for a line it cannot hold.
pub(crate) fn marker_emit(marker: &Marker) -> Result<Vec<u8>, c_int> {
    if marker.node_id.is_empty()
        || marker.url.is_empty()
        || !line_valid(&marker.node_id, NODE_ID_MAX)
        || !line_valid(&marker.url, ENROLL_URL_MAX - 1)
    {
        return Err(-EINVAL);
    }
    Ok([
        &hex::encode(&marker.ak_name)[..],
        b"\n",
        &marker.node_id,
        b"\n",
        &marker.url,
        b"\n",
        &hex::encode(&marker.tenant_digest),
        b"\n",
    ]
    .concat())
}

/// -EINVAL for anything but the four lines, each in its form.
pub(crate) fn marker_parse(text: &[u8]) -> Result<Marker, c_int> {
    if text.len() > MARKER_MAX {
        return Err(-EINVAL);
    }
    let body = text.strip_suffix(b"\n").ok_or(-EINVAL)?;
    let lines: Vec<&[u8]> = body.split(|&c| c == b'\n').collect();
    let [ak_hex, node_id, url, digest_hex] = lines[..] else {
        return Err(-EINVAL);
    };
    let mut marker = Marker {
        node_id: node_id.to_vec(),
        url: url.to_vec(),
        ..Marker::default()
    };
    if hex::decode(ak_hex, &mut marker.ak_name).is_err()
        || hex::decode(digest_hex, &mut marker.tenant_digest).is_err()
        || node_id.is_empty()
        || url.is_empty()
        || !line_valid(node_id, NODE_ID_MAX)
        || !line_valid(url, ENROLL_URL_MAX - 1)
    {
        return Err(-EINVAL);
    }
    Ok(marker)
}

/// The marker of this target: -ENOENT without one, or why it does not
/// read.
pub(crate) fn marker_read() -> Result<Marker, c_int> {
    let fd = seal::open_read(MARKER_PATH)?;
    marker_parse(&read_fd(
        fd.as_fd(),
        c"/var/lib/shirudo/enrolled",
        MARKER_MAX,
    )?)
}

#[cfg(shirudo_fuzz)]
mod fuzz;
#[cfg(test)]
mod tests;
