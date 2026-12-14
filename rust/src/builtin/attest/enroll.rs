// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! `shirudo attest enroll`: the enrollment service of enroll.url binds
//! this target's attestation key to its endorsement key, once per key.

use core::ffi::{CStr, c_int};
use std::io::Read;

use openssl::x509::X509;

use super::{error, message, strerr};
use crate::errno::{EFBIG, EINTR, EINVAL, EKEYREJECTED};
use crate::util::attest::{PCR_DEFAULT, evidence_config};
use crate::util::chain::memneq_explicit;
use crate::util::config::{self, Config, Scrubbed};
use crate::util::enroll::{
    self, CHALLENGE_MAX, Challenge, EK_CERT_MAX, EnrollResult, INSTANCE_ID_MAX, INSTANCE_ID_PATH,
    Identity, MARKER_PATH, Marker, RESULT_MAX, Reason, TENANT_DIGEST_LEN,
};
use crate::util::eventlog::NV_INDEX;
use crate::util::help::Help;
use crate::util::http::{self, HttpReply};
use crate::util::image_config;
use crate::util::image_runtime;
use crate::util::keys;
use crate::util::options::{EXIT_USAGE, OPT_ARG, OPT_DONE, OPT_END, OptParser, OptSpec};
use crate::util::seal;
use crate::util::tenant;
use crate::util::tpm::Tpm;
use crate::util::tpm_wire::NAME_LEN;

const ENROLL_FORCE: c_int = 0;

pub(super) static ENROLL_OPTS: [OptSpec; 1] = [OptSpec::new(
    c"--force",
    0,
    0,
    None,
    c"enroll although this key is recorded as enrolled",
)];

/// How an enrollment ended short of success. Each but Again is a word
/// the message carries in parentheses, as tpm_error is in attest's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Failure {
    /// The session is gone: start over.
    Again,
    NotReady,
    Unreachable,
    Refused,
    Protocol,
}

impl Failure {
    fn name(self) -> &'static [u8] {
        match self {
            Failure::Again => b"",
            Failure::NotReady => b"enroll_not_ready",
            Failure::Unreachable => b"enroll_unreachable",
            Failure::Refused => b"enroll_refused",
            Failure::Protocol => b"enroll_protocol",
        }
    }
}

type Step<T> = Result<T, Failure>;

fn fail(failure: Failure, why: &[u8]) -> Failure {
    error(&[b"attest enroll: ", why, b" (", failure.name(), b")"]);
    failure
}

/// The name of this TPM's attestation key, once init bound the
/// register.
fn enroll_ak(id: &mut Identity) -> Step<()> {
    let Ok(tpm) = Tpm::open() else {
        return Err(fail(Failure::NotReady, b"no TPM answered"));
    };
    if !tpm
        .nv_info(NV_INDEX)
        .is_ok_and(|nv| nv.defined && nv.written)
    {
        return Err(fail(
            Failure::NotReady,
            b"the register is not bound this boot",
        ));
    }
    match tpm.ak_name() {
        Ok(name) => {
            id.ak_name = name;
            Ok(())
        }
        Err(_) => Err(fail(Failure::NotReady, b"the TPM made no attestation key")),
    }
}

/// The endorsement certificate and key the tpm provider names the target
/// by.
fn enroll_ek(id: &mut Identity) -> Step<()> {
    let Ok(tpm) = Tpm::open() else {
        return Err(fail(Failure::NotReady, b"no TPM answered"));
    };
    let Ok((cert, rsa)) = tpm.ek_certificate(EK_CERT_MAX) else {
        return Err(fail(
            Failure::Refused,
            b"the TPM holds no endorsement certificate, which the tpm provider needs",
        ));
    };
    id.ek_cert = cert;
    id.ek_rsa = rsa;
    match tpm.ek_create(rsa) {
        Ok(ek)
            if ek.public().name.len() <= crate::util::tpm_wire::EK_NAME_LEN
                && ek.public().area.len() <= crate::util::tpm::PUBLIC_MAX =>
        {
            id.ek_public = ek.public().area.clone();
            id.ek_name = ek.public().name.clone();
            Ok(())
        }
        _ => Err(fail(Failure::NotReady, b"the TPM made no endorsement key")),
    }
}

fn enroll_instance(id: &mut Identity) -> Step<()> {
    let Ok(mut file) = std::fs::File::open(std::ffi::OsStr::new(
        INSTANCE_ID_PATH.to_str().unwrap_or_default(),
    )) else {
        return Err(fail(
            Failure::Refused,
            b"no DMI board asset tag, which the aws provider reads the instance ID from",
        ));
    };
    let mut tag = [0u8; INSTANCE_ID_MAX + 2];
    let n = loop {
        match file.read(&mut tag) {
            Err(e) if e.raw_os_error() == Some(EINTR) => {}
            read => break read,
        }
    };
    match n.ok().map(|n| enroll::instance_id(&tag[..n])) {
        Some(Ok(instance)) => {
            id.instance_id = instance;
            Ok(())
        }
        _ => Err(fail(
            Failure::Refused,
            b"the DMI board asset tag is no EC2 instance ID",
        )),
    }
}

/// What enroll.provider names the target by, read only once the marker
/// turned out not to name this key: a target that is enrolled reads
/// neither, so an endorsement certificate it cannot read does not fail
/// the boot unit, which restarts on failure without a limit.
fn enroll_identify(cfg: &Config, id: &mut Identity) -> Step<()> {
    id.aws = crate::text::cstr(&cfg.enroll_provider) == b"aws";
    if id.aws {
        enroll_instance(id)
    } else {
        enroll_ek(id)
    }
}

/// The service's reason, when its refusal reads as one.
fn enroll_refusal(reply: &HttpReply) -> Failure {
    let result = match enroll::result_parse(&reply.body) {
        Ok(result) if !result.enrolled => result,
        _ => return fail(Failure::Protocol, b"the service refused without a result"),
    };
    if result.reason == Reason::Expired {
        return Failure::Again;
    }
    error(&[
        b"attest enroll: the service refused: ",
        result.reason.name(),
        b" (",
        Failure::Refused.name(),
        b")",
    ]);
    Failure::Refused
}

/// The service: its settings and the authority enroll.ca_file names.
struct Service<'a> {
    cfg: &'a Config,
    ca: Option<X509>,
}

impl Service<'_> {
    /// One request to the service: the body of a 200 in reply.
    fn post(&self, path: &[u8], body: &[u8], max: usize) -> Step<Vec<u8>> {
        let base = crate::text::cstr(&self.cfg.enroll_url);
        let base = &base[..base.iter().rposition(|&c| c != b'/').map_or(0, |i| i + 1)];
        let url = message(&[base, path]);
        let shown = url.to_bytes();
        let reply = match http::post_json(&url, self.ca.as_ref(), body, max) {
            Ok(reply) => reply,
            Err(err) if err == -EFBIG => {
                return Err(fail(
                    Failure::Protocol,
                    b"the service's reply is larger than its limit",
                ));
            }
            Err(err) => {
                error(&[
                    b"attest enroll: ",
                    shown,
                    b": ",
                    strerr(-err),
                    b" (",
                    Failure::Unreachable.name(),
                    b")",
                ]);
                return Err(Failure::Unreachable);
            }
        };
        let status = reply.status.to_string();
        match reply.status {
            200 => Ok(reply.body),
            403 | 409 | 410 => Err(enroll_refusal(&reply)),
            400 | 413 => {
                error(&[
                    b"attest enroll: ",
                    shown,
                    b": the service did not take the message, HTTP ",
                    status.as_bytes(),
                    b" (",
                    Failure::Protocol.name(),
                    b")",
                ]);
                Err(Failure::Protocol)
            }
            _ => {
                error(&[
                    b"attest enroll: ",
                    shown,
                    b": HTTP ",
                    status.as_bytes(),
                    b" (",
                    Failure::Unreachable.name(),
                    b")",
                ]);
                Err(Failure::Unreachable)
            }
        }
    }

    fn request(&self, id: &Identity) -> Step<Challenge> {
        let Ok(doc) = enroll::request_emit(id) else {
            return Err(fail(
                Failure::Protocol,
                b"the request does not fit its limit",
            ));
        };
        let body = self.post(b"/v1/enroll", &doc, CHALLENGE_MAX)?;
        enroll::challenge_parse(&body)
            .map_err(|_| fail(Failure::Protocol, b"the service's reply is no challenge"))
    }

    fn answer(&self, challenge: &Challenge) -> Step<EnrollResult> {
        let evidence = enroll_evidence(challenge)?;
        let Ok(doc) = enroll::answer_emit(&challenge.session, &evidence) else {
            return Err(fail(
                Failure::Protocol,
                b"the answer does not fit its limit",
            ));
        };
        drop(evidence);
        let body = self.post(b"/v1/enroll/answer", &doc, RESULT_MAX)?;
        match enroll::result_parse(&body) {
            Ok(result) if result.enrolled => Ok(result),
            _ => Err(fail(Failure::Protocol, b"the service's reply is no result")),
        }
    }

    fn once(&self, id: &Identity) -> Step<EnrollResult> {
        let challenge = self.request(id)?;
        let result = self.answer(&challenge)?;
        if result.ak_name != Some(id.ak_name) {
            return Err(fail(
                Failure::Protocol,
                b"the service enrolled another attestation key",
            ));
        }
        Ok(result)
    }
}

/// The evidence that answers the challenge, with the credential in it.
fn enroll_evidence(challenge: &Challenge) -> Step<Vec<u8>> {
    // SAFETY: the journal of the runtime's state, this thread's, which
    // nothing else touches while attest reads it, or none.
    let update = unsafe { image_runtime::update_context().as_ref() };
    match evidence_config(
        &challenge.nonce,
        PCR_DEFAULT,
        Some(&challenge.challenge),
        update,
    ) {
        Ok(doc) => Ok(doc),
        Err(err) if err == -EKEYREJECTED => Err(fail(
            Failure::Refused,
            b"the TPM refused the challenge; the service made it for another attestation key or endorsement key",
        )),
        Err(err) => {
            error(&[
                b"attest enroll: evidence failed: ",
                strerr(-err),
                b" (",
                Failure::NotReady.name(),
                b")",
            ]);
            Err(Failure::NotReady)
        }
    }
}

/// Whether the marker says this key is enrolled with this service, into
/// the tenant of this token: a target moved to another tenant enrolls
/// again.
fn enroll_recorded(cfg: &Config, id: &Identity, tenant_digest: &[u8; TENANT_DIGEST_LEN]) -> bool {
    enroll::marker_read().is_ok_and(|marker| {
        marker.ak_name == id.ak_name
            && marker.url == crate::text::cstr(&cfg.enroll_url)
            && !memneq_explicit(&marker.tenant_digest, tenant_digest)
    })
}

fn enroll_record(
    cfg: &Config,
    result: &EnrollResult,
    tenant_digest: &[u8; TENANT_DIGEST_LEN],
) -> Result<(), c_int> {
    let marker = Marker {
        ak_name: result.ak_name.unwrap_or([0; NAME_LEN]),
        node_id: result.node_id.clone(),
        url: crate::text::cstr(&cfg.enroll_url).to_vec(),
        tenant_digest: *tenant_digest,
    };
    let ret =
        enroll::marker_emit(&marker).and_then(|text| seal::write_file(MARKER_PATH, &text, 0o644));
    if let Err(err) = ret {
        error(&[
            b"attest enroll: enrolled, but ",
            MARKER_PATH,
            b" was not written: ",
            strerr(-err),
        ]);
    }
    ret
}

/// The authority enroll.ca_file names, when it names one. With a config
/// image active it is read from the image: the image is signed, and a
/// path is root's to mount over.
fn enroll_authority_read(cfg: &Config) -> Result<Option<X509>, ()> {
    let ca = CStr::from_bytes_until_nul(&cfg.enroll_ca_file).unwrap_or(c"");
    if ca.is_empty() {
        return Ok(None);
    }
    keys::read_authority(ca).map(Some).map_err(|err| {
        let from: &[u8] = if image_config::active() {
            b" from the config image"
        } else {
            b""
        };
        error(&[
            b"attest enroll: enroll.ca_file ",
            ca.to_bytes(),
            b" cannot be read",
            from,
            b": ",
            strerr(-err),
        ]);
    })
}

/// The token tenant.token_file names, read as enroll.ca_file is, or none
/// when it is unset: whether a key enrolls without one is the service's
/// to decide.
fn enroll_tenant_read(cfg: &Config, id: &mut Identity) -> Result<(), c_int> {
    let path = CStr::from_bytes_until_nul(&cfg.tenant_token_file).unwrap_or(c"");
    if path.is_empty() {
        return Ok(());
    }
    match tenant::token_read(path) {
        Ok(token) => {
            id.tenant_token = token;
            Ok(())
        }
        Err(err) => {
            let from: &[u8] = if image_config::active() {
                b" from the config image"
            } else {
                b""
            };
            let why = if err == -EINVAL {
                &b"it holds no tenant token"[..]
            } else {
                strerr(-err)
            };
            error(&[
                b"attest enroll: tenant.token_file ",
                path.to_bytes(),
                b" cannot be read",
                from,
                b": ",
                why,
            ]);
            Err(err)
        }
    }
}

/// The exit status of a failed enrollment. A refusal, a broken exchange,
/// invalid settings and a token file that holds no token come back the
/// same until the operator changes something, so they exit with
/// EXIT_FINAL, which shirudo-enroll.service does not restart on; a TPM
/// that is not ready or a service that does not answer can pass on the
/// next try.
const EXIT_FINAL: c_int = 3;

fn exit_of(failure: Failure) -> c_int {
    if matches!(failure, Failure::Refused | Failure::Protocol) {
        EXIT_FINAL
    } else {
        1
    }
}

/// The exchange with the service, with the token `id` holds.
fn enroll_exchange(cfg: &Config, id: &Identity) -> Result<EnrollResult, c_int> {
    let Ok(ca) = enroll_authority_read(cfg) else {
        return Err(1);
    };
    let service = Service { cfg, ca };
    let mut ret = service.once(id);
    if ret == Err(Failure::Again) {
        ret = service.once(id);
    }
    match ret {
        Ok(result) => Ok(result),
        Err(Failure::Again) => Err(exit_of(fail(
            Failure::Unreachable,
            b"the service lost the session twice",
        ))),
        Err(failure) => Err(exit_of(failure)),
    }
}

/// Enrolls with the token `id` holds, unless the marker says it is
/// enrolled.
fn enroll_with_token(cfg: &Config, id: &mut Identity, force: bool) -> c_int {
    let Ok(tenant_digest) = enroll::tenant_digest(&id.tenant_token) else {
        return 1;
    };
    if !force && enroll_recorded(cfg, id, &tenant_digest) {
        return 0;
    }
    if let Err(failure) = enroll_identify(cfg, id) {
        return exit_of(failure);
    }
    let mut result = match enroll_exchange(cfg, id) {
        Ok(result) => result,
        Err(code) => return code,
    };
    if enroll_record(cfg, &result, &tenant_digest).is_err() {
        return 1;
    }
    crate::text::sanitize(&mut result.node_id, false);
    crate::log::info(&[&b"attest enroll: enrolled as "[..], &result.node_id].concat());
    0
}

/// The token goes with the identity, which the allocator scrubs when it
/// is freed.
fn enroll(cfg: &Config, force: bool) -> c_int {
    let mut id = Identity::default();
    if enroll_ak(&mut id).is_err() {
        return 1;
    }
    match enroll_tenant_read(cfg, &mut id) {
        Err(err) if err == -EINVAL => EXIT_FINAL,
        Err(_) => 1,
        Ok(()) => enroll_with_token(cfg, &mut id, force),
    }
}

/// `shirudo attest enroll` on `args`, `attest` first.
pub(super) fn cmd_enroll(args: &[&CStr], help: &'static Help) -> c_int {
    let mut p = OptParser::new(c"attest enroll", &ENROLL_OPTS, Some(help), args, 2);
    let mut force = false;

    loop {
        match p.next() {
            OPT_END => break,
            ENROLL_FORCE => force = true,
            OPT_ARG => {
                p.usage_arg(b"unexpected argument ");
                return EXIT_USAGE;
            }
            OPT_DONE => return 0,
            _ => return EXIT_USAGE,
        }
    }
    let mut cfg = Scrubbed::new();
    let ret = config::load(&mut cfg);
    if ret != 0 {
        error(&[b"attest enroll: settings: ", strerr(-ret)]);
        return 1;
    }
    if !cfg.enroll_valid {
        error(&[b"attest enroll: the enroll settings are invalid; see shirudo config"]);
        return EXIT_FINAL;
    }
    if cfg.enroll_url[0] == 0 {
        return 0;
    }
    if !cfg.tenant_valid {
        error(&[b"attest enroll: the tenant settings are invalid; see shirudo config"]);
        return EXIT_FINAL;
    }
    enroll(&cfg, force)
}
