// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The four messages of the enrollment protocol. Everything a node sends
//! is an unauthenticated claim, so both parsers refuse what they do not
//! know: an unknown key, a key given twice, a value in another spelling.

use std::fmt;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;

use crate::runtime::strict;
use zeroize::Zeroizing;

use super::policy::is_instance_id;
use crate::runtime::{hex, tpm};
use crate::tenant::is_tenant_token;

pub const REQUEST_SCHEMA: &str = "shirudo.enroll.request/1";
pub const CHALLENGE_SCHEMA: &str = "shirudo.enroll.challenge/1";
pub const ANSWER_SCHEMA: &str = "shirudo.enroll.answer/1";
pub const RESULT_SCHEMA: &str = "shirudo.enroll.result/1";

/// An EK certificate is about 1.5 KiB.
pub const REQUEST_MAX: usize = 8 * 1024;
/// JSON_MAX_BYTES of util/json.h, the most an evidence document takes,
/// with room for the schema and the session around it.
pub const ANSWER_MAX: usize = 8 * 1024 * 1024 + SESSION_MAX + 128;
/// ATTEST_CHALLENGE_MAX of util/attest.h.
pub const CHALLENGE_MAX: usize = 16 * 1024;
/// A session token in base64url.
pub const SESSION_MAX: usize = 1024;
/// EK_CERT_MAX of util/attest.c, in base64.
const EK_CERTIFICATE_B64_MAX: usize = 4096_usize.div_ceil(3) * 4;

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Provider {
    Aws,
    Tpm,
}

impl Provider {
    pub fn as_str(self) -> &'static str {
        match self {
            Provider::Aws => "aws",
            Provider::Tpm => "tpm",
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InstanceRef {
    id: String,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EkClaim {
    /// `rsa` or `ecc`.
    #[serde(rename = "type")]
    pub kind: String,
    /// The TPMT_PUBLIC bytes in hex.
    pub public: String,
    pub name: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRequest {
    schema: String,
    provider: Provider,
    ak_name: String,
    tenant_token: TenantToken,
    #[serde(default, deserialize_with = "strict::present")]
    instance: Option<InstanceRef>,
    #[serde(default, deserialize_with = "strict::present")]
    ek: Option<EkClaim>,
    #[serde(default, deserialize_with = "strict::present")]
    ek_certificate: Option<String>,
}

/// What a node claims to be.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Claim {
    Aws { instance_id: String },
    Tpm { ek: EkClaim, ek_certificate: String },
}

/// The token of the tenant a node enrolls into. It is a secret every
/// node of the tenant holds, so it is wiped when dropped and never
/// formatted.
#[derive(Clone, Deserialize, PartialEq, Eq)]
#[serde(transparent)]
pub struct TenantToken(pub Zeroizing<String>);

impl fmt::Debug for TenantToken {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("TenantToken(..)")
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    pub ak_name: String,
    pub tenant_token: TenantToken,
    pub claim: Claim,
}

impl Request {
    pub fn provider(&self) -> Provider {
        match self.claim {
            Claim::Aws { .. } => Provider::Aws,
            Claim::Tpm { .. } => Provider::Tpm,
        }
    }
}

/// True for standard base64 with its padding, of at most `max`
/// characters, that decodes to at least one byte.
fn is_base64(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && STANDARD.decode(s).is_ok_and(|bytes| !bytes.is_empty())
}

/// Parses an enrollment request. The error says what is wrong, for the
/// service's log, never for the reply.
pub fn parse_request(body: &[u8]) -> Result<Request, String> {
    if body.len() > REQUEST_MAX {
        return Err("larger than a request".into());
    }
    let raw: RawRequest = serde_json::from_slice(body).map_err(|e| e.to_string())?;
    if raw.schema != REQUEST_SCHEMA {
        return Err("not a shirudo.enroll.request/1".into());
    }
    if !tpm::is_name(&raw.ak_name) {
        return Err("ak_name is not 000b and 64 lowercase hex digits".into());
    }
    if !is_tenant_token(&raw.tenant_token.0) {
        return Err("tenant_token is not 22 to 256 characters of a bearer token".into());
    }
    let claim = match (raw.provider, raw.instance, raw.ek, raw.ek_certificate) {
        (Provider::Aws, Some(instance), None, None) => {
            if !is_instance_id(&instance.id) {
                return Err("instance.id is not an instance ID".into());
            }
            Claim::Aws {
                instance_id: instance.id,
            }
        }
        (Provider::Aws, ..) => {
            return Err("an aws request carries instance and neither ek nor ek_certificate".into());
        }
        (Provider::Tpm, None, Some(ek), Some(ek_certificate)) => {
            if ek.kind != "rsa" && ek.kind != "ecc-p384" {
                return Err("ek.type is neither rsa nor ecc-p384".into());
            }
            if !hex::is_hex(&ek.public) || ek.public.len() > 2 * tpm::PUBLIC_MAX {
                return Err("ek.public is not at most 512 bytes of lowercase hex".into());
            }
            if !tpm::is_ek_name(&ek.name) {
                return Err("ek.name is not the name of an endorsement key".into());
            }
            if !is_base64(&ek_certificate, EK_CERTIFICATE_B64_MAX) {
                return Err("ek_certificate is not base64 of at most 4096 bytes".into());
            }
            Claim::Tpm { ek, ek_certificate }
        }
        (Provider::Tpm, ..) => {
            return Err("a tpm request carries ek and ek_certificate and no instance".into());
        }
    };
    Ok(Request {
        ak_name: raw.ak_name,
        tenant_token: raw.tenant_token,
        claim,
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAnswer<'a> {
    schema: String,
    session: String,
    #[serde(borrow)]
    evidence: &'a RawValue,
}

/// An answer: the session token as the node got it, and its evidence
/// document byte for byte, as shirudo attest verify will read it.
#[derive(Debug, PartialEq, Eq)]
pub struct Answer<'a> {
    pub session: String,
    pub evidence: &'a str,
}

pub fn parse_answer(body: &[u8]) -> Result<Answer<'_>, String> {
    if body.len() > ANSWER_MAX {
        return Err("larger than an answer".into());
    }
    let raw: RawAnswer = serde_json::from_slice(body).map_err(|e| e.to_string())?;
    if raw.schema != ANSWER_SCHEMA {
        return Err("not a shirudo.enroll.answer/1".into());
    }
    if raw.session.is_empty()
        || raw.session.len() > SESSION_MAX
        || !raw
            .session
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err("session is not at most 1 KiB of base64url".into());
    }
    let evidence = raw.evidence.get();
    if !evidence.starts_with('{') {
        return Err("evidence is not an object".into());
    }
    Ok(Answer {
        session: raw.session,
        evidence,
    })
}

#[derive(Deserialize)]
struct PeekName {
    name: Option<String>,
}

#[derive(Deserialize)]
struct PeekEk {
    public: Option<String>,
}

#[derive(Deserialize)]
struct RawPeek {
    nonce: Option<String>,
    ak: Option<PeekName>,
    ek: Option<PeekEk>,
    ek_certificate: Option<String>,
    boot_id: Option<String>,
}

/// What the service reads from an evidence document itself. Only the
/// nonce and the AK name decide anything, and only to turn junk away
/// before a command runs: shirudo attest verify checks the document.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Evidence {
    pub nonce: String,
    pub ak_name: String,
    pub ek_public: String,
    pub ek_certificate: String,
    pub boot_id: String,
}

/// Reads those fields. A document that lacks one, or gives one twice or
/// as another type, yields an empty value, which matches no session.
pub fn peek_evidence(evidence: &str) -> Evidence {
    let Ok(raw) = serde_json::from_str::<RawPeek>(evidence) else {
        return Evidence::default();
    };
    // The record keeps these as the node wrote them, so bound them to
    // what the columns are for.
    let boot_id = raw
        .boot_id
        .filter(|id| id.len() <= 64 && id.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-'))
        .unwrap_or_default();
    let ek_public = raw
        .ek
        .and_then(|ek| ek.public)
        .filter(|public| hex::is_hex(public) && public.len() <= 2 * tpm::PUBLIC_MAX)
        .unwrap_or_default();
    let ek_certificate = raw
        .ek_certificate
        .filter(|cert| is_base64(cert, EK_CERTIFICATE_B64_MAX))
        .unwrap_or_default();
    Evidence {
        nonce: raw.nonce.unwrap_or_default(),
        ak_name: raw.ak.and_then(|ak| ak.name).unwrap_or_default(),
        ek_public,
        ek_certificate,
        boot_id,
    }
}

#[derive(Serialize)]
pub struct Challenge<'a> {
    pub schema: &'static str,
    pub nonce: &'a str,
    pub session: &'a str,
    pub challenge: &'a RawValue,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Reason {
    Policy,
    Verify,
    Rebound,
    Expired,
}

impl Reason {
    pub fn as_str(self) -> &'static str {
        match self {
            Reason::Policy => "policy",
            Reason::Verify => "verify",
            Reason::Rebound => "rebound",
            Reason::Expired => "expired",
        }
    }
}

#[derive(Serialize)]
pub struct EnrollResult<'a> {
    pub schema: &'static str,
    /// `enrolled` or `refused`.
    pub status: &'static str,
    pub ak_name: &'a str,
    pub node_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<Reason>,
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN: &str = "c2hpcnVkby10ZW5hbnQtdG9rZW4";

    fn ak() -> String {
        format!("000b{}", "a".repeat(64))
    }

    fn aws(extra: &str) -> String {
        format!(
            r#"{{"schema":"shirudo.enroll.request/1","provider":"aws","ak_name":"{}","tenant_token":"{TOKEN}","instance":{{"id":"i-0123456789abcdef0"}}{extra}}}"#,
            ak()
        )
    }

    fn tpm_with(kind: &str, public: &str, name: &str, cert: &str) -> String {
        format!(
            r#"{{"schema":"shirudo.enroll.request/1","provider":"tpm","ak_name":"{}","tenant_token":"{TOKEN}","ek":{{"type":"{kind}","public":"{public}","name":"{name}"}},"ek_certificate":"{cert}"}}"#,
            ak()
        )
    }

    fn ek_name() -> String {
        format!("000c{}", "e".repeat(96))
    }

    #[test]
    fn an_aws_request_parses() {
        let request = parse_request(aws("").as_bytes()).unwrap();
        assert_eq!(request.ak_name, ak());
        assert_eq!(*request.tenant_token.0, TOKEN);
        assert!(!format!("{request:?}").contains(TOKEN));
        assert_eq!(request.provider(), Provider::Aws);
        assert_eq!(
            request.claim,
            Claim::Aws {
                instance_id: "i-0123456789abcdef0".into()
            }
        );
    }

    #[test]
    fn a_tpm_request_parses() {
        let doc = tpm_with("ecc-p384", "0023000c", &ek_name(), "QUJD");
        let request = parse_request(doc.as_bytes()).unwrap();
        assert_eq!(request.provider(), Provider::Tpm);
        let Claim::Tpm { ek, ek_certificate } = request.claim else {
            panic!("not a tpm claim");
        };
        assert_eq!(ek.kind, "ecc-p384");
        assert_eq!(ek.public, "0023000c");
        assert_eq!(ek_certificate, "QUJD");

        // The RSA key of a TPM that has a certificate for no other.
        let rsa = format!("000b{}", "e".repeat(64));
        let doc = tpm_with("rsa", "0001000b", &rsa, "QUJD");
        let request = parse_request(doc.as_bytes()).unwrap();
        let Claim::Tpm { ek, .. } = request.claim else {
            panic!("not a tpm claim");
        };
        assert_eq!((ek.kind.as_str(), ek.name), ("rsa", rsa));
    }

    #[test]
    fn a_request_is_refused_for_what_it_does_not_know() {
        let good = aws("");
        for bad in [
            aws(r#","region":"eu-central-1""#),
            aws(r#","ek_certificate":"QUJD""#),
            aws(r#","ek":{"type":"rsa","public":"00","name":"x"}"#),
            aws(r#","instance":{"id":"i-0123456789abcdef0"}"#),
            aws(r#","ek":null"#),
            good.replace(r#"{"id":"i-0123456789abcdef0"}"#, "null"),
            good.replace(
                r#""id":"i-0123456789abcdef0""#,
                r#""id":"i-0123456789abcdef0","region":"x""#,
            ),
            good.replace("request/1", "request/2"),
            good.replace(r#""provider":"aws""#, r#""provider":"gcp""#),
            good.replace(r#""provider":"aws""#, r#""provider":"AWS""#),
            good.replace(r#""provider":"aws""#, r#""provider":"tpm""#),
            good.replace("000ba", "000Ba"),
            good.replace("000ba", "000ca"),
            good.replace(&ak(), &ak()[..66]),
            good.replace("i-0123456789abcdef0", "i-0123456789abcdef0; rm"),
            good.replace("i-0123456789abcdef0", "i-123"),
            good.replace(r#""i-0123456789abcdef0""#, "7"),
            good.replace(r#""schema":"shirudo.enroll.request/1","#, ""),
            good.replace(&format!(r#""tenant_token":"{TOKEN}","#), ""),
            good.replace(&format!(r#""{TOKEN}""#), "null"),
            good.replace(TOKEN, &TOKEN[..21]),
            good.replace(TOKEN, &"A".repeat(257)),
            good.replace(TOKEN, "c2hpcnVkby10ZW5hbnQtdG9r ZW4"),
            good.replace(TOKEN, "c2hpcnVkby10ZW5hbnQtdG9r\\nZW4"),
            good.replace(
                &format!(r#""tenant_token":"{TOKEN}","#),
                &format!(r#""tenant_token":"{TOKEN}","tenant_token":"{TOKEN}","#),
            ),
            format!("{good}{good}"),
            format!("[{good}]"),
            String::new(),
            "null".into(),
        ] {
            assert!(parse_request(bad.as_bytes()).is_err(), "{bad}");
        }
        assert!(parse_request(&[0xff, 0xfe]).is_err());
    }

    #[test]
    fn a_tpm_request_is_checked_field_by_field() {
        let name = ek_name();
        for bad in [
            tpm_with("dsa", "0023000c", &name, "QUJD"),
            tpm_with("ecc-p384", "0023000C", &name, "QUJD"),
            tpm_with("ecc-p384", "0023000", &name, "QUJD"),
            tpm_with("ecc-p384", "", &name, "QUJD"),
            tpm_with("ecc-p384", &"00".repeat(513), &name, "QUJD"),
            tpm_with("ecc-p384", "0023000c", "000b", "QUJD"),
            tpm_with("ecc-p384", "0023000c", &name, ""),
            tpm_with("ecc-p384", "0023000c", &name, "QUJ"),
            tpm_with("ecc-p384", "0023000c", &name, "QU-D"),
            tpm_with("ecc-p384", "0023000c", &name, "QUI"),
            tpm_with("ecc-p384", "0023000c", &name, "QU=D"),
            tpm_with("ecc-p384", "0023000c", &name, "===="),
            tpm_with("ecc-p384", "0023000c", &name, &"A".repeat(5468)),
            tpm_with("ecc-p384", "0023000c", &name, "QUJD")
                .replace(r#","ek_certificate":"QUJD""#, ""),
            tpm_with("ecc-p384", "0023000c", &name, "QUJD")
                .replace(r#""ek_certificate":"QUJD""#, r#""ek_certificate":null"#),
            tpm_with("ecc-p384", "0023000c", &name, "QUJD").replace(
                r#""ek":{"#,
                r#""instance":{"id":"i-0123456789abcdef0"},"ek":{"#,
            ),
            tpm_with("ecc-p384", "0023000c", &name, "QUJD").replace(
                r#""type":"ecc-p384","#,
                r#""type":"ecc-p384","type":"rsa","#,
            ),
        ] {
            assert!(parse_request(bad.as_bytes()).is_err(), "{bad}");
        }
        let largest = tpm_with("rsa", &"00".repeat(512), &name, &"A".repeat(5464));
        assert!(parse_request(largest.as_bytes()).is_ok());
    }

    #[test]
    fn a_request_over_the_cap_is_refused() {
        let padded = format!("{}{}", aws(""), " ".repeat(REQUEST_MAX));
        assert!(parse_request(padded.as_bytes()).is_err());
    }

    fn answer(session: &str, evidence: &str) -> String {
        format!(
            r#"{{"schema":"shirudo.enroll.answer/1","session":"{session}","evidence":{evidence}}}"#
        )
    }

    #[test]
    fn an_answer_keeps_its_evidence_byte_for_byte() {
        let evidence = r#"{"nonce":"00", "ak" : {"name":"x"},"more":[1,2,{"a":null}]}"#;
        let doc = answer("abc-_09", evidence);
        let parsed = parse_answer(doc.as_bytes()).unwrap();
        assert_eq!(parsed.session, "abc-_09");
        assert_eq!(parsed.evidence, evidence);
    }

    #[test]
    fn an_answer_is_refused_for_what_it_does_not_know() {
        let good = answer("abc", "{}");
        for bad in [
            good.replace("answer/1", "answer/2"),
            good.replace(r#""session":"abc","#, ""),
            good.replace(
                r#""session":"abc","#,
                r#""session":"abc","credential":"00","#,
            ),
            good.replace(r#""session":"abc","#, r#""session":"abc","session":"abc","#),
            answer("", "{}"),
            answer("a+b", "{}"),
            answer("a=", "{}"),
            answer(&"a".repeat(SESSION_MAX + 1), "{}"),
            answer("abc", "[]"),
            answer("abc", "null"),
            answer("abc", r#""{}""#),
            answer("abc", "{"),
            format!("{good} {good}"),
        ] {
            assert!(parse_answer(bad.as_bytes()).is_err(), "{bad}");
        }
        assert!(parse_answer(answer(&"a".repeat(SESSION_MAX), "{}").as_bytes()).is_ok());
    }

    #[test]
    fn the_fields_of_an_evidence_document() {
        let doc = r#"{"schema":1,"boot_id":"0f0e-11","nonce":"aa","ak":{"public":"00","name":"000b11"},
            "ek":{"type":"rsa","public":"0001000b","name":"000b22"},"ek_certificate":"QUJD","logs":{}}"#;
        assert_eq!(
            peek_evidence(doc),
            Evidence {
                nonce: "aa".into(),
                ak_name: "000b11".into(),
                ek_public: "0001000b".into(),
                ek_certificate: "QUJD".into(),
                boot_id: "0f0e-11".into(),
            }
        );
    }

    #[test]
    fn evidence_that_cannot_match_a_session() {
        for junk in [
            "{}",
            r#"{"nonce":7,"ak":{"name":"x"}}"#,
            r#"{"nonce":"aa","nonce":"bb","ak":{"name":"x"}}"#,
            r#"{"nonce":"aa","ak":"x"}"#,
        ] {
            let seen = peek_evidence(junk);
            assert!(seen.nonce.is_empty() || seen.ak_name.is_empty(), "{junk}");
        }
        // What the record would keep is bounded to its form.
        let odd = r#"{"nonce":"aa","ak":{"name":"x"},"boot_id":"<script>","ek":{"public":"XYZ"},"ek_certificate":null}"#;
        let seen = peek_evidence(odd);
        assert_eq!(seen.nonce, "aa");
        assert_eq!((seen.boot_id.as_str(), seen.ek_public.as_str()), ("", ""));
        assert_eq!(seen.ek_certificate, "");
    }

    #[test]
    fn results_and_challenges_are_written_as_documented() {
        let enrolled = EnrollResult {
            schema: RESULT_SCHEMA,
            status: "enrolled",
            ak_name: "000b",
            node_id: "n",
            reason: None,
        };
        assert_eq!(
            serde_json::to_string(&enrolled).unwrap(),
            r#"{"schema":"shirudo.enroll.result/1","status":"enrolled","ak_name":"000b","node_id":"n"}"#
        );
        let refused = EnrollResult {
            status: "refused",
            reason: Some(Reason::Rebound),
            ..enrolled
        };
        assert!(
            serde_json::to_string(&refused)
                .unwrap()
                .ends_with(r#""reason":"rebound"}"#)
        );
        let doc = RawValue::from_string(r#"{"kind":"shirudo-credential"}"#.into()).unwrap();
        let challenge = Challenge {
            schema: CHALLENGE_SCHEMA,
            nonce: "aa",
            session: "tok",
            challenge: &doc,
        };
        assert_eq!(
            serde_json::to_string(&challenge).unwrap(),
            r#"{"schema":"shirudo.enroll.challenge/1","nonce":"aa","session":"tok","challenge":{"kind":"shirudo-credential"}}"#
        );
    }
}
