// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The session token: what the service decided about a request, sealed
//! with the challenge's credential and handed to the node, which sends
//! it back with its answer. The service keeps no table of challenges.
//!
//! A token is ChaCha20-Poly1305 under a key drawn at start and held only
//! in memory, so a restart makes every outstanding token unreadable. It
//! is a random 96-bit nonce, then the ciphertext and its tag, in
//! base64url, at most 1 KiB.

use std::fmt;

use aws_lc_rs::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, NONCE_LEN, Nonce, UnboundKey};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use zeroize::{Zeroize, Zeroizing};

use super::proto::{Provider, SESSION_MAX};
use crate::runtime::hex;

/// Bound into every token, so that a later layout cannot be read as
/// this one.
const AAD: &[u8] = b"shirudo.enroll.session/1";
const TAG_LEN: usize = 16;
const NAME_LEN: usize = 34;
/// The name of the P-384 endorsement key, a SHA-384.
const EK_NAME_LEN: usize = 50;
const SECRET_LEN: usize = 32;

/// What a token seals. Names, the nonce and the credential are lowercase
/// hex, as the rest of the service holds them.
#[derive(Clone, PartialEq, Eq)]
pub struct Session {
    pub provider: Provider,
    /// The instance ID (`aws`) or the EK name (`tpm`).
    pub subject: String,
    /// Empty on `tpm`.
    pub region: String,
    pub ak_name: String,
    pub ek_name: String,
    pub node_id: String,
    pub source: String,
    /// The tenant the node enrolls into.
    pub tenant: String,
    /// The account and the image EC2 gave for the instance, for the
    /// record. Empty on `tpm`.
    pub account: String,
    pub image_id: String,
    pub nonce: String,
    pub credential: Zeroizing<String>,
    /// Seconds since the epoch.
    pub expires: u64,
}

// The credential stays out of anything that formats a session.
impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.debug_struct("Session")
            .field("provider", &self.provider)
            .field("subject", &self.subject)
            .field("region", &self.region)
            .field("ak_name", &self.ak_name)
            .field("ek_name", &self.ek_name)
            .field("node_id", &self.node_id)
            .field("source", &self.source)
            .field("tenant", &self.tenant)
            .field("account", &self.account)
            .field("image_id", &self.image_id)
            .field("nonce", &self.nonce)
            .field("expires", &self.expires)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum TokenError {
    /// A field is not in the form a token holds.
    Field(&'static str),
    /// The sealed token would be longer than 1 KiB.
    TooLong,
    /// Not a token this key sealed: changed, cut, or from another
    /// instance.
    Unreadable,
    Expired,
    Random,
}

pub struct TokenKey(LessSafeKey);

fn put_fixed(
    out: &mut Vec<u8>,
    what: &'static str,
    value: &str,
    len: usize,
) -> Result<(), TokenError> {
    let mut bytes = Zeroizing::new(hex::decode(value).ok_or(TokenError::Field(what))?);
    if bytes.len() != len {
        return Err(TokenError::Field(what));
    }
    out.extend_from_slice(&bytes);
    bytes.zeroize();
    Ok(())
}

/// An endorsement key's name, of the one length or the other, behind
/// its length.
fn put_ek_name(out: &mut Vec<u8>, value: &str) -> Result<(), TokenError> {
    let what = "ek_name";
    let bytes = hex::decode(value).ok_or(TokenError::Field(what))?;
    if bytes.len() != NAME_LEN && bytes.len() != EK_NAME_LEN {
        return Err(TokenError::Field(what));
    }
    // Either length fits a byte.
    out.push(bytes.len() as u8);
    out.extend_from_slice(&bytes);
    Ok(())
}

fn put_text(out: &mut Vec<u8>, what: &'static str, value: &str) -> Result<(), TokenError> {
    let len = u16::try_from(value.len()).map_err(|_| TokenError::Field(what))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(value.as_bytes());
    Ok(())
}

/// Reads a sealed layout back. Every read is bounds checked: the bytes
/// are authentic, but a short one must not panic.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], TokenError> {
        if self.0.len() < n {
            return Err(TokenError::Unreadable);
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }

    fn text(&mut self) -> Result<String, TokenError> {
        let len = self.take(2)?;
        let len = usize::from(u16::from_be_bytes([len[0], len[1]]));
        String::from_utf8(self.take(len)?.to_vec()).map_err(|_| TokenError::Unreadable)
    }
}

impl TokenKey {
    /// Draws a fresh key.
    pub fn generate() -> Result<TokenKey, TokenError> {
        let mut key = Zeroizing::new([0u8; 32]);
        aws_lc_rs::rand::fill(key.as_mut()).map_err(|_| TokenError::Random)?;
        Ok(TokenKey::from_bytes(&key))
    }

    fn from_bytes(key: &[u8; 32]) -> TokenKey {
        // The length is the algorithm's, so this cannot fail.
        let key =
            UnboundKey::new(&CHACHA20_POLY1305, key).expect("a 32-byte ChaCha20-Poly1305 key");
        TokenKey(LessSafeKey::new(key))
    }

    /// Seals a session into a token.
    pub fn seal(&self, session: &Session) -> Result<String, TokenError> {
        let mut plain = Zeroizing::new(Vec::with_capacity(512));
        plain.push(match session.provider {
            Provider::Aws => 1,
            Provider::Tpm => 2,
        });
        plain.extend_from_slice(&session.expires.to_be_bytes());
        put_fixed(&mut plain, "ak_name", &session.ak_name, NAME_LEN)?;
        put_ek_name(&mut plain, &session.ek_name)?;
        put_fixed(&mut plain, "nonce", &session.nonce, SECRET_LEN)?;
        put_fixed(&mut plain, "credential", &session.credential, SECRET_LEN)?;
        put_text(&mut plain, "subject", &session.subject)?;
        put_text(&mut plain, "region", &session.region)?;
        put_text(&mut plain, "node_id", &session.node_id)?;
        put_text(&mut plain, "source", &session.source)?;
        put_text(&mut plain, "tenant", &session.tenant)?;
        put_text(&mut plain, "account", &session.account)?;
        put_text(&mut plain, "image_id", &session.image_id)?;

        let sealed_len = NONCE_LEN + plain.len() + TAG_LEN;
        if sealed_len.div_ceil(3) * 4 > SESSION_MAX {
            return Err(TokenError::TooLong);
        }
        // A random nonce is safe here: the key lives for one run of the
        // service, far short of the 2^32 tokens where a repeat under
        // one key becomes likely.
        let mut nonce = [0u8; NONCE_LEN];
        aws_lc_rs::rand::fill(&mut nonce).map_err(|_| TokenError::Random)?;
        let mut sealed = Zeroizing::new(Vec::with_capacity(sealed_len));
        sealed.extend_from_slice(&nonce);
        let mut body = std::mem::take(&mut *plain);
        let result = self.0.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(AAD),
            &mut body,
        );
        if result.is_err() {
            body.zeroize();
            return Err(TokenError::Random);
        }
        sealed.extend_from_slice(&body);
        let token = URL_SAFE_NO_PAD.encode(&*sealed);
        debug_assert!(token.len() <= SESSION_MAX);
        Ok(token)
    }

    /// Opens a token and checks that it has not expired at `now`,
    /// seconds since the epoch.
    pub fn open(&self, token: &str, now: u64) -> Result<Session, TokenError> {
        if token.len() > SESSION_MAX {
            return Err(TokenError::Unreadable);
        }
        let mut sealed = URL_SAFE_NO_PAD
            .decode(token)
            .map_err(|_| TokenError::Unreadable)?;
        if sealed.len() < NONCE_LEN + TAG_LEN {
            return Err(TokenError::Unreadable);
        }
        let (nonce, body) = sealed.split_at_mut(NONCE_LEN);
        let nonce = Nonce::try_assume_unique_for_key(nonce).map_err(|_| TokenError::Unreadable)?;
        let plain = self
            .0
            .open_in_place(nonce, Aad::from(AAD), body)
            .map_err(|_| TokenError::Unreadable)?;
        let session = Self::read(plain);
        plain.zeroize();
        let session = session?;
        if now >= session.expires {
            return Err(TokenError::Expired);
        }
        Ok(session)
    }

    fn read(plain: &[u8]) -> Result<Session, TokenError> {
        let mut r = Reader(plain);
        let provider = match r.take(1)?[0] {
            1 => Provider::Aws,
            2 => Provider::Tpm,
            _ => return Err(TokenError::Unreadable),
        };
        let expires = r.take(8)?;
        let expires = u64::from_be_bytes(expires.try_into().map_err(|_| TokenError::Unreadable)?);
        let ak_name = hex::encode(r.take(NAME_LEN)?);
        let ek_name_len = usize::from(r.take(1)?[0]);
        if ek_name_len != NAME_LEN && ek_name_len != EK_NAME_LEN {
            return Err(TokenError::Unreadable);
        }
        let ek_name = hex::encode(r.take(ek_name_len)?);
        let nonce = hex::encode(r.take(SECRET_LEN)?);
        let credential = Zeroizing::new(hex::encode(r.take(SECRET_LEN)?));
        let subject = r.text()?;
        let region = r.text()?;
        let node_id = r.text()?;
        let source = r.text()?;
        let tenant = r.text()?;
        let account = r.text()?;
        let image_id = r.text()?;
        if !r.0.is_empty() {
            return Err(TokenError::Unreadable);
        }
        Ok(Session {
            provider,
            subject,
            region,
            ak_name,
            ek_name,
            node_id,
            source,
            tenant,
            account,
            image_id,
            nonce,
            credential,
            expires,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enroll::policy::SOURCE_MAX;
    use crate::tenant::NODE_ID_MAX;

    fn session() -> Session {
        Session {
            provider: Provider::Aws,
            subject: "i-0123456789abcdef0".into(),
            region: "eu-central-1".into(),
            ak_name: format!("000b{}", "a".repeat(64)),
            ek_name: format!("000b{}", "e".repeat(64)),
            node_id: "i-0123456789abcdef0".into(),
            source: "aws:123456789012".into(),
            tenant: "acme".into(),
            account: "123456789012".into(),
            image_id: "ami-0123456789abcdef0".into(),
            nonce: "11".repeat(32),
            credential: Zeroizing::new("c7".repeat(32)),
            expires: 1000,
        }
    }

    #[test]
    fn round_trip() {
        let key = TokenKey::generate().unwrap();
        let token = key.seal(&session()).unwrap();
        assert!(token.len() <= SESSION_MAX);
        assert!(
            token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        );
        assert_eq!(key.open(&token, 999).unwrap(), session());

        let tpm = Session {
            provider: Provider::Tpm,
            subject: format!("000b{}", "e".repeat(64)),
            region: String::new(),
            node_id: "rack3-node07 \u{00e9}".into(),
            ..session()
        };
        assert_eq!(key.open(&key.seal(&tpm).unwrap(), 0).unwrap(), tpm);
    }

    #[test]
    fn two_tokens_of_one_session_differ() {
        let key = TokenKey::generate().unwrap();
        assert_ne!(key.seal(&session()).unwrap(), key.seal(&session()).unwrap());
    }

    #[test]
    fn the_credential_is_not_readable_in_a_token() {
        let key = TokenKey::generate().unwrap();
        let token = key.seal(&session()).unwrap();
        let raw = URL_SAFE_NO_PAD.decode(&token).unwrap();
        let credential = [0xc7u8; 32];
        assert!(!raw.windows(8).any(|w| w == &credential[..8]));
        assert!(!format!("{:?}", session()).contains("c7c7"));
    }

    #[test]
    fn a_changed_byte_is_refused() {
        let key = TokenKey::generate().unwrap();
        let token = key.seal(&session()).unwrap();
        let raw = URL_SAFE_NO_PAD.decode(&token).unwrap();
        // Every byte: the nonce, the ciphertext and the tag.
        for at in 0..raw.len() {
            let mut changed = raw.clone();
            changed[at] ^= 1;
            let changed = URL_SAFE_NO_PAD.encode(&changed);
            assert_eq!(
                key.open(&changed, 0),
                Err(TokenError::Unreadable),
                "byte {at}"
            );
        }
        for cut in [0, 1, NONCE_LEN + TAG_LEN - 1, raw.len() - 1] {
            let cut = URL_SAFE_NO_PAD.encode(&raw[..cut]);
            assert_eq!(key.open(&cut, 0), Err(TokenError::Unreadable));
        }
        assert_eq!(key.open("not base64url!", 0), Err(TokenError::Unreadable));
        assert_eq!(
            key.open(&format!("{token}="), 0),
            Err(TokenError::Unreadable)
        );
    }

    #[test]
    fn expiry() {
        let key = TokenKey::generate().unwrap();
        let token = key.seal(&session()).unwrap();
        assert!(key.open(&token, 999).is_ok());
        assert_eq!(key.open(&token, 1000), Err(TokenError::Expired));
        assert_eq!(key.open(&token, u64::MAX), Err(TokenError::Expired));
    }

    #[test]
    fn a_token_of_another_key_is_refused() {
        let token = TokenKey::generate().unwrap().seal(&session()).unwrap();
        let other = TokenKey::generate().unwrap();
        assert_eq!(other.open(&token, 0), Err(TokenError::Unreadable));
    }

    #[test]
    fn the_one_kib_bound() {
        let key = TokenKey::generate().unwrap();
        // The longest of everything a policy and a request can give
        // either provider. EC2 vouches for an RSA key, whose name is
        // the short one, and a P-384 key comes with no region and the
        // source of its tenant's claim, and no account or image.
        let tenant = "t".repeat(crate::runtime::names::NAME_MAX);
        let aws = Session {
            region: "r".repeat(32),
            node_id: "n".repeat(NODE_ID_MAX),
            source: "s".repeat(SOURCE_MAX),
            tenant: tenant.clone(),
            ..session()
        };
        let tpm = Session {
            provider: Provider::Tpm,
            subject: format!("000c{}", "e".repeat(96)),
            ek_name: format!("000c{}", "e".repeat(96)),
            region: String::new(),
            node_id: "n".repeat(NODE_ID_MAX),
            source: format!("machines:{tenant}"),
            tenant,
            account: String::new(),
            image_id: String::new(),
            ..session()
        };
        for longest in [aws, tpm] {
            let token = key.seal(&longest).unwrap();
            assert!(token.len() <= SESSION_MAX, "{}", token.len());
            assert_eq!(key.open(&token, 0).unwrap(), longest);
        }

        let over = Session {
            source: "s".repeat(600),
            ..session()
        };
        assert_eq!(key.seal(&over), Err(TokenError::TooLong));
        assert_eq!(
            key.open(&"A".repeat(SESSION_MAX + 1), 0),
            Err(TokenError::Unreadable)
        );
    }

    #[test]
    fn fields_in_another_form_are_not_sealed() {
        let key = TokenKey::generate().unwrap();
        let short = Session {
            nonce: "11".repeat(31),
            ..session()
        };
        assert_eq!(key.seal(&short), Err(TokenError::Field("nonce")));
        let upper = Session {
            ak_name: format!("000B{}", "a".repeat(64)),
            ..session()
        };
        assert_eq!(key.seal(&upper), Err(TokenError::Field("ak_name")));
        for bad in [
            format!("000c{}", "e".repeat(64 + 2)),
            format!("000c{}", "e".repeat(96 + 2)),
            format!("000C{}", "e".repeat(96)),
            String::new(),
        ] {
            let other = Session {
                ek_name: bad,
                ..session()
            };
            assert_eq!(key.seal(&other), Err(TokenError::Field("ek_name")));
        }
    }
}
