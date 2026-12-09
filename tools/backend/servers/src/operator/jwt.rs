// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! The token an operator calls with: a JWT that an issuer outside the
//! service signed. The service checks a token and never makes or keeps
//! one. A token is good for every call until it expires.
//!
//! The check is written here, for the two signatures the service
//! takes, Ed25519 and ECDSA with P-256. The keys are the ones of a file
//! read at start, or of the URL the policy names (`keyset`). None comes
//! from a token.
//! Both signatures are classical. What bounds a stolen token is the
//! short life the service lets a token have.

use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED, ED25519, ParsedPublicKey};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hyper::header::{AUTHORIZATION, HeaderMap};
use serde::Deserialize;
use serde::de::{Deserializer, Error, IgnoredAny, MapAccess, Visitor};
use std::fmt;
use std::sync::{Arc, RwLock};
use tokio::sync::Notify;

use super::names::is_operator;
use super::tokens::Tokens;
use crate::runtime::names::is_name;
use crate::runtime::strict::{self, Strict};

/// The longest token the service reads.
pub const TOKEN_MAX: usize = 4096;
/// The keys a key file may hold.
pub const KEYS_MAX: usize = 64;
/// A file of 64 keys is under 16 KiB.
pub const KEYS_FILE_MAX: usize = 64 * 1024;
const KID_MAX: usize = 128;

/// Why a call's token was refused. For the log: the caller is told
/// 401 and no more.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The call has no Authorization header.
    Missing,
    /// The header is not `Bearer <token>`, or is given twice.
    Scheme,
    /// Not three parts of base64url, or a header that is not one.
    Malformed,
    /// `alg` is not one the service takes, or not the key's.
    Algorithm,
    /// No key of the file has the token's `kid`.
    UnknownKey,
    Signature,
    /// A claim is missing, given twice or of another type.
    Claims,
    Issuer,
    Audience,
    Expired,
    /// `iat` or `nbf` is ahead of the clock.
    NotYetValid,
    /// `exp` is further from `iat` than a token may live.
    Lifetime,
    Subject,
    /// The claim the policy takes the operator's name from is missing,
    /// given twice, no string or no operator name.
    Operator,
    Tenant,
}

impl Refusal {
    pub fn as_str(self) -> &'static str {
        match self {
            Refusal::Missing => "no token",
            Refusal::Scheme => "not a bearer token",
            Refusal::Malformed => "malformed token",
            Refusal::Algorithm => "algorithm not accepted",
            Refusal::UnknownKey => "unknown key",
            Refusal::Signature => "bad signature",
            Refusal::Claims => "unreadable claims",
            Refusal::Issuer => "another issuer",
            Refusal::Audience => "another audience",
            Refusal::Expired => "expired",
            Refusal::NotYetValid => "not yet valid",
            Refusal::Lifetime => "lives too long",
            Refusal::Subject => "sub is not an operator name",
            Refusal::Operator => "no operator name in the claim the policy names",
            Refusal::Tenant => "no tenant name in tenant",
        }
    }
}

/// Who a token speaks for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Caller {
    pub tenant: String,
    pub operator: String,
    /// The token's `exp`, seconds since the epoch.
    pub expires: u64,
}

/// Who a token names, whether or not it names a tenant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identity {
    /// The issuer's identifier of the account, the token's `sub`.
    pub sub: String,
    pub operator: String,
    pub tenant: Option<String>,
    pub federated: Option<Federated>,
    /// The token's `exp`, seconds since the epoch.
    pub expires: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Alg {
    EdDsa,
    Es256,
}

impl Alg {
    fn name(self) -> &'static str {
        match self {
            Alg::EdDsa => "EdDSA",
            Alg::Es256 => "ES256",
        }
    }
}

struct Key {
    kid: String,
    alg: Alg,
    public: ParsedPublicKey,
}

/// The issuer's public keys, by `kid`.
pub struct Keys(Vec<Key>);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawKeys {
    keys: Vec<Strict<RawKey>>,
}

/// The members of a public key the service takes. Any other member
/// refuses the file, `d` among them, so a private key is never loaded
/// unnoticed.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawKey {
    kty: String,
    crv: String,
    kid: String,
    x: String,
    #[serde(default, deserialize_with = "strict::present")]
    y: Option<String>,
    #[serde(default, rename = "use", deserialize_with = "strict::present")]
    usage: Option<String>,
    #[serde(default, deserialize_with = "strict::present")]
    alg: Option<String>,
}

/// One coordinate: 32 bytes in base64url without padding.
fn coordinate(kid: &str, what: &str, text: &str) -> Result<[u8; 32], String> {
    URL_SAFE_NO_PAD
        .decode(text)
        .ok()
        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
        .ok_or_else(|| format!("key {kid:?}: {what} is not 32 bytes of base64url"))
}

impl Keys {
    /// Reads and checks a key file's bytes, a JWK set.
    pub fn parse(bytes: &[u8]) -> Result<Keys, String> {
        if bytes.len() > KEYS_FILE_MAX {
            return Err(format!("larger than {KEYS_FILE_MAX} bytes"));
        }
        let raw: RawKeys = strict::from_slice(bytes).map_err(|e| e.to_string())?;
        if raw.keys.is_empty() || raw.keys.len() > KEYS_MAX {
            return Err(format!(
                "holds {} keys, not 1 to {KEYS_MAX}",
                raw.keys.len()
            ));
        }
        let mut keys: Vec<Key> = Vec::with_capacity(raw.keys.len());
        for Strict(key) in raw.keys {
            let kid = key.kid;
            if kid.is_empty() || kid.len() > KID_MAX || kid.chars().any(char::is_control) {
                return Err(format!(
                    "the kid {kid:?} is not 1 to {KID_MAX} bytes with no control character"
                ));
            }
            if keys.iter().any(|known| known.kid == kid) {
                return Err(format!("the kid {kid:?} is given twice"));
            }
            let x = coordinate(&kid, "x", &key.x)?;
            let (alg, public) = match (key.kty.as_str(), key.crv.as_str(), &key.y) {
                ("OKP", "Ed25519", None) => (Alg::EdDsa, ParsedPublicKey::new(&ED25519, x)),
                ("EC", "P-256", Some(y)) => {
                    // The uncompressed point: 04, x, y.
                    let mut point = [4u8; 65];
                    point[1..33].copy_from_slice(&x);
                    point[33..].copy_from_slice(&coordinate(&kid, "y", y)?);
                    (
                        Alg::Es256,
                        ParsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point),
                    )
                }
                _ => {
                    return Err(format!(
                        "key {kid:?} is neither an OKP key on Ed25519 with x nor an EC key on \
                         P-256 with x and y"
                    ));
                }
            };
            let public = public.map_err(|_| format!("key {kid:?} is not a public key"))?;
            if key.usage.is_some_and(|usage| usage != "sig") {
                return Err(format!("key {kid:?} is not for signatures"));
            }
            if key.alg.is_some_and(|name| name != alg.name()) {
                return Err(format!("key {kid:?}: alg is not {}", alg.name()));
            }
            keys.push(Key { kid, alg, public });
        }
        Ok(Keys(keys))
    }

    /// Reads the bytes of a JWK set an issuer publishes. Such a set
    /// may hold keys of other kinds and members the service does not
    /// read, a certificate chain for one: those members are dropped, a
    /// key `parse` would then refuse the file for is passed over, and
    /// a set with no key the service takes is refused.
    pub fn parse_fetched(bytes: &[u8]) -> Result<Keys, String> {
        #[derive(Deserialize)]
        struct Published {
            keys: Vec<serde_json::Value>,
        }

        if bytes.len() > KEYS_FILE_MAX {
            return Err(format!("larger than {KEYS_FILE_MAX} bytes"));
        }
        let published: Published = strict::from_slice(bytes).map_err(|e| e.to_string())?;
        let mut keys = Vec::new();
        for mut key in published.keys.into_iter().take(KEYS_MAX) {
            if let Some(members) = key.as_object_mut() {
                // d stays, so that a private key is still refused.
                members.retain(|name, _| {
                    matches!(
                        name.as_str(),
                        "kty" | "crv" | "kid" | "x" | "y" | "use" | "alg" | "d"
                    )
                });
            }
            let one = serde_json::json!({ "keys": [key] }).to_string();
            if let Ok(Keys(mut read)) = Keys::parse(one.as_bytes())
                && !keys.iter().any(|known: &Key| known.kid == read[0].kid)
            {
                keys.append(&mut read);
            }
        }
        if keys.is_empty() {
            return Err("holds no Ed25519 or P-256 key for signatures".into());
        }
        Ok(Keys(keys))
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// The header members the service reads. A member it does not know is
/// passed over, as a JWS header allows, except `crit`, which says that
/// passing one over is not allowed.
#[derive(Deserialize)]
struct Header {
    alg: String,
    kid: String,
    /// Read only to hold it to a string.
    #[serde(default, deserialize_with = "strict::present")]
    #[allow(dead_code)]
    typ: Option<String>,
    #[serde(default, deserialize_with = "strict::present")]
    crit: Option<IgnoredAny>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Audience {
    One(String),
    Many(Vec<String>),
}

#[derive(Deserialize)]
struct Claims {
    iss: String,
    aud: Audience,
    exp: u64,
    iat: u64,
    #[serde(default, deserialize_with = "strict::present")]
    nbf: Option<u64>,
    sub: String,
    #[serde(default, deserialize_with = "strict::present")]
    tenant: Option<String>,
}

/// The account at the identity provider's connector that a token is
/// for, as Dex gives it in `federated_claims`.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
pub struct Federated {
    pub connector_id: String,
    pub user_id: String,
}

#[derive(Deserialize)]
struct FederatedClaims {
    #[serde(default, deserialize_with = "strict::present")]
    federated_claims: Option<Federated>,
}

/// The token of a call's Authorization header, which must be one
/// `Bearer <token>`.
pub fn bearer(headers: &HeaderMap) -> Result<&str, Refusal> {
    let mut values = headers.get_all(AUTHORIZATION).iter();
    let value = values.next().ok_or(Refusal::Missing)?;
    if values.next().is_some() {
        return Err(Refusal::Scheme);
    }
    let (scheme, token) = value
        .to_str()
        .ok()
        .and_then(|text| text.split_once(' '))
        .ok_or(Refusal::Scheme)?;
    if !scheme.eq_ignore_ascii_case("Bearer") || token.is_empty() || token.contains(' ') {
        return Err(Refusal::Scheme);
    }
    Ok(token)
}

/// The header in which a call names the tenant it acts in, where the
/// policy takes a caller's tenants from shirudo.tenant_members.
pub const TENANT_HEADER: &str = "shirudo-tenant";

/// The tenant a call names in its Shirudo-Tenant header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Chosen {
    None,
    Tenant(String),
    /// Given twice, or no tenant's name.
    Malformed,
}

pub fn chosen_tenant(headers: &HeaderMap) -> Chosen {
    let mut values = headers.get_all(TENANT_HEADER).iter();
    let Some(value) = values.next() else {
        return Chosen::None;
    };
    match value.to_str() {
        Ok(name) if values.next().is_none() && is_name(name) => Chosen::Tenant(name.to_string()),
        _ => Chosen::Malformed,
    }
}

struct Ring {
    keys: RwLock<Arc<Keys>>,
    wanted: Notify,
}

/// The keys a verifier checks with, which whoever fetches the issuer's
/// keys replaces.
#[derive(Clone)]
pub struct KeyRing(Arc<Ring>);

impl KeyRing {
    fn new(keys: Keys) -> KeyRing {
        KeyRing(Arc::new(Ring {
            keys: RwLock::new(Arc::new(keys)),
            wanted: Notify::new(),
        }))
    }

    fn keys(&self) -> Arc<Keys> {
        match self.0.keys.read() {
            Ok(keys) => keys.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    pub fn replace(&self, keys: Keys) {
        let keys = Arc::new(keys);
        match self.0.keys.write() {
            Ok(mut held) => *held = keys,
            Err(poisoned) => *poisoned.into_inner() = keys,
        }
    }

    /// Returns once a token has named a key the ring lacks.
    pub async fn wanted(&self) {
        self.0.wanted.notified().await;
    }
}

pub struct Verifier {
    keys: KeyRing,
    issuer: String,
    audience: String,
    max_lifetime_s: u64,
    leeway_s: u64,
    operator_claim: String,
}

/// The claim `name` of a token's claims, where it is a string and
/// given once. `Claims` reads the claims every token has; this reads
/// the one a policy names.
fn string_claim(claims: &[u8], name: &str) -> Option<String> {
    struct Named<'a>(&'a str);

    impl<'de> Visitor<'de> for Named<'_> {
        type Value = Option<String>;

        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("an object")
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Option<String>, A::Error> {
            let mut found = None;
            while let Some(key) = map.next_key::<String>()? {
                if key != self.0 {
                    map.next_value::<IgnoredAny>()?;
                } else if found.replace(map.next_value::<String>()?).is_some() {
                    return Err(A::Error::duplicate_field("the operator's claim"));
                }
            }
            Ok(found)
        }
    }

    let mut de = serde_json::Deserializer::from_slice(claims);
    de.deserialize_map(Named(name)).ok().flatten()
}

impl Verifier {
    pub fn new(tokens: &Tokens, keys: Keys) -> Verifier {
        Verifier {
            keys: KeyRing::new(keys),
            issuer: tokens.issuer.clone(),
            audience: tokens.audience.clone(),
            max_lifetime_s: tokens.max_lifetime_s,
            leeway_s: tokens.leeway_s,
            operator_claim: tokens.operator_claim.clone(),
        }
    }

    /// The keys the verifier checks with, for whoever keeps them.
    pub fn key_ring(&self) -> KeyRing {
        self.keys.clone()
    }

    /// The audience a token must name, which says which service this is.
    pub fn audience(&self) -> &str {
        &self.audience
    }

    /// Checks a token at `now`, seconds since the epoch, and says who
    /// it speaks for. The claims are read only once the signature
    /// holds.
    pub fn verify(&self, token: &str, now: u64) -> Result<Caller, Refusal> {
        self.claims(&self.signed_claims(token)?, now)
    }

    /// Checks a token as `verify` does and says who it names. The
    /// token need name no tenant.
    pub fn identify(&self, token: &str, now: u64) -> Result<Identity, Refusal> {
        self.identity(&self.signed_claims(token)?, now)
    }

    /// The claims of a token, once its signature holds.
    fn signed_claims(&self, token: &str) -> Result<Vec<u8>, Refusal> {
        if token.len() > TOKEN_MAX {
            return Err(Refusal::Malformed);
        }
        let mut parts = token.split('.');
        let (Some(header), Some(claims), Some(signature), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(Refusal::Malformed);
        };
        // Padding and a stray bit are refused: a token has one spelling.
        let decode = |part: &str| URL_SAFE_NO_PAD.decode(part).map_err(|_| Refusal::Malformed);
        let signed = &token.as_bytes()[..header.len() + 1 + claims.len()];
        let (header, claims, signature) = (decode(header)?, decode(claims)?, decode(signature)?);

        let header: Header = strict::from_slice(&header).map_err(|_| Refusal::Malformed)?;
        if header.crit.is_some() {
            return Err(Refusal::Malformed);
        }
        let alg = match header.alg.as_str() {
            "EdDSA" => Alg::EdDsa,
            "ES256" => Alg::Es256,
            _ => return Err(Refusal::Algorithm),
        };
        let keys = self.keys.keys();
        let Some(key) = keys.0.iter().find(|key| key.kid == header.kid) else {
            // The issuer may have a key newer than the ones held.
            self.keys.0.wanted.notify_one();
            return Err(Refusal::UnknownKey);
        };
        // The key says which signature it makes, never the token.
        if key.alg != alg {
            return Err(Refusal::Algorithm);
        }
        key.public
            .verify_sig(signed, &signature)
            .map_err(|_| Refusal::Signature)?;
        Ok(claims)
    }

    /// Holds the claims of a token whose signature was checked against
    /// the policy and the clock.
    pub fn claims(&self, bytes: &[u8], now: u64) -> Result<Caller, Refusal> {
        let who = self.identity(bytes, now)?;
        Ok(Caller {
            tenant: who.tenant.ok_or(Refusal::Tenant)?,
            operator: who.operator,
            expires: who.expires,
        })
    }

    fn identity(&self, bytes: &[u8], now: u64) -> Result<Identity, Refusal> {
        let claims: Claims = strict::from_slice(bytes).map_err(|_| Refusal::Claims)?;
        if claims.iss != self.issuer {
            return Err(Refusal::Issuer);
        }
        let ours = match &claims.aud {
            Audience::One(audience) => *audience == self.audience,
            Audience::Many(audiences) => audiences.contains(&self.audience),
        };
        if !ours {
            return Err(Refusal::Audience);
        }
        // A token is valid from iat to exp, and no longer than the
        // policy lets one live. Without the bound on iat, a token
        // issued for next year would be good until then.
        let ahead = now.saturating_add(self.leeway_s);
        if claims.iat > ahead || claims.nbf.is_some_and(|nbf| nbf > ahead) {
            return Err(Refusal::NotYetValid);
        }
        if now >= claims.exp.saturating_add(self.leeway_s) {
            return Err(Refusal::Expired);
        }
        match claims.exp.checked_sub(claims.iat) {
            Some(life) if life <= self.max_lifetime_s => {}
            _ => return Err(Refusal::Lifetime),
        }
        if !is_operator(&claims.sub) {
            return Err(Refusal::Subject);
        }
        if claims.tenant.as_deref().is_some_and(|t| !is_name(t)) {
            return Err(Refusal::Tenant);
        }
        let operator = if self.operator_claim == "sub" {
            claims.sub.clone()
        } else {
            string_claim(bytes, &self.operator_claim)
                .filter(|name| is_operator(name))
                .ok_or(Refusal::Operator)?
        };
        // A token without the claim, or with one in another form,
        // names no account at a connector.
        let federated = serde_json::from_slice::<FederatedClaims>(bytes)
            .ok()
            .and_then(|claims| claims.federated_claims);
        Ok(Identity {
            sub: claims.sub,
            operator,
            tenant: claims.tenant,
            federated,
            expires: claims.exp,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::operator::issuer::{SigningKey, jwks};
    use hyper::header::HeaderValue;
    use serde_json::{Value, json};

    const NOW: u64 = 1_800_000_000;

    fn tokens() -> Tokens {
        Tokens {
            issuer: "https://issuer.example".into(),
            audience: "shirudo-tree".into(),
            keys_file: Some("/keys.json".into()),
            keys_url: None,
            keys_ca_file: None,
            keys_refresh_s: 300,
            max_lifetime_s: 3600,
            leeway_s: 60,
            operator_claim: "sub".into(),
            tenant_from: Default::default(),
        }
    }

    struct Issuer {
        ed: SigningKey,
        ec: SigningKey,
        verifier: Verifier,
    }

    fn issuer() -> Issuer {
        let ed = SigningKey::generate_ed25519().unwrap();
        let ec = SigningKey::generate_p256().unwrap();
        let keys = Keys::parse(jwks(&[("ed", &ed), ("ec", &ec)]).as_bytes()).unwrap();
        assert_eq!(keys.len(), 2);
        Issuer {
            verifier: Verifier::new(&tokens(), keys),
            ed,
            ec,
        }
    }

    fn claims() -> Value {
        json!({"iss": "https://issuer.example", "aud": "shirudo-tree", "iat": NOW, "exp": NOW + 600,
               "sub": "alice@example.com", "tenant": "acme"})
    }

    fn with(change: impl FnOnce(&mut Value)) -> Value {
        let mut claims = claims();
        change(&mut claims);
        claims
    }

    fn caller() -> Caller {
        Caller {
            tenant: "acme".into(),
            operator: "alice@example.com".into(),
            expires: NOW + 600,
        }
    }

    #[test]
    fn a_token_without_a_tenant_still_names_an_account() {
        let i = issuer();
        let keys = Keys::parse(jwks(&[("ed", &i.ed)]).as_bytes()).unwrap();
        let verifier = Verifier::new(&tokens(), keys);
        let identify = |claims: &Value| verifier.identify(&i.ed.token("ed", claims), NOW);
        let mut bare = with(|c| {
            c.as_object_mut().unwrap().remove("tenant");
        });
        let who = identify(&bare).unwrap();
        assert_eq!((who.tenant, who.federated), (None, None));
        assert_eq!(who.sub, "alice@example.com");
        assert_eq!(who.operator, who.sub);

        // As Dex names the account at its connector.
        bare["federated_claims"] = json!({"connector_id": "github", "user_id": "1234"});
        let account = Federated {
            connector_id: "github".into(),
            user_id: "1234".into(),
        };
        assert_eq!(identify(&bare).unwrap().federated, Some(account));
        for other in [
            json!("github"),
            json!({"connector_id": "github"}),
            json!(null),
        ] {
            bare["federated_claims"] = other;
            assert_eq!(identify(&bare).unwrap().federated, None);
        }

        // Everything else is checked as for any token.
        assert_eq!(
            identify(&with(|c| c["tenant"] = json!("Acme"))),
            Err(Refusal::Tenant)
        );
        assert_eq!(
            identify(&with(|c| c["exp"] = json!(NOW - 61))),
            Err(Refusal::Expired)
        );
        assert_eq!(
            identify(&with(|c| c["tenant"] = json!("acme")))
                .unwrap()
                .tenant
                .as_deref(),
            Some("acme")
        );
        let forged = i.ed.token("ed", &bare).replacen('.', ".e", 1);
        assert!(verifier.identify(&forged, NOW).is_err());
    }

    #[test]
    fn the_operator_is_the_claim_the_policy_names() {
        let i = issuer();
        let keys = Keys::parse(jwks(&[("ed", &i.ed)]).as_bytes()).unwrap();
        let by_email = Verifier::new(
            &Tokens {
                operator_claim: "email".into(),
                ..tokens()
            },
            keys,
        );
        let check = |claims: &Value| by_email.verify(&i.ed.token("ed", claims), NOW);
        // What an identity provider puts in sub is its own identifier.
        let opaque = |c: &mut Value| c["sub"] = json!("CiQwOGE4Njg0Yi1kYjg4EgVsb2NhbA");
        let named = with(|c| {
            opaque(c);
            c["email"] = json!("alice@example.com");
        });
        assert_eq!(check(&named), Ok(caller()));
        // The claim is there once, a string and an operator's name.
        assert_eq!(check(&with(opaque)), Err(Refusal::Operator));
        for bad in [
            json!(7),
            json!(null),
            json!(""),
            json!("a\nb"),
            json!(["a"]),
        ] {
            let claims = with(|c| c["email"] = bad.clone());
            assert_eq!(check(&claims), Err(Refusal::Operator), "{bad}");
        }
        let twice = named
            .to_string()
            .replacen('{', r#"{"email":"mallory@example.com","#, 1);
        let token = i.ed.sign_as(r#"{"alg":"EdDSA","kid":"ed"}"#, &twice);
        assert_eq!(by_email.verify(&token, NOW), Err(Refusal::Operator));
        // sub is still held to its form.
        let claims = with(|c| {
            c["email"] = json!("alice@example.com");
            c["sub"] = json!("");
        });
        assert_eq!(check(&claims), Err(Refusal::Subject));
    }

    #[test]
    fn a_token_of_either_key_is_accepted() {
        let i = issuer();
        for (kid, key) in [("ed", &i.ed), ("ec", &i.ec)] {
            let token = key.token(kid, &claims());
            assert!(token.len() <= TOKEN_MAX);
            assert_eq!(i.verifier.verify(&token, NOW), Ok(caller()), "{kid}");
            // As often as it is shown, until it expires.
            assert_eq!(i.verifier.verify(&token, NOW + 599), Ok(caller()));
        }
    }

    #[test]
    fn the_claims_are_held_to_the_policy() {
        let i = issuer();
        let refused = |claims: Value| i.verifier.verify(&i.ed.token("ed", &claims), NOW);
        assert_eq!(
            refused(with(|c| c["iss"] = json!("https://other.example"))),
            Err(Refusal::Issuer)
        );
        assert_eq!(
            refused(with(|c| c["aud"] = json!("shirudo-enroll"))),
            Err(Refusal::Audience)
        );
        assert_eq!(
            refused(with(|c| c["aud"] = json!(["a", "b"]))),
            Err(Refusal::Audience)
        );
        assert_eq!(
            refused(with(|c| c["aud"] = json!([]))),
            Err(Refusal::Audience)
        );
        assert_eq!(
            refused(with(|c| c["aud"] = json!(["a", "shirudo-tree"]))),
            Ok(caller())
        );
        for (claim, bad, why) in [
            ("sub", json!(""), Refusal::Subject),
            ("sub", json!("a\nb"), Refusal::Subject),
            ("sub", json!("o".repeat(129)), Refusal::Subject),
            ("tenant", json!(""), Refusal::Tenant),
            ("tenant", json!("Acme"), Refusal::Tenant),
            ("tenant", json!("acme/prod"), Refusal::Tenant),
            ("tenant", json!("t".repeat(64)), Refusal::Tenant),
            ("tenant", json!(7), Refusal::Claims),
            ("exp", json!("soon"), Refusal::Claims),
            ("exp", json!(1.8e9), Refusal::Claims),
            ("iat", json!(-1), Refusal::Claims),
            ("nbf", json!(null), Refusal::Claims),
            ("aud", json!([1]), Refusal::Claims),
            ("aud", json!(null), Refusal::Claims),
        ] {
            assert_eq!(
                refused(with(|c| c[claim] = bad.clone())),
                Err(why),
                "{claim} {bad}"
            );
        }
        let without = |claim: &str| {
            with(|c| {
                c.as_object_mut().unwrap().remove(claim);
            })
        };
        for claim in ["iss", "aud", "exp", "iat", "sub"] {
            assert_eq!(refused(without(claim)), Err(Refusal::Claims), "{claim}");
        }
        assert_eq!(refused(without("tenant")), Err(Refusal::Tenant));
        // A claim the service does not know is passed over.
        assert_eq!(refused(with(|c| c["jti"] = json!("7d3f"))), Ok(caller()));
    }

    #[test]
    fn a_claim_given_twice_is_refused() {
        let i = issuer();
        let twice = claims().to_string().replace(
            r#""tenant":"acme""#,
            r#""tenant":"acme","tenant":"umbrella""#,
        );
        assert!(twice.contains("umbrella"));
        let token = i.ed.sign("ed", &twice);
        assert_eq!(i.verifier.verify(&token, NOW), Err(Refusal::Claims));
        // The claims in their order, without their names.
        let listed = format!(
            r#"["https://issuer.example","shirudo-tree",{},{NOW},"alice","acme"]"#,
            NOW + 600
        );
        let token = i.ed.sign("ed", &listed);
        assert_eq!(i.verifier.verify(&token, NOW), Err(Refusal::Claims));
    }

    #[test]
    fn a_token_lives_from_iat_to_exp_and_no_longer_than_allowed() {
        let i = issuer();
        let at = |claims: &Value, now: u64| i.verifier.verify(&i.ed.token("ed", claims), now);
        let token = claims();
        // The clocks of the issuer and the service may differ by the
        // leeway, a minute here, in either direction.
        assert_eq!(at(&token, NOW - 60), Ok(caller()));
        assert_eq!(at(&token, NOW - 61), Err(Refusal::NotYetValid));
        assert_eq!(at(&token, NOW + 600 + 59), Ok(caller()));
        assert_eq!(at(&token, NOW + 600 + 60), Err(Refusal::Expired));
        assert_eq!(at(&token, u64::MAX), Err(Refusal::Expired));

        let later = with(|c| c["nbf"] = json!(NOW + 300));
        assert_eq!(at(&later, NOW + 239), Err(Refusal::NotYetValid));
        assert_eq!(at(&later, NOW + 240), Ok(caller()));

        let longest = with(|c| c["exp"] = json!(NOW + 3600));
        let caller = Caller {
            expires: NOW + 3600,
            ..caller()
        };
        assert_eq!(at(&longest, NOW), Ok(caller));
        let too_long = with(|c| c["exp"] = json!(NOW + 3601));
        assert_eq!(at(&too_long, NOW), Err(Refusal::Lifetime));
        // Issued for later, so that it would outlive the bound from now.
        let postdated = with(|c| {
            c["iat"] = json!(NOW + 86400);
            c["exp"] = json!(NOW + 86400 + 600);
        });
        assert_eq!(at(&postdated, NOW), Err(Refusal::NotYetValid));
        let backwards = with(|c| c["exp"] = json!(NOW - 1));
        assert_eq!(at(&backwards, NOW - 30), Err(Refusal::Lifetime));
        let endless = with(|c| c["exp"] = json!(u64::MAX));
        assert_eq!(at(&endless, NOW), Err(Refusal::Lifetime));
    }

    #[test]
    fn the_signature_is_the_keys() {
        let i = issuer();
        let token = i.ed.token("ed", &claims());
        // Another key under the same kid.
        let other = SigningKey::generate_ed25519().unwrap();
        assert_eq!(
            i.verifier.verify(&other.token("ed", &claims()), NOW),
            Err(Refusal::Signature)
        );
        // A kid the file does not have.
        assert_eq!(
            i.verifier.verify(&i.ed.token("old", &claims()), NOW),
            Err(Refusal::UnknownKey)
        );
        // The claims of one token under the signature of another.
        let forged = i.ed.token("ed", &with(|c| c["tenant"] = json!("umbrella")));
        let (head, signature) = token.rsplit_once('.').unwrap();
        let (_, forged_claims) = forged.rsplit_once('.').unwrap().0.split_once('.').unwrap();
        let (header, _) = head.split_once('.').unwrap();
        assert_eq!(
            i.verifier
                .verify(&format!("{header}.{forged_claims}.{signature}"), NOW),
            Err(Refusal::Signature)
        );
        // Every byte of the signature counts.
        let raw = URL_SAFE_NO_PAD.decode(signature).unwrap();
        for at in 0..raw.len() {
            let mut changed = raw.clone();
            changed[at] ^= 1;
            let changed = format!("{head}.{}", URL_SAFE_NO_PAD.encode(&changed));
            assert_eq!(
                i.verifier.verify(&changed, NOW),
                Err(Refusal::Signature),
                "byte {at}"
            );
        }
        assert_eq!(
            i.verifier.verify(&format!("{head}."), NOW),
            Err(Refusal::Signature)
        );
    }

    #[test]
    fn the_algorithm_is_the_keys_and_one_of_two() {
        let i = issuer();
        let body = claims().to_string();
        // A key signs with its own algorithm under the other's name.
        let confused = i.ec.sign_as(r#"{"alg":"EdDSA","kid":"ec"}"#, &body);
        assert_eq!(i.verifier.verify(&confused, NOW), Err(Refusal::Algorithm));
        let confused = i.ed.sign_as(r#"{"alg":"ES256","kid":"ed"}"#, &body);
        assert_eq!(i.verifier.verify(&confused, NOW), Err(Refusal::Algorithm));
        for alg in ["none", "HS256", "RS256", "ES384", "eddsa", ""] {
            let header = json!({"alg": alg, "kid": "ed"}).to_string();
            assert_eq!(
                i.verifier.verify(&i.ed.sign_as(&header, &body), NOW),
                Err(Refusal::Algorithm),
                "{alg}"
            );
        }
        // An unsigned token.
        let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"none","kid":"ed"}"#);
        let unsigned = format!("{header}.{}.", URL_SAFE_NO_PAD.encode(&body));
        assert_eq!(i.verifier.verify(&unsigned, NOW), Err(Refusal::Algorithm));
    }

    #[test]
    fn the_header_is_read_strictly() {
        let i = issuer();
        let body = claims().to_string();
        let with_header = |header: &str| i.verifier.verify(&i.ed.sign_as(header, &body), NOW);
        assert_eq!(
            with_header(r#"{"alg":"EdDSA","kid":"ed","typ":"JWT"}"#),
            Ok(caller())
        );
        // A member the service does not know is passed over.
        assert_eq!(
            with_header(r#"{"alg":"EdDSA","kid":"ed","x5t":"abc"}"#),
            Ok(caller())
        );
        for bad in [
            r#"{"alg":"EdDSA"}"#,
            r#"{"kid":"ed"}"#,
            r#"{"alg":"EdDSA","kid":7}"#,
            r#"{"alg":"EdDSA","kid":"ed","crit":["exp"]}"#,
            r#"{"alg":"EdDSA","kid":"ed","crit":null}"#,
            r#"{"alg":"EdDSA","kid":"ed","typ":7}"#,
            r#"{"alg":"none","alg":"EdDSA","kid":"ed"}"#,
            r#"{"alg":"EdDSA","kid":"old","kid":"ed"}"#,
            r#"["EdDSA","ed"]"#,
            "",
        ] {
            assert_eq!(with_header(bad), Err(Refusal::Malformed), "{bad}");
        }
    }

    #[test]
    fn a_token_has_three_parts_of_base64url() {
        let i = issuer();
        let token = i.ed.token("ed", &claims());
        let parts: Vec<&str> = token.split('.').collect();
        for bad in [
            String::new(),
            ".".into(),
            "..".into(),
            "a.b".into(),
            format!("{token}.x"),
            format!("{}={}", parts[0], &token[parts[0].len()..]),
            format!("{}.{}=.{}", parts[0], parts[1], parts[2]),
            format!("{token}="),
            token.replace('.', " ."),
            token.replace('-', "+").replace('_', "/"),
            format!("{}.{}", "A".repeat(TOKEN_MAX), "A.A"),
        ] {
            // A standard base64 spelling is another spelling only where
            // the token has a - or a _.
            if bad == token {
                continue;
            }
            assert_eq!(
                i.verifier.verify(&bad, NOW),
                Err(Refusal::Malformed),
                "{bad}"
            );
        }
    }

    #[test]
    fn the_authorization_header() {
        let headers = |values: &[&str]| {
            let mut map = HeaderMap::new();
            for value in values {
                map.append(AUTHORIZATION, HeaderValue::from_str(value).unwrap());
            }
            map
        };
        assert_eq!(bearer(&headers(&["Bearer a.b.c"])), Ok("a.b.c"));
        assert_eq!(bearer(&headers(&["bearer a.b.c"])), Ok("a.b.c"));
        assert_eq!(bearer(&headers(&[])), Err(Refusal::Missing));
        for bad in [
            &["Basic YTpi"][..],
            &["Bearer"],
            &["Bearer "],
            &["Bearer  a.b.c"],
            &["Bearer a.b.c x"],
            &["a.b.c"],
            &["Bearer a.b.c", "Bearer a.b.c"],
        ] {
            assert_eq!(bearer(&headers(bad)), Err(Refusal::Scheme), "{bad:?}");
        }
        let mut odd = HeaderMap::new();
        odd.insert(
            AUTHORIZATION,
            HeaderValue::from_bytes(b"Bearer \xff").unwrap(),
        );
        assert_eq!(bearer(&odd), Err(Refusal::Scheme));
    }

    fn refused_keys(doc: &Value) -> String {
        match Keys::parse(doc.to_string().as_bytes()) {
            Err(why) => why,
            Ok(_) => panic!("{doc} was read as keys"),
        }
    }

    #[test]
    fn a_key_file_is_read_strictly() {
        let ed = SigningKey::generate_ed25519().unwrap();
        let ec = SigningKey::generate_p256().unwrap();
        let (ed_jwk, ec_jwk) = (ed.jwk("ed"), ec.jwk("ec"));
        let one = |key: Value| json!({ "keys": [key] });
        let change = |key: &Value, change: fn(&mut Value)| {
            let mut key = key.clone();
            change(&mut key);
            key
        };
        // What an issuer's key set commonly adds.
        let labeled = change(&ec_jwk, |k| {
            k["use"] = json!("sig");
            k["alg"] = json!("ES256");
        });
        assert!(Keys::parse(one(labeled).to_string().as_bytes()).is_ok());

        assert!(refused_keys(&json!({"keys": []})).contains("holds 0 keys"));
        assert!(refused_keys(&json!({"keys": [ed_jwk, ed_jwk]})).contains("twice"));
        let many: Vec<Value> = (0..=KEYS_MAX)
            .map(|n| change(&ed_jwk, |_| ()).tap_kid(&format!("k{n}")))
            .collect();
        assert!(refused_keys(&json!({ "keys": many })).contains("holds 65 keys"));

        for (bad, why) in [
            (change(&ed_jwk, |k| k["kty"] = json!("RSA")), "neither"),
            (change(&ed_jwk, |k| k["crv"] = json!("X25519")), "neither"),
            (change(&ed_jwk, |k| k["crv"] = json!("P-256")), "neither"),
            (change(&ec_jwk, |k| k["crv"] = json!("P-384")), "neither"),
            (change(&ec_jwk, |k| k["kty"] = json!("OKP")), "neither"),
            (change(&ed_jwk, |k| k["y"] = json!("AA")), "neither"),
            (
                change(&ed_jwk, |k| k["x"] = json!("AA")),
                "x is not 32 bytes",
            ),
            (change(&ed_jwk, |k| k["x"] = json!("")), "x is not 32 bytes"),
            (
                change(&ec_jwk, |k| k["y"] = json!("AA")),
                "y is not 32 bytes",
            ),
            (change(&ed_jwk, |k| k["kid"] = json!("")), "kid"),
            (change(&ed_jwk, |k| k["kid"] = json!("a\nb")), "kid"),
            (change(&ed_jwk, |k| k["use"] = json!("enc")), "signatures"),
            (change(&ed_jwk, |k| k["alg"] = json!("ES256")), "alg is not"),
            (change(&ed_jwk, |k| k["d"] = json!("AA")), "unknown field"),
            (change(&ed_jwk, |k| k["n"] = json!("AA")), "unknown field"),
            (change(&ed_jwk, |k| k["use"] = json!(null)), "invalid type"),
        ] {
            let said = refused_keys(&one(bad.clone()));
            assert!(said.contains(why), "{bad}: {said}");
        }
        // A point that is not on the curve.
        let off = change(&ec_jwk, |k| {
            k["y"] = json!(URL_SAFE_NO_PAD.encode([7u8; 32]));
        });
        assert!(refused_keys(&one(off)).contains("not a public key"));

        for bad in [
            "{}",
            r#"{"keys": {}}"#,
            r#"{"keys": [], "keys": []}"#,
            "[]",
            "{",
        ] {
            assert!(Keys::parse(bad.as_bytes()).is_err(), "{bad}");
        }
        let twice = ed_jwk
            .to_string()
            .replace(r#""kty":"OKP""#, r#""kty":"OKP","kty":"OKP""#);
        assert!(twice.contains(r#""kty":"OKP","kty""#));
        assert!(Keys::parse(format!(r#"{{"keys":[{twice}]}}"#).as_bytes()).is_err());
        let padded = format!("{}{}", one(ed_jwk), " ".repeat(KEYS_FILE_MAX));
        assert!(Keys::parse(padded.as_bytes()).is_err());
    }

    trait TapKid {
        fn tap_kid(self, kid: &str) -> Value;
    }

    impl TapKid for Value {
        fn tap_kid(mut self, kid: &str) -> Value {
            self["kid"] = json!(kid);
            self
        }
    }
}
