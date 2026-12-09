// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

//! A stand-in for the token issuer: it signs tokens and writes the key
//! set a service reads them with. The tests use it, and so does the
//! test program tree-server-token. The service holds no private key
//! and calls nothing here.

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, Ed25519KeyPair, KeyPair,
};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use rustls::pki_types::PrivateKeyDer;
use rustls::pki_types::pem::PemObject;
use serde_json::{Value, json};

pub enum SigningKey {
    Ed25519(Ed25519KeyPair),
    P256(EcdsaKeyPair),
}

fn pem(pkcs8: &[u8]) -> String {
    format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
        STANDARD.encode(pkcs8)
    )
}

/// A fresh Ed25519 private key, PKCS#8 in PEM.
pub fn ed25519_pem() -> Result<String, String> {
    Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
        .map(|pkcs8| pem(pkcs8.as_ref()))
        .map_err(|_| "cannot draw an Ed25519 key".to_string())
}

/// A fresh P-256 private key, PKCS#8 in PEM.
pub fn p256_pem() -> Result<String, String> {
    EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &SystemRandom::new())
        .map(|pkcs8| pem(pkcs8.as_ref()))
        .map_err(|_| "cannot draw a P-256 key".to_string())
}

impl SigningKey {
    /// Reads an unencrypted PEM private key: Ed25519 in PKCS#8, or
    /// P-256 in PKCS#8 or SEC 1, as `openssl genpkey` writes them.
    pub fn from_pem(pem: &[u8]) -> Result<SigningKey, String> {
        let unusable = || "neither an Ed25519 nor a P-256 private key".to_string();
        match PrivateKeyDer::from_pem_slice(pem).map_err(|e| e.to_string())? {
            PrivateKeyDer::Pkcs8(der) => {
                let der = der.secret_pkcs8_der();
                if let Ok(key) = Ed25519KeyPair::from_pkcs8(der) {
                    return Ok(SigningKey::Ed25519(key));
                }
                EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, der)
                    .map(SigningKey::P256)
                    .map_err(|_| unusable())
            }
            PrivateKeyDer::Sec1(der) => EcdsaKeyPair::from_private_key_der(
                &ECDSA_P256_SHA256_FIXED_SIGNING,
                der.secret_sec1_der(),
            )
            .map(SigningKey::P256)
            .map_err(|_| unusable()),
            _ => Err(unusable()),
        }
    }

    pub fn generate_ed25519() -> Result<SigningKey, String> {
        SigningKey::from_pem(ed25519_pem()?.as_bytes())
    }

    pub fn generate_p256() -> Result<SigningKey, String> {
        SigningKey::from_pem(p256_pem()?.as_bytes())
    }

    /// The `alg` of the tokens this key signs.
    pub fn alg(&self) -> &'static str {
        match self {
            SigningKey::Ed25519(_) => "EdDSA",
            SigningKey::P256(_) => "ES256",
        }
    }

    /// The public key as a JWK under `kid`.
    pub fn jwk(&self, kid: &str) -> Value {
        match self {
            SigningKey::Ed25519(key) => json!({
                "kty": "OKP", "crv": "Ed25519", "kid": kid,
                "x": URL_SAFE_NO_PAD.encode(key.public_key().as_ref()),
            }),
            SigningKey::P256(key) => {
                // The uncompressed point: 04, x, y.
                let point = key.public_key().as_ref();
                json!({
                    "kty": "EC", "crv": "P-256", "kid": kid,
                    "x": URL_SAFE_NO_PAD.encode(&point[1..33]),
                    "y": URL_SAFE_NO_PAD.encode(&point[33..]),
                })
            }
        }
    }

    /// Signs a header and claims, each given as its JSON text, into a
    /// token. Nothing is checked: a test may sign what no issuer would.
    pub fn sign_as(&self, header: &str, claims: &str) -> String {
        let signed = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header),
            URL_SAFE_NO_PAD.encode(claims)
        );
        let signature = match self {
            SigningKey::Ed25519(key) => URL_SAFE_NO_PAD.encode(key.sign(signed.as_bytes())),
            SigningKey::P256(key) => {
                match key.sign(&SystemRandom::new(), signed.as_bytes()) {
                    Ok(signature) => URL_SAFE_NO_PAD.encode(signature),
                    // Out of random bytes: a token nothing verifies.
                    Err(_) => String::new(),
                }
            }
        };
        format!("{signed}.{signature}")
    }

    /// Signs claims under this key's `alg` and `kid`.
    pub fn sign(&self, kid: &str, claims: &str) -> String {
        let header = json!({"alg": self.alg(), "typ": "JWT", "kid": kid});
        self.sign_as(&header.to_string(), claims)
    }

    pub fn token(&self, kid: &str, claims: &Value) -> String {
        self.sign(kid, &claims.to_string())
    }
}

/// The claims of an operator's token, valid from `now` for `ttl`
/// seconds.
pub fn claims(
    issuer: &str,
    audience: &str,
    tenant: &str,
    operator: &str,
    now: u64,
    ttl: u64,
) -> Value {
    json!({"iss": issuer, "aud": audience, "iat": now, "exp": now.saturating_add(ttl),
           "sub": operator, "tenant": tenant})
}

/// A JWK set of the public keys, each under its `kid`.
pub fn jwks(keys: &[(&str, &SigningKey)]) -> String {
    let keys: Vec<Value> = keys.iter().map(|(kid, key)| key.jwk(kid)).collect();
    json!({ "keys": keys }).to_string()
}
