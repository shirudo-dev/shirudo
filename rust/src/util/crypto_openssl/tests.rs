// SPDX-License-Identifier: BSD-2-Clause
// Copyright (c) 2026 Authors of shirudo

use core::ffi::CStr;
use core::ptr;

use openssl::hash::MessageDigest;
use openssl::pkey::Private;

use super::*;
use crate::testutil::TempDir;
use crate::testutil::cert::{Signer, sign_detached, signer_issue, signer_with_algorithm};

#[test]
#[cfg_attr(miri, ignore = "uses OpenSSL to compute the digest")]
fn sha256_matches_fips_180_vector() {
    let d = sha256(b"abc").unwrap();

    assert_eq!(
        crate::util::hex::encode(&d),
        b"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
}

#[test]
fn sha256_buffer_zeroes_a_failed_digest() {
    let mut out = [0xffu8; SHA256_LEN];

    // SAFETY: no bytes, which it refuses, and room for a digest.
    let ret = unsafe { sha256_buffer(core::ptr::null(), 3, out.as_mut_ptr()) };
    assert_ne!(ret, 0);
    assert_eq!(out, [0; SHA256_LEN]);
}

#[test]
#[cfg_attr(miri, ignore = "uses OpenSSL to parse CMS and certificates")]
fn signers_need_a_complete_envelope() {
    let corpus = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testing/fuzz/corpus/cms/cert-and-signature"
    ))
    .expect("CMS corpus entry");
    assert!(corpus.len() > 2);
    let der_len = usize::from(u16::from_le_bytes([corpus[0], corpus[1]]));
    assert!(der_len < corpus.len() - 2);
    let der = &corpus[2..2 + der_len];
    let mut signature = corpus[2 + der_len..].to_vec();
    let mut cert = Cert::new();

    // SAFETY: der holds a complete certificate and cert receives it.
    let read = unsafe { cert_read_der(der.as_ptr(), der.len(), &mut cert) };
    assert_eq!(read, 0);
    assert_eq!(cms_check_signers(&signature), 0);
    let signed_by = cms_signed_by(&signature, &cert);
    assert_eq!(signed_by, 1);

    signature.push(0);
    assert_eq!(cms_check_signers(&signature), -EBADMSG);
    let signed_by = cms_signed_by(&signature, &cert);
    assert_eq!(signed_by, -EINVAL);
}

#[test]
#[cfg_attr(miri, ignore = "uses OpenSSL to generate and sign certificates")]
fn only_mldsa87_certificates_verify_detached_cms() {
    assert!(!cert_is_mldsa87(&Cert::new()));

    for algorithm in [
        "ML-DSA-87",
        "ML-DSA-65",
        "ML-DSA-44",
        "RSA",
        "EC",
        "ED25519",
    ] {
        let signer = signer_with_algorithm(algorithm, algorithm);
        let mut cert = Cert::new();
        assert_eq!(cert_read_memory(&signer.der, &mut cert), 0);
        let signature = sign_detached(&signer, b"index");

        assert_eq!(cms_signed_by(&signature, &cert), 1);
        assert_eq!(cert_is_mldsa87(&cert), algorithm == "ML-DSA-87");
        if algorithm == "ML-DSA-87" {
            assert_eq!(verify_detached(b"index", &signature, &cert), 0);
            assert_eq!(verify_detached(b"other", &signature, &cert), -EINVAL);
        } else {
            assert_eq!(verify_detached(b"index", &signature, &cert), -EKEYREJECTED);
            assert_eq!(
                verify_detached_x509(b"index", &signature, &signer.cert),
                -EKEYREJECTED
            );
        }
    }
}

#[test]
#[cfg_attr(miri, ignore = "uses OpenSSL to parse certificates")]
fn certificate_owner_clears_on_reparse() {
    let corpus = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testing/fuzz/corpus/cms/cert-and-signature"
    ))
    .expect("CMS corpus entry");
    let der_len = usize::from(u16::from_le_bytes([corpus[0], corpus[1]]));
    let der = &corpus[2..2 + der_len];
    let mut cert = Cert::new();

    assert_eq!(cert_read_memory(der, &mut cert), 0);
    assert!(cert.imp.is_some());
    assert_eq!(cert_read_memory(der, &mut cert), 0);
    assert!(cert.imp.is_some());
    assert_eq!(cert_read_memory(b"not a certificate", &mut cert), -EINVAL);
    assert!(cert.imp.is_none());
}

#[test]
#[cfg_attr(miri, ignore = "uses OpenSSL to parse certificates")]
fn der_bio_reads_one_certificate_and_rejects_bad_input() {
    let corpus = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../testing/fuzz/corpus/cms/cert-and-signature"
    ))
    .expect("CMS corpus entry");
    let der_len = usize::from(u16::from_le_bytes([corpus[0], corpus[1]]));
    let mut der = corpus[2..2 + der_len].to_vec();

    der.extend_from_slice(b"trailing bytes");
    assert!(x509_from_der_bio(&der).is_ok());
    assert!(x509_from_der_bio(b"not DER").is_err());
}

#[test]
#[cfg_attr(miri, ignore = "uses OpenSSL to generate and decrypt an RSA key")]
fn oaep_encryption_uses_the_supplied_label() {
    let rsa = Rsa::generate(2048).expect("RSA key");
    let n = rsa.n().to_vec();
    let key = PKey::from_rsa(rsa).expect("private key");
    let mut encrypted = [0u8; 256];
    let mut plain = [0u8; 256];

    let len =
        rsa_oaep_encrypt(&n, 0, b"shirudo\0", b"seed", &mut encrypted).expect("encrypt with label");
    assert_eq!(len, encrypted.len());
    let mut decrypt = PkeyCtx::new(&key).expect("decrypt context");
    decrypt.decrypt_init().expect("decrypt init");
    decrypt.set_rsa_padding(Padding::PKCS1_OAEP).expect("OAEP");
    decrypt.set_rsa_oaep_md(Md::sha256()).expect("OAEP digest");
    decrypt.set_rsa_mgf1_md(Md::sha256()).expect("MGF1 digest");
    assert!(
        decrypt
            .decrypt(&encrypted[..len], Some(&mut plain))
            .is_err()
    );
    clear_errors();
    decrypt
        .set_rsa_oaep_label(b"shirudo\0")
        .expect("set matching label");
    let written = decrypt
        .decrypt(&encrypted[..len], Some(&mut plain))
        .expect("decrypt with matching label");
    assert_eq!(&plain[..written], b"seed");

    let len = rsa_oaep_encrypt(&n, 0, b"", b"seed", &mut encrypted).expect("encrypt without label");
    let mut decrypt = PkeyCtx::new(&key).expect("decrypt context");
    decrypt.decrypt_init().expect("decrypt init");
    decrypt.set_rsa_padding(Padding::PKCS1_OAEP).expect("OAEP");
    decrypt.set_rsa_oaep_md(Md::sha256()).expect("OAEP digest");
    decrypt.set_rsa_mgf1_md(Md::sha256()).expect("MGF1 digest");
    let written = decrypt
        .decrypt(&encrypted[..len], Some(&mut plain))
        .expect("decrypt without label");
    assert_eq!(&plain[..written], b"seed");
}

#[test]
#[cfg_attr(miri, ignore = "uses OpenSSL to decode base64")]
fn base64_decode_keeps_libcrypto_input_rules() {
    let mut out = [0u8; 6];

    assert_eq!(base64_decode(b"YQ==\n", &mut out), Ok(1));
    assert_eq!(&out[..1], b"a");
    assert_eq!(base64_decode(b"Y@==", &mut out), Err(-EINVAL));
    assert_eq!(base64_decode(b"YQ==", &mut out[..2]), Err(-EINVAL));
}

/// `n` as a P-384 coordinate, or the r or s of a P-384 signature.
fn p384_bytes(n: &BigNumRef) -> [u8; P384_LEN] {
    n.to_vec_padded(P384_LEN as i32)
        .unwrap()
        .try_into()
        .unwrap()
}

/// A P-384 key made in software, and its point.
fn p384_key() -> (EcKey<Private>, [u8; P384_LEN], [u8; P384_LEN]) {
    let group = EcGroup::from_curve_name(Nid::SECP384R1).unwrap();
    let key = EcKey::generate(&group).unwrap();
    let (mut x, mut y) = (BigNum::new().unwrap(), BigNum::new().unwrap());
    let mut ctx = BigNumContext::new().unwrap();

    key.public_key()
        .affine_coordinates(&group, &mut x, &mut y, &mut ctx)
        .unwrap();
    (key, p384_bytes(&x), p384_bytes(&y))
}

#[test]
#[cfg_attr(miri, ignore = "uses OpenSSL to sign and verify")]
fn ecdsa_p384_verifies_its_digest_under_its_key_alone() {
    let (key, mut x, y) = p384_key();
    let (_, ox, oy) = p384_key();
    let mut digest = [0x5au8; SHA384_LEN];
    let sig = EcdsaSig::sign(&digest, &key).unwrap();
    let (mut r, s) = (p384_bytes(sig.r()), p384_bytes(sig.s()));

    assert_eq!(ecdsa_p384_verify(&x, &y, &digest, &r, &s), 0);
    assert_eq!(ecdsa_p384_verify(&ox, &oy, &digest, &r, &s), -EKEYREJECTED);
    digest[SHA384_LEN - 1] ^= 1;
    assert_eq!(ecdsa_p384_verify(&x, &y, &digest, &r, &s), -EKEYREJECTED);
    digest[SHA384_LEN - 1] ^= 1;
    r[0] ^= 1;
    assert_eq!(ecdsa_p384_verify(&x, &y, &digest, &r, &s), -EKEYREJECTED);
    r[0] ^= 1;
    x[P384_LEN - 1] ^= 1;
    assert_eq!(ecdsa_p384_verify(&x, &y, &digest, &r, &s), -EINVAL);
}

/// The signature of RFC 6979, A.2.6, with SHA-384 over "sample".
#[test]
#[cfg_attr(miri, ignore = "uses OpenSSL to compute the digest and verify")]
fn ecdsa_p384_verifies_the_signature_of_rfc_6979() {
    let point = |hex: &[u8]| {
        let mut out = [0u8; P384_LEN];
        crate::util::hex::decode(hex, &mut out).unwrap();
        out
    };
    let x = point(b"ec3a4e415b4e19a4568618029f427fa5da9a8bc4ae92e02e06aae5286b300c64def8f0ea9055866064a254515480bc13");
    let y = point(b"8015d9b72d7d57244ea8ef9ac0c621896708a59367f9dfb9f54ca84b3f1c9db1288b231c3ae0d4fe7344fd2533264720");
    let r = point(b"94edbb92a5ecb8aad4736e56c691916b3f88140666ce9fa73d64c4ea95ad133c81a648152e44acf96e36dd1e80fabe46");
    let s = point(b"99ef4aeb15f178cea1fe40db2603138f130e740a19624526203b6351d0a3a94fa329c145786e679e7b82c71a38628ac8");
    let mut digest = sha384(b"sample").unwrap();

    assert_eq!(ecdsa_p384_verify(&x, &y, &digest, &r, &s), 0);
    digest[0] ^= 0x01;
    assert_eq!(ecdsa_p384_verify(&x, &y, &digest, &r, &s), -EKEYREJECTED);
}

#[test]
#[cfg_attr(miri, ignore = "uses OpenSSL to compute the digest")]
fn sha384_matches_fips_180_vector() {
    let d = sha384(b"abc").unwrap();

    assert_eq!(
        crate::util::hex::encode(&d),
        [
            &b"cb00753f45a35e8bb5a03d699ac65007272c32ab0eded163"[..],
            b"1a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
        ]
        .concat()
    );
}

/// RFC 4231, test case 1.
#[test]
#[cfg_attr(miri, ignore = "uses OpenSSL to compute the HMAC")]
fn hmac_sha384_matches_rfc_4231() {
    let mac = hmac_sha384(&[0x0b; 20], b"Hi There").unwrap();

    assert_eq!(
        crate::util::hex::encode(&mac),
        [
            &b"afd03944d84895626b0825f4ab46907f15f9dadbe4101ec6"[..],
            b"82aa034c7cebc59cfaea9ea9076ede7f4af152e8b2fa9cb6"
        ]
        .concat()
    );
}

/// RFC 4231, test case 1.
#[test]
#[cfg_attr(miri, ignore = "uses OpenSSL to compute the HMAC")]
fn hmac_sha256_matches_rfc_4231() {
    let mac = hmac(&[0x0b; 20], b"Hi There").unwrap();

    assert_eq!(
        crate::util::hex::encode(&mac),
        b"b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
    );
}

/// The first block CFB makes of zeros with a zero IV is the cipher's
/// block for zeros: under an all-zero key, the hash subkeys of test
/// cases 1 and 13 of the GCM specification.
#[test]
#[cfg_attr(miri, ignore = "uses OpenSSL to encrypt")]
fn aes_cfb_starts_from_the_cipher_of_its_zero_iv() {
    let mut out = [0u8; 34];
    let mut again = [0u8; 33];

    aes128_cfb(&[0; 16], &mut out).unwrap();
    assert_eq!(
        crate::util::hex::encode(&out[..16]),
        b"66e94bd4ef8a2c3b884cfa59ca342b2e"
    );
    out = [0; 34];
    aes256_cfb(&[0; 32], &mut out).unwrap();
    assert_eq!(
        crate::util::hex::encode(&out[..16]),
        b"dc95c078a2408989ad48a21492842087"
    );
    // A stream: 33 bytes encrypt to the first 33 of 34.
    aes256_cfb(&[0; 32], &mut again).unwrap();
    assert_eq!(again, out[..33]);
}

/// As Python's cryptography encrypts it, with the zero IV.
#[test]
#[cfg_attr(miri, ignore = "uses OpenSSL to encrypt")]
fn aes256_cfb_encrypts_with_a_zero_iv() {
    let key: [u8; 32] = core::array::from_fn(|i| i as u8);
    let mut data = *b"shirudo credential, 34 bytes long!";

    aes256_cfb(&key, &mut data).unwrap();
    assert_eq!(
        crate::util::hex::encode(&data),
        b"81f869c45f2df0f0ca81ff0eb84003e9fc12de7c11f94e0068f81027ad0826b07d83"
    );
}

#[test]
#[cfg_attr(miri, ignore = "uses OpenSSL to agree on a secret")]
fn ecdh_p384_agrees_with_the_peer_alone() {
    let (key, mut x, y) = p384_key();
    let (mut ex, mut ey, mut z) = ([0u8; P384_LEN], [0u8; P384_LEN], [0u8; P384_LEN]);

    assert_eq!(ecdh_p384_ephemeral(&x, &y, &mut ex, &mut ey, &mut z), 0);
    let group = EcGroup::from_curve_name(Nid::SECP384R1).unwrap();
    let (ex_bn, ey_bn) = (
        BigNum::from_slice(&ex).unwrap(),
        BigNum::from_slice(&ey).unwrap(),
    );
    let eph = EcKey::from_public_key_affine_coordinates(&group, &ex_bn, &ey_bn).unwrap();
    let eph = PKey::from_ec_key(eph).unwrap();
    let key = PKey::from_ec_key(key).unwrap();
    let mut deriver = Deriver::new(&key).unwrap();
    deriver.set_peer(&eph).unwrap();
    assert_eq!(deriver.derive_to_vec().unwrap(), z);

    x[P384_LEN - 1] ^= 1;
    assert_eq!(
        ecdh_p384_ephemeral(&x, &y, &mut ex, &mut ey, &mut z),
        -EINVAL
    );
    assert_eq!(z, [0; P384_LEN]);
}

#[test]
#[cfg_attr(miri, ignore = "uses OpenSSL to make and read certificates")]
fn cert_pubkey_takes_an_rsa_or_a_p384_key() {
    let ec = signer_with_algorithm("ec", "EC");
    let rsa = signer_with_algorithm("rsa", "RSA");
    let mut pub_key = CertPubkey::empty();
    let mut cert = Cert::new();
    let point = ec.key.ec_key().unwrap();
    let (mut x, mut y) = (BigNum::new().unwrap(), BigNum::new().unwrap());
    let mut ctx = BigNumContext::new().unwrap();

    point
        .public_key()
        .affine_coordinates(point.group(), &mut x, &mut y, &mut ctx)
        .unwrap();
    assert_eq!(cert_read_memory(&ec.der, &mut cert), 0);
    // SAFETY: a read certificate and room for its key.
    assert_eq!(unsafe { cert_pubkey(&cert, &mut pub_key) }, 0);
    assert!(!pub_key.rsa);
    assert_eq!(pub_key.x, p384_bytes(&x));
    assert_eq!(pub_key.y, p384_bytes(&y));
    assert_eq!(cert_read_memory(&rsa.der, &mut cert), 0);
    // SAFETY: a read certificate and room for its key.
    assert_eq!(unsafe { cert_pubkey(&cert, &mut pub_key) }, 0);
    assert!(pub_key.rsa);
    assert_eq!(pub_key.n_len, 256);
}

/// Verifies `leaf` against a bundle that holds only `issuer`.
fn chain_verdict(leaf: &Signer, issuer: &Signer) -> c_int {
    let dir = TempDir::new();
    std::fs::write(dir.join("issuers.pem"), issuer.cert.to_pem().unwrap()).unwrap();
    let bundle = dir.cpath("issuers.pem");
    let mut cert = Cert::new();
    assert_eq!(cert_read_memory(&leaf.der, &mut cert), 0);
    let mut reason = ptr::null();
    // SAFETY: a read cert, the bundle's C string and a place for the reason.
    let ret = unsafe { cert_verify_chain(&cert, bundle.as_ptr(), &mut reason) };
    // SAFETY: cert_verify_chain leaves a C string there.
    let reason = unsafe { CStr::from_ptr(reason) };
    assert_eq!(ret != 0, !reason.is_empty(), "{ret} {reason:?}");
    ret
}

/// A self-signed CA of `algorithm` whose self-signature uses `digest`;
/// None when libcrypto does not sign with it.
fn ca(algorithm: &str, digest: MessageDigest) -> Option<Signer> {
    signer_issue(algorithm, algorithm, None, Some(digest), true)
}

/// A certificate of `algorithm` that `issuer` signed with `digest`; None
/// when libcrypto does not sign with it.
fn issued(algorithm: &str, issuer: &Signer, digest: MessageDigest) -> Option<Signer> {
    signer_issue(algorithm, algorithm, Some(issuer), Some(digest), false)
}

#[test]
#[cfg_attr(miri, ignore = "uses OpenSSL to make and verify certificates")]
fn a_certificate_chains_to_its_issuer_alone() {
    let issuer = ca("RSA", MessageDigest::sha256()).unwrap();
    let other = ca("RSA", MessageDigest::sha256()).unwrap();
    let ec_leaf = issued("EC", &issuer, MessageDigest::sha256()).unwrap();
    let rsa_leaf = issued("RSA", &issuer, MessageDigest::sha256()).unwrap();

    assert_eq!(chain_verdict(&ec_leaf, &issuer), 0);
    assert_eq!(chain_verdict(&rsa_leaf, &issuer), 0);
    assert_eq!(chain_verdict(&ec_leaf, &other), -EKEYREJECTED);
}

#[test]
#[cfg_attr(miri, ignore = "uses OpenSSL to make and verify certificates")]
fn a_chain_under_an_rsa_1024_issuer_is_refused() {
    let issuer = ca("RSA-1024", MessageDigest::sha256()).unwrap();
    let leaf = issued("EC", &issuer, MessageDigest::sha256()).unwrap();

    assert_eq!(chain_verdict(&leaf, &issuer), -EKEYREJECTED);
}

#[test]
#[cfg_attr(miri, ignore = "uses OpenSSL to make and verify certificates")]
fn a_chain_signed_with_sha1_or_md5_is_refused() {
    let issuer = ca("RSA", MessageDigest::sha256()).unwrap();
    for digest in [MessageDigest::sha1(), MessageDigest::md5()] {
        // A libcrypto that does not sign with the digest has nothing to refuse.
        if let Some(leaf) = issued("EC", &issuer, digest) {
            assert_eq!(chain_verdict(&leaf, &issuer), -EKEYREJECTED);
        }
    }
}

/// The self-signature of a trust anchor is not checked.
#[test]
#[cfg_attr(miri, ignore = "uses OpenSSL to make and verify certificates")]
fn an_issuer_self_signed_with_sha1_is_trusted() {
    // A libcrypto that does not sign with SHA-1 has no such anchor.
    let Some(issuer) = ca("RSA", MessageDigest::sha1()) else {
        return;
    };
    let leaf = issued("EC", &issuer, MessageDigest::sha256()).unwrap();

    assert_eq!(chain_verdict(&leaf, &issuer), 0);
}
