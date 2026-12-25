use crate::proto::connect::StreamAuthorizationProof;
use hmac::{Hmac, Mac};
use ring::signature::{self, UnparsedPublicKey};
use sha2::{Digest, Sha256};
use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};
use x509_cert::der::oid::ObjectIdentifier;
use x509_cert::der::{Decode, Encode};
use x509_cert::Certificate;

const OID_CN: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.3");
const OID_RSA_ENCRYPTION: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
const OID_RSA_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.11");
const OID_RSA_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.12");
const OID_RSA_SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.13");
const OID_EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const OID_CURVE_P256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
const OID_CURVE_P384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
const OID_ECDSA_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");
const OID_ECDSA_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3");
const OID_ED25519: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");
const OID_BASIC_CONSTRAINTS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.19");
const OID_KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.15");

pub fn verify_proof(
    proof: &StreamAuthorizationProof,
    ca_cert: Option<&str>,
    auth_token: Option<&str>,
) -> bool {
    let preloaded = ca_cert.map(load_ca_certs);
    verify_proof_with_cas(proof, preloaded.as_deref(), auth_token)
}

pub(crate) fn verify_proof_with_cas(
    proof: &StreamAuthorizationProof,
    ca_certs: Option<&[Certificate]>,
    auth_token: Option<&str>,
) -> bool {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();

    if proof.expires_at <= 0 || now > (proof.expires_at as u64) {
        return false;
    }

    if proof.hops.is_empty() {
        return false;
    }

    let has_cert = proof.hops.iter().any(|h| !h.cert.is_empty());

    if has_cert {
        match ca_certs {
            Some(cas) if !cas.is_empty() => verify_asymmetric_with_cas(proof, cas, now),
            _ => false,
        }
    } else if let Some(token) = auth_token {
        verify_hmac(proof, token)
    } else {
        false
    }
}

pub fn verify_target_portal(proof: &StreamAuthorizationProof, expected_portal: &str) -> bool {
    if proof.target_portal.is_empty() {
        return false;
    }
    if !expected_portal.is_empty() && proof.target_portal != expected_portal {
        return false;
    }
    true
}

pub(crate) fn get_signable_bytes(
    proof: &StreamAuthorizationProof,
    node_id: &str,
    up_to_hop: usize,
) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(proof.session_id.as_bytes());
    hasher.update((proof.expires_at as u64).to_be_bytes());
    hasher.update(proof.target_portal.as_bytes());

    if let Some(client) = &proof.client {
        hasher.update(client.user_id.as_bytes());
        hasher.update(client.realm.as_bytes());
        let mut keys: Vec<&String> = client.claims.keys().collect();
        keys.sort();
        for k in keys {
            hasher.update(k.as_bytes());
            hasher.update(client.claims.get(k).unwrap().as_bytes());
        }
    }

    hasher.update(node_id.as_bytes());

    for hop in proof.hops.iter().take(up_to_hop) {
        hasher.update(hop.node_id.as_bytes());
        hasher.update(&hop.signature);
    }

    hasher.finalize().to_vec()
}

pub(crate) const PROOF_VERSION_V2: u32 = 2;
const PROOF_V2_DOMAIN: &[u8] = b"swiish-proof-v2\x00";

fn write_len_prefixed(hasher: &mut Sha256, data: &[u8]) {
    hasher.update((data.len() as u32).to_be_bytes());
    hasher.update(data);
}

pub(crate) fn get_signable_bytes_v2(
    proof: &StreamAuthorizationProof,
    node_id: &str,
    up_to_hop: usize,
) -> Vec<u8> {
    let mut hasher = Sha256::new();
    hasher.update(PROOF_V2_DOMAIN);
    write_len_prefixed(&mut hasher, proof.session_id.as_bytes());
    hasher.update((proof.expires_at as u64).to_be_bytes());
    write_len_prefixed(&mut hasher, proof.target_portal.as_bytes());

    if let Some(client) = &proof.client {
        hasher.update([0x01u8]);
        write_len_prefixed(&mut hasher, client.user_id.as_bytes());
        write_len_prefixed(&mut hasher, client.realm.as_bytes());
        hasher.update((client.claims.len() as u32).to_be_bytes());
        let mut keys: Vec<&String> = client.claims.keys().collect();
        keys.sort();
        for k in keys {
            write_len_prefixed(&mut hasher, k.as_bytes());
            write_len_prefixed(&mut hasher, client.claims.get(k).unwrap().as_bytes());
        }
    } else {
        hasher.update([0x00u8]);
    }

    write_len_prefixed(&mut hasher, node_id.as_bytes());
    let prev_count = proof.hops.len().min(up_to_hop);
    hasher.update((prev_count as u32).to_be_bytes());
    for hop in proof.hops.iter().take(prev_count) {
        write_len_prefixed(&mut hasher, hop.node_id.as_bytes());
        write_len_prefixed(&mut hasher, &hop.signature);
    }

    hasher.finalize().to_vec()
}

pub(crate) fn signable_bytes_for_version(
    proof: &StreamAuthorizationProof,
    node_id: &str,
    up_to_hop: usize,
) -> Option<Vec<u8>> {
    match proof.version {
        0 | 1 => Some(get_signable_bytes(proof, node_id, up_to_hop)),
        PROOF_VERSION_V2 => Some(get_signable_bytes_v2(proof, node_id, up_to_hop)),
        _ => None,
    }
}

fn verify_hmac(proof: &StreamAuthorizationProof, token: &str) -> bool {
    if proof.hops.is_empty() || token.is_empty() {
        return false;
    }
    for (i, hop) in proof.hops.iter().enumerate() {
        if hop.key_type != "hmac-sha256" || hop.signature.is_empty() {
            return false;
        }
        let signable_bytes = match signable_bytes_for_version(proof, &hop.node_id, i) {
            Some(b) => b,
            None => return false,
        };
        let mut mac = match Hmac::<Sha256>::new_from_slice(token.as_bytes()) {
            Ok(m) => m,
            Err(_) => return false,
        };
        mac.update(&signable_bytes);
        if mac.verify_slice(&hop.signature).is_err() {
            return false;
        }
    }
    true
}

pub(crate) fn load_ca_certs(ca_source: &str) -> Vec<Certificate> {
    let pem_bytes = if ca_source.contains("-----BEGIN CERTIFICATE-----") {
        ca_source.as_bytes().to_vec()
    } else {
        match fs::read(ca_source) {
            Ok(b) => b,
            Err(_) => return Vec::new(),
        }
    };

    let mut slice: &[u8] = &pem_bytes;
    let ders = match rustls_pemfile::certs(&mut slice).collect::<Result<Vec<_>, _>>() {
        Ok(c) => c,
        Err(_) => return Vec::new(),
    };

    ders.into_iter()
        .filter_map(|der| Certificate::from_der(der.as_ref()).ok())
        .collect()
}

fn cert_is_valid_at(cert: &Certificate, now_secs: u64) -> bool {
    let nb = cert.tbs_certificate.validity.not_before.to_unix_duration().as_secs();
    let na = cert.tbs_certificate.validity.not_after.to_unix_duration().as_secs();
    now_secs >= nb && now_secs <= na
}

fn cert_common_name(cert: &Certificate) -> Option<String> {
    for rdn in &cert.tbs_certificate.subject.0 {
        for atv in rdn.0.iter() {
            if atv.oid == OID_CN {
                if let Ok(s) = std::str::from_utf8(atv.value.value()) {
                    return Some(s.to_string());
                }
            }
        }
    }
    None
}

fn ec_curve_oid(cert: &Certificate) -> Option<ObjectIdentifier> {
    let params = cert
        .tbs_certificate
        .subject_public_key_info
        .algorithm
        .parameters
        .as_ref()?;
    ObjectIdentifier::from_der(&params.to_der().ok()?).ok()
}

fn cert_sig_algorithm(
    sig_oid: ObjectIdentifier,
    issuer_cert: &Certificate,
) -> Option<&'static dyn signature::VerificationAlgorithm> {
    let issuer_alg = issuer_cert.tbs_certificate.subject_public_key_info.algorithm.oid;
    if issuer_alg == OID_RSA_ENCRYPTION {
        if sig_oid == OID_RSA_SHA256 {
            return Some(&signature::RSA_PKCS1_2048_8192_SHA256);
        }
        if sig_oid == OID_RSA_SHA384 {
            return Some(&signature::RSA_PKCS1_2048_8192_SHA384);
        }
        if sig_oid == OID_RSA_SHA512 {
            return Some(&signature::RSA_PKCS1_2048_8192_SHA512);
        }
    } else if issuer_alg == OID_EC_PUBLIC_KEY {
        let curve = ec_curve_oid(issuer_cert)?;
        if curve == OID_CURVE_P256 {
            if sig_oid == OID_ECDSA_SHA256 {
                return Some(&signature::ECDSA_P256_SHA256_ASN1);
            }
            if sig_oid == OID_ECDSA_SHA384 {
                return Some(&signature::ECDSA_P256_SHA384_ASN1);
            }
        } else if curve == OID_CURVE_P384 {
            if sig_oid == OID_ECDSA_SHA256 {
                return Some(&signature::ECDSA_P384_SHA256_ASN1);
            }
            if sig_oid == OID_ECDSA_SHA384 {
                return Some(&signature::ECDSA_P384_SHA384_ASN1);
            }
        }
    } else if issuer_alg == OID_ED25519 && sig_oid == OID_ED25519 {
        return Some(&signature::ED25519);
    }
    None
}

fn verify_cert_issued_by(leaf: &Certificate, ca: &Certificate, now_secs: u64) -> bool {
    if !cert_is_valid_at(ca, now_secs) {
        return false;
    }
    if leaf.tbs_certificate.issuer != ca.tbs_certificate.subject {
        return false;
    }
    let tbs_der = match leaf.tbs_certificate.to_der() {
        Ok(b) => b,
        Err(_) => return false,
    };
    let alg = match cert_sig_algorithm(leaf.signature_algorithm.oid, ca) {
        Some(a) => a,
        None => return false,
    };
    let ca_key_bytes = ca
        .tbs_certificate
        .subject_public_key_info
        .subject_public_key
        .raw_bytes();
    let sig_bytes = leaf.signature.raw_bytes();
    UnparsedPublicKey::new(alg, ca_key_bytes)
        .verify(&tbs_der, sig_bytes)
        .is_ok()
}

fn verify_hop_signature(leaf: &Certificate, signable: &[u8], sig: &[u8]) -> bool {
    if sig.is_empty() {
        return false;
    }
    let spki = &leaf.tbs_certificate.subject_public_key_info;
    let key_bytes = spki.subject_public_key.raw_bytes();
    let alg_oid = spki.algorithm.oid;

    if alg_oid == OID_RSA_ENCRYPTION {
        return UnparsedPublicKey::new(&signature::RSA_PKCS1_2048_8192_SHA256, key_bytes)
            .verify(signable, sig)
            .is_ok();
    }
    if alg_oid == OID_EC_PUBLIC_KEY {
        let curve = match ec_curve_oid(leaf) {
            Some(c) => c,
            None => return false,
        };
        let verify_alg: &'static dyn signature::VerificationAlgorithm = if curve == OID_CURVE_P256 {
            &signature::ECDSA_P256_SHA256_ASN1
        } else if curve == OID_CURVE_P384 {
            &signature::ECDSA_P384_SHA256_ASN1
        } else {
            return false;
        };
        return UnparsedPublicKey::new(verify_alg, key_bytes)
            .verify(signable, sig)
            .is_ok();
    }
    if alg_oid == OID_ED25519 {
        // Go's SignProofAsymmetric signs sha256(signable) directly for Ed25519.
        let digest = Sha256::digest(signable);
        return UnparsedPublicKey::new(&signature::ED25519, key_bytes)
            .verify(&digest, sig)
            .is_ok();
    }
    false
}

fn cert_is_ca(cert: &Certificate) -> bool {
    let Some(exts) = &cert.tbs_certificate.extensions else {
        return false;
    };
    for ext in exts.iter() {
        if ext.extn_id == OID_BASIC_CONSTRAINTS {
            // BasicConstraints ::= SEQUENCE { cA BOOLEAN DEFAULT FALSE, ... }
            // DER: 30 len [01 01 ff ...]
            let raw = ext.extn_value.as_bytes();
            if raw.len() >= 5 && raw[0] == 0x30 && raw[2] == 0x01 && raw[3] == 0x01 && raw[4] != 0x00 {
                return true;
            }
        }
    }
    false
}

fn cert_allows_digital_signature(cert: &Certificate) -> bool {
    let Some(exts) = &cert.tbs_certificate.extensions else {
        return true;
    };
    for ext in exts.iter() {
        if ext.extn_id == OID_KEY_USAGE {
            // KeyUsage ::= BIT STRING (DER: 03 len unused_bits first_byte ...)
            // digitalSignature is bit 0 (MSB 0x80 of first_byte).
            let raw = ext.extn_value.as_bytes();
            if raw.len() >= 4 && raw[0] == 0x03 {
                return (raw[3] & 0x80) != 0;
            }
            return false;
        }
    }
    true
}

fn verify_asymmetric_with_cas(proof: &StreamAuthorizationProof, ca_certs: &[Certificate], now_secs: u64) -> bool {
    if ca_certs.is_empty() {
        return false;
    }

    for (i, hop) in proof.hops.iter().enumerate() {
        if hop.key_type != "asymmetric" && hop.key_type != "ed25519" {
            return false;
        }
        if hop.cert.is_empty() {
            return false;
        }
        let leaf = match Certificate::from_der(&hop.cert) {
            Ok(c) => c,
            Err(_) => return false,
        };
        if cert_is_ca(&leaf) || !cert_allows_digital_signature(&leaf) {
            return false;
        }
        let is_ed = leaf.tbs_certificate.subject_public_key_info.algorithm.oid == OID_ED25519;
        if (is_ed && hop.key_type != "ed25519") || (!is_ed && hop.key_type != "asymmetric") {
            return false;
        }
        if !cert_is_valid_at(&leaf, now_secs) {
            return false;
        }
        match cert_common_name(&leaf) {
            Some(cn) if cn == hop.node_id => {}
            _ => return false,
        }
        let trusted = ca_certs
            .iter()
            .any(|ca| verify_cert_issued_by(&leaf, ca, now_secs));
        if !trusted {
            return false;
        }

        let signable = match signable_bytes_for_version(proof, &hop.node_id, i) {
            Some(b) => b,
            None => return false,
        };
        if !verify_hop_signature(&leaf, &signable, &hop.signature) {
            return false;
        }
    }

    true
}
