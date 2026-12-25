use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};
use swiish_sdk::{verify_proof, ClientIdentity, HopSignature, StreamAuthorizationProof};

fn write_len_prefixed(h: &mut Sha256, b: &[u8]) {
    h.update((b.len() as u32).to_be_bytes());
    h.update(b);
}

fn signable_bytes_v2(proof: &StreamAuthorizationProof, node_id: &str, up_to_hop: usize) -> Vec<u8> {
    let mut h = Sha256::new();
    h.update(b"swiish-proof-v2\0");
    write_len_prefixed(&mut h, proof.session_id.as_bytes());
    h.update((proof.expires_at as u64).to_be_bytes());
    write_len_prefixed(&mut h, proof.target_portal.as_bytes());
    if let Some(c) = &proof.client {
        h.update([0x01]);
        write_len_prefixed(&mut h, c.user_id.as_bytes());
        write_len_prefixed(&mut h, c.realm.as_bytes());
        let mut keys: Vec<&String> = c.claims.keys().collect();
        keys.sort();
        h.update((keys.len() as u32).to_be_bytes());
        for k in keys {
            write_len_prefixed(&mut h, k.as_bytes());
            write_len_prefixed(&mut h, c.claims[k].as_bytes());
        }
    } else {
        h.update([0x00]);
    }
    write_len_prefixed(&mut h, node_id.as_bytes());
    let prior: Vec<_> = proof.hops.iter().take(up_to_hop).collect();
    h.update((prior.len() as u32).to_be_bytes());
    for hop in prior {
        write_len_prefixed(&mut h, hop.node_id.as_bytes());
        write_len_prefixed(&mut h, &hop.signature);
    }
    h.finalize().to_vec()
}

fn openssl(args: &[&str]) {
    let out = Command::new("openssl").args(args).output().expect("run openssl");
    assert!(
        out.status.success(),
        "openssl command failed with status {:?}: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn make_ca_and_leaf(dir: &Path, key_type: &str, leaf_cn: &str) -> (String, Vec<u8>, std::path::PathBuf) {
    let ca_key = dir.join("ca.key");
    let ca_pem = dir.join("ca.pem");
    let leaf_key = dir.join("leaf.key");
    let leaf_csr = dir.join("leaf.csr");
    let leaf_ext = dir.join("leaf.ext");
    let leaf_pem = dir.join("leaf.pem");
    let leaf_der = dir.join("leaf.der");

    match key_type {
        "ec-p256" => {
            openssl(&["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", ca_key.to_str().unwrap()]);
            openssl(&["ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", leaf_key.to_str().unwrap()]);
        }
        "rsa" => {
            openssl(&["genrsa", "-out", ca_key.to_str().unwrap(), "2048"]);
            openssl(&["genrsa", "-out", leaf_key.to_str().unwrap(), "2048"]);
        }
        "ed25519" => {
            openssl(&["genpkey", "-algorithm", "ED25519", "-out", ca_key.to_str().unwrap()]);
            openssl(&["genpkey", "-algorithm", "ED25519", "-out", leaf_key.to_str().unwrap()]);
        }
        other => panic!("unsupported key type {other}"),
    }

    openssl(&[
        "req", "-x509", "-new", "-key", ca_key.to_str().unwrap(),
        "-out", ca_pem.to_str().unwrap(), "-days", "1",
        "-subj", "/CN=test-ca",
        "-addext", "basicConstraints=critical,CA:TRUE",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign",
    ]);
    openssl(&[
        "req", "-new", "-key", leaf_key.to_str().unwrap(),
        "-out", leaf_csr.to_str().unwrap(),
        "-subj", &format!("/CN={}", leaf_cn),
    ]);
    fs::write(&leaf_ext, "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n").unwrap();
    openssl(&[
        "x509", "-req", "-in", leaf_csr.to_str().unwrap(),
        "-CA", ca_pem.to_str().unwrap(), "-CAkey", ca_key.to_str().unwrap(),
        "-CAcreateserial", "-out", leaf_pem.to_str().unwrap(), "-days", "1",
        "-extfile", leaf_ext.to_str().unwrap(),
    ]);
    openssl(&[
        "x509", "-in", leaf_pem.to_str().unwrap(), "-outform", "DER", "-out", leaf_der.to_str().unwrap(),
    ]);

    (
        ca_pem.to_str().unwrap().to_string(),
        fs::read(&leaf_der).unwrap(),
        leaf_key,
    )
}

fn openssl_sign(dir: &Path, key_path: &Path, key_type: &str, signable: &[u8]) -> Vec<u8> {
    let data_path = dir.join("to_sign.bin");
    let sig_path = dir.join("sig.bin");
    if key_type == "ed25519" {
        // Go's SignProofAsymmetric signs sha256(signable) for Ed25519.
        let digest = Sha256::digest(signable);
        fs::write(&data_path, digest.as_slice()).unwrap();
        openssl(&[
            "pkeyutl", "-sign", "-inkey", key_path.to_str().unwrap(),
            "-rawin", "-in", data_path.to_str().unwrap(),
            "-out", sig_path.to_str().unwrap(),
        ]);
    } else {
        fs::write(&data_path, signable).unwrap();
        openssl(&[
            "dgst", "-sha256", "-sign", key_path.to_str().unwrap(),
            "-out", sig_path.to_str().unwrap(), data_path.to_str().unwrap(),
        ]);
    }
    fs::read(&sig_path).unwrap()
}

fn future_epoch() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64 + 300
}

#[test]
fn test_verify_asymmetric_ecdsa_rsa_ed25519_and_rejections() {
    for key_type in ["ec-p256", "rsa", "ed25519"] {
        let dir = std::env::temp_dir().join(format!("swiish_proof_{}_{}", key_type, std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let (ca_path, leaf_der, leaf_key) = make_ca_and_leaf(&dir, key_type, "gw-node-1");

        let mut claims = HashMap::new();
        claims.insert("email".into(), "alice@example.com".into());

        let mut proof = StreamAuthorizationProof {
            session_id: "sess-1".into(),
            expires_at: future_epoch(),
            target_portal: "http://my-app".into(),
            client: Some(ClientIdentity {
                user_id: "alice".into(),
                realm: "acme".into(),
                claims,
            }),
            hops: vec![],
            version: 2,
        };

        let signable = signable_bytes_v2(&proof, "gw-node-1", 0);
        let sig = openssl_sign(&dir, &leaf_key, key_type, &signable);
        proof.hops.push(HopSignature {
            node_id: "gw-node-1".into(),
            signature: sig,
            key_type: if key_type == "ed25519" { "ed25519".into() } else { "asymmetric".into() },
            cert: leaf_der,
        });

        assert!(verify_proof(&proof, Some(&ca_path), None), "valid {key_type} proof should pass");

        // Unsupported version must be rejected.
        let mut bad_ver = proof.clone();
        bad_ver.version = 99;
        assert!(!verify_proof(&bad_ver, Some(&ca_path), None), "unsupported version must fail for {key_type}");

        // Invalid key type must be rejected.
        let mut bad_kt = proof.clone();
        bad_kt.hops[0].key_type = if key_type == "ed25519" { "ed25519-v2".into() } else { "asymmetric-v2".into() };
        assert!(!verify_proof(&bad_kt, Some(&ca_path), None), "invalid key_type must fail for {key_type}");

        // CA cert used as leaf must be rejected.
        let ca_der_path = dir.join("ca.der");
        openssl(&["x509", "-in", &ca_path, "-outform", "DER", "-out", ca_der_path.to_str().unwrap()]);
        let mut ca_leaf = proof.clone();
        ca_leaf.hops[0].cert = fs::read(&ca_der_path).unwrap();
        ca_leaf.hops[0].node_id = "test-ca".into();
        assert!(!verify_proof(&ca_leaf, Some(&ca_path), None), "CA leaf cert must fail for {key_type}");

        // Missing CA must fail closed.
        assert!(!verify_proof(&proof, None, Some("some-token")), "missing CA must fail closed for {key_type}");

        // Wrong signature must fail.
        let mut bad_sig = proof.clone();
        bad_sig.hops[0].signature[0] ^= 0xff;
        assert!(!verify_proof(&bad_sig, Some(&ca_path), None), "tampered sig must fail for {key_type}");

        // Tampered claim must fail.
        let mut bad_claim = proof.clone();
        bad_claim.client.as_mut().unwrap().claims.insert("email".into(), "mallory@example.com".into());
        assert!(!verify_proof(&bad_claim, Some(&ca_path), None), "tampered claims must fail for {key_type}");

        // CN mismatch must fail.
        let mut wrong_cn = proof.clone();
        wrong_cn.hops[0].node_id = "other-node".into();
        assert!(!verify_proof(&wrong_cn, Some(&ca_path), None), "CN mismatch must fail for {key_type}");

        // Untrusted CA must fail.
        let other_dir = dir.join("other_ca");
        fs::create_dir_all(&other_dir).unwrap();
        let (other_ca, _, _) = make_ca_and_leaf(&other_dir, key_type, "gw-node-1");
        assert!(!verify_proof(&proof, Some(&other_ca), None), "untrusted CA must fail for {key_type}");

        // Expired proof must fail.
        let mut expired = proof.clone();
        expired.expires_at = 1;
        assert!(!verify_proof(&expired, Some(&ca_path), None), "expired proof must fail for {key_type}");

        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn test_verify_hmac_multi_hop_chain() {
    let token = "shared-secret-token";
    let mut proof = StreamAuthorizationProof {
        session_id: "sess-hmac".into(),
        expires_at: future_epoch(),
        target_portal: "http://app".into(),
        client: None,
        hops: vec![],
        version: 2,
    };

    for node in ["gw-1", "relay-2"] {
        let signable = signable_bytes_v2(&proof, node, proof.hops.len());
        let mut mac = Hmac::<Sha256>::new_from_slice(token.as_bytes()).unwrap();
        mac.update(&signable);
        proof.hops.push(HopSignature {
            node_id: node.into(),
            signature: mac.finalize().into_bytes().to_vec(),
            key_type: "hmac-sha256".into(),
            cert: vec![],
        });
    }

    assert!(verify_proof(&proof, None, Some(token)));
    assert!(!verify_proof(&proof, None, Some("wrong-token")));

    // Unsupported version must be rejected.
    let mut bad_ver = proof.clone();
    bad_ver.version = 99;
    assert!(!verify_proof(&bad_ver, None, Some(token)));

    // Invalid key type must be rejected.
    let mut bad_kt = proof.clone();
    bad_kt.hops[0].key_type = "hmac-sha256-v2".into();
    assert!(!verify_proof(&bad_kt, None, Some(token)));

    // Tampering the second hop must fail (verifies multi-hop, not just hop 0).
    let mut bad_hop2 = proof.clone();
    bad_hop2.hops[1].signature[0] ^= 0xff;
    assert!(!verify_proof(&bad_hop2, None, Some(token)));

    // Empty hops must fail.
    let mut empty = proof.clone();
    empty.hops.clear();
    assert!(!verify_proof(&empty, None, Some(token)));
}

#[test]
fn test_v2_proof_digest_vector() {
    let mut claims = HashMap::new();
    claims.insert("email".into(), "alice@example.com".into());
    claims.insert("role".into(), "admin".into());
    let proof = StreamAuthorizationProof {
        session_id: "sess-vector-1".into(),
        expires_at: 1893456000,
        target_portal: "http://app.acme.swii.sh".into(),
        client: Some(ClientIdentity {
            user_id: "alice".into(),
            realm: "acme".into(),
            claims,
        }),
        hops: vec![HopSignature {
            node_id: "gw-1".into(),
            key_type: "hmac-sha256".into(),
            signature: vec![0x01, 0x02, 0x03, 0x04],
            cert: vec![],
        }],
        version: 2,
    };
    let digest = signable_bytes_v2(&proof, "relay-2", proof.hops.len());
    let hex: String = digest.iter().map(|b| format!("{:02x}", b)).collect();
    assert_eq!(hex, "81d51e377e2e1f9f701ce5e45e883a51ebb072f40f66f2b4ef4118c3fd2d49d6");
}
