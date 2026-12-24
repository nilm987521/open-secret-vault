//! 讀取共用的 `testvectors/*.json`，確認實作與固定向量一致。
use crypto::{SymmetricKey, aead, kdf::{self, KdfParams}};
use serde_json::Value;

fn load(name: &str) -> Vec<Value> {
    let path = format!("{}/../../testvectors/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}
fn h(v: &Value, k: &str) -> Vec<u8> {
    hex::decode(v[k].as_str().unwrap()).unwrap()
}

#[test]
fn kdf_vectors() {
    for c in load("kdf.json") {
        let salt: [u8; 16] = h(&c, "salt_hex").try_into().unwrap();
        let p = KdfParams {
            memory_kib: c["memory_kib"].as_u64().unwrap() as u32,
            iterations: c["iterations"].as_u64().unwrap() as u32,
            parallelism: c["parallelism"].as_u64().unwrap() as u32,
        };
        let k = kdf::derive_account_unlock_key(
            c["master_password_utf8"].as_str().unwrap().as_bytes(),
            c["secret_key_utf8"].as_str().unwrap().as_bytes(),
            &salt,
            p,
        )
        .unwrap();
        assert_eq!(k.as_bytes().to_vec(), h(&c, "account_unlock_key_hex"), "{}", c["name"]);
    }
}

#[test]
fn aead_vectors() {
    for c in load("aead.json") {
        let key = SymmetricKey::from_bytes(h(&c, "key_hex").try_into().unwrap());
        let nonce: [u8; 24] = h(&c, "nonce_hex").try_into().unwrap();
        let out = aead::encrypt_with_nonce(&key, &nonce, &h(&c, "aad_hex"), &h(&c, "plaintext_hex")).unwrap();
        assert_eq!(out, h(&c, "output_hex"), "{}", c["name"]);
        let pt = aead::decrypt(&key, &h(&c, "aad_hex"), &out).unwrap();
        assert_eq!(pt, h(&c, "plaintext_hex"));
    }
}

#[test]
fn signing_vectors() {
    use crypto::sign::{self, Member, VerifyingKey};
    for c in load("signing.json") {
        let name = c["name"].as_str().unwrap();
        let s = |k: &str| c[k].as_str().unwrap().to_string();
        let u = |k: &str| c[k].as_u64().unwrap();
        let vk = VerifyingKey::from_bytes(&h(&c, "signing_public_key_hex")).unwrap();
        let msg = match c["kind"].as_str().unwrap() {
            "account" => {
                let (a, b, p, salt) = (h(&c, "encrypted_private_key_hex"), h(&c, "recovery_wrapped_private_key_hex"), h(&c, "public_key_hex"), h(&c, "kdf_salt_hex"));
                sign::account_message(&sign::AccountRecord {
                    version: u("version"), schema_version: u("schema_version"), public_key: &p, signing_public_key: &vk.to_bytes(),
                    encrypted_private_key: &a, recovery_wrapped_private_key: &b, kdf_salt: &salt,
                    kdf_memory_kib: u("kdf_memory_kib"), kdf_iterations: u("kdf_iterations"), kdf_parallelism: u("kdf_parallelism"),
                })
            }
            "vault" => {
                let hx = |m: &serde_json::Value, k: &str| hex::decode(m[k].as_str().unwrap()).unwrap();
                let st = |m: &serde_json::Value, k: &str| m[k].as_str().unwrap().to_string();
                let raw: Vec<_> = c["members"].as_array().unwrap().iter()
                    .map(|m| (st(m, "entity"), st(m, "role"), hx(m, "wrapped_vault_key_hex"), hx(m, "public_key_hex"), hx(m, "signing_public_key_hex")))
                    .collect();
                let ms: Vec<Member> = raw.iter().map(|(e, r, w, p, k)| Member { entity: e, role: r, wrapped_vault_key: w, public_key: p, signing_public_key: k }).collect();
                let md = sign::members_digest(&ms);
                assert_eq!(hex::encode(md), s("members_digest_hex"), "{name}");
                let fraw: Vec<_> = c["former_members"].as_array().unwrap().iter()
                    .map(|m| (st(m, "entity"), st(m, "role"), hx(m, "signing_public_key_hex"), m["removed_at"].as_u64().unwrap()))
                    .collect();
                let fs: Vec<sign::FormerMember> = fraw.iter().map(|(e, r, k, at)| sign::FormerMember { entity: e, role: r, signing_public_key: k, removed_at: *at }).collect();
                let fd = sign::former_members_digest(&fs);
                assert_eq!(hex::encode(fd), s("former_members_digest_hex"), "{name}");
                sign::vault_message(&sign::VaultRecord {
                    vault_id: &s("vault_id"), version: u("version"), encrypted_metadata: &h(&c, "encrypted_metadata_hex"), members_digest: &md,
                    former_members_digest: &fd, key_history: &h(&c, "key_history_hex"), rotation_pending: c["rotation_pending"].as_bool().unwrap(), signer: &s("signer"),
                })
            }
            "account_rotation" => {
                let msg = sign::account_rotation_message(&h(&c, "old_signing_public_key_hex"), &h(&c, "account_message_hex"));
                // 舊金鑰的「同意輪替」簽章也要通過
                VerifyingKey::from_bytes(&h(&c, "old_signing_public_key_hex")).unwrap().verify(&msg, &h(&c, "old_key_signature_hex")).expect("old key consent");
                msg
            }
            "vault_delete" => sign::vault_delete_message(&s("vault_id"), u("expected_version"), &s("signer")),
            "item" => {
                let prev: [u8; 32] = h(&c, "prev_hash_hex").try_into().unwrap();
                sign::item_message(&sign::ItemRecord {
                    vault_id: &s("vault_id"), item_id: &s("item_id"), version: u("version"), vault_version: u("vault_version"), prev_hash: &prev,
                    envelope: &h(&c, "envelope_hex"), deleted: c["deleted"].as_bool().unwrap(), signer: &s("signer"),
                })
            }
            k => panic!("unknown kind {k}"),
        };
        assert_eq!(hex::encode(&msg), s("message_hex"), "{name}: message encoding changed");
        vk.verify(&msg, &h(&c, "signature_hex")).unwrap_or_else(|_| panic!("{name}: signature invalid"));
        if let Some(rh) = c.get("record_hash_hex") {
            assert_eq!(hex::encode(sign::record_hash(&msg)), rh.as_str().unwrap(), "{name}");
        }
    }
}

#[test]
fn identity_vectors() {
    use crypto::{identity::{self, ShareCode}, sign::VerifyingKey, wrap::PublicKey};
    for c in load("identity.json") {
        let name = c["name"].as_str().unwrap();
        let (pk, spk) = (h(&c, "public_key_hex"), h(&c, "signing_public_key_hex"));
        let fp = identity::fingerprint(&pk.clone().try_into().unwrap(), &spk.clone().try_into().unwrap());
        assert_eq!(fp.to_vec(), h(&c, "fingerprint_hex"), "{name}");
        assert_eq!(identity::format_fingerprint(&fp), c["fingerprint"].as_str().unwrap(), "{name}");
        let sc = ShareCode::new(c["entity"].as_str().unwrap(), &PublicKey::from_bytes(&pk).unwrap(), &VerifyingKey::from_bytes(&spk).unwrap()).unwrap();
        assert_eq!(sc.encode(), c["share_code"].as_str().unwrap(), "{name}");
        assert_eq!(ShareCode::parse(c["share_code"].as_str().unwrap()).unwrap(), sc, "{name}");
    }
}
