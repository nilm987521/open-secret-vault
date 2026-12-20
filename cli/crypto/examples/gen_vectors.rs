//! 產生 `testvectors/*.json`。執行：`cargo run -p crypto --example gen_vectors`
use crypto::{SymmetricKey, aead, kdf::{self, KdfParams}, sign::{self, Member, SigningKey}};
use std::fs;

fn main() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../testvectors");
    fs::create_dir_all(dir).unwrap();

    let mut kdf_cases = vec![];
    for (name, pw, sk, p) in [
        ("small", "correct horse battery staple", "OSV1-TEST-SECRET-KEY", KdfParams { memory_kib: 64, iterations: 3, parallelism: 1 }),
        ("default", "密碼-with-unicode", "OSV1-ANOTHER-KEY", KdfParams::default()),
    ] {
        let salt: [u8; 16] = core::array::from_fn(|i| i as u8);
        let k = kdf::derive_account_unlock_key(pw.as_bytes(), sk.as_bytes(), &salt, p).unwrap();
        kdf_cases.push(serde_json::json!({
            "name": name,
            "master_password_utf8": pw, "secret_key_utf8": sk,
            "salt_hex": hex::encode(salt),
            "memory_kib": p.memory_kib, "iterations": p.iterations, "parallelism": p.parallelism,
            "account_unlock_key_hex": hex::encode(k.as_bytes()),
        }));
    }
    fs::write(format!("{dir}/kdf.json"), serde_json::to_string_pretty(&kdf_cases).unwrap() + "\n").unwrap();

    let key = SymmetricKey::from_bytes(core::array::from_fn(|i| 0xA0 + i as u8));
    let nonce: [u8; 24] = core::array::from_fn(|i| i as u8);
    let mut aead_cases = vec![];
    for (name, aad, pt) in [("empty", &b""[..], &b""[..]), ("item", &b"vault-1/item-9/v3"[..], "秘密 secret".as_bytes())] {
        let ct = aead::encrypt_with_nonce(&key, &nonce, aad, pt).unwrap();
        aead_cases.push(serde_json::json!({
            "name": name, "key_hex": hex::encode(key.as_bytes()),
            "aad_hex": hex::encode(aad), "plaintext_hex": hex::encode(pt),
            "nonce_hex": hex::encode(nonce), "output_hex": hex::encode(ct),
        }));
    }
    fs::write(format!("{dir}/aead.json"), serde_json::to_string_pretty(&aead_cases).unwrap() + "\n").unwrap();

    // 簽章向量：Ed25519 是確定性的，所以簽章也固定。外掛（Go）以同樣的輸入重建訊息並驗證。
    let key = SigningKey::from_seed(&core::array::from_fn::<u8, 32, _>(|i| 0x40 + i as u8)).unwrap();
    let pk = key.verifying_key().to_bytes();
    let vid = "0123456789abcdef0123456789abcdef";
    let iid = "fedcba9876543210fedcba9876543210";
    let ent = "entity-1111";
    let b = |n: u8, len: usize| -> Vec<u8> { (0..len).map(|i| n.wrapping_add(i as u8)).collect() };
    let mut sig_cases = vec![];
    let mut push = |name: &str, msg: Vec<u8>, extra: serde_json::Value| {
        let mut v = serde_json::json!({
            "name": name,
            "signing_public_key_hex": hex::encode(pk),
            "message_hex": hex::encode(&msg),
            "signature_hex": hex::encode(key.sign(&msg)),
        });
        for (k, val) in extra.as_object().unwrap() {
            v[k] = val.clone();
        }
        sig_cases.push(v);
    };

    let (epk, rpk, pubk, salt) = (b(1, 72), b(2, 80), b(3, 32), b(4, 16));
    let acct = sign::AccountRecord {
        version: 3, schema_version: 2, public_key: &pubk, signing_public_key: &pk, encrypted_private_key: &epk,
        recovery_wrapped_private_key: &rpk, kdf_salt: &salt, kdf_memory_kib: 65536, kdf_iterations: 3, kdf_parallelism: 4,
    };
    push("account", sign::account_message(&acct), serde_json::json!({
        "kind": "account", "version": 3, "schema_version": 2,
        "public_key_hex": hex::encode(&pubk), "encrypted_private_key_hex": hex::encode(&epk),
        "recovery_wrapped_private_key_hex": hex::encode(&rpk), "kdf_salt_hex": hex::encode(&salt),
        "kdf_memory_kib": 65536, "kdf_iterations": 3, "kdf_parallelism": 4,
    }));

    let (meta, wk1, wk2) = (b(9, 40), b(10, 60), b(11, 60));
    let members = [Member { entity: "entity-2222", role: "reader", wrapped_vault_key: &wk2 }, Member { entity: ent, role: "owner", wrapped_vault_key: &wk1 }];
    let md = sign::members_digest(&members);
    let history = b(30, 49);
    push("vault", sign::vault_message(vid, 2, &meta, &md, &history, ent), serde_json::json!({
        "kind": "vault", "vault_id": vid, "version": 2, "encrypted_metadata_hex": hex::encode(&meta), "signer": ent,
        "key_history_hex": hex::encode(&history),
        "members": [
            {"entity": "entity-2222", "role": "reader", "wrapped_vault_key_hex": hex::encode(&wk2)},
            {"entity": ent, "role": "owner", "wrapped_vault_key_hex": hex::encode(&wk1)},
        ],
        "members_digest_hex": hex::encode(md),
    }));
    push("vault_no_history", sign::vault_message(vid, 1, &meta, &md, &[], ent), serde_json::json!({
        "kind": "vault", "vault_id": vid, "version": 1, "encrypted_metadata_hex": hex::encode(&meta), "signer": ent,
        "key_history_hex": "",
        "members": [
            {"entity": "entity-2222", "role": "reader", "wrapped_vault_key_hex": hex::encode(&wk2)},
            {"entity": ent, "role": "owner", "wrapped_vault_key_hex": hex::encode(&wk1)},
        ],
        "members_digest_hex": hex::encode(md),
    }));
    // 輪替：新金鑰簽帳號訊息，舊金鑰另外簽「同意輪替」。兩個簽章都固定。
    let old_key = SigningKey::from_seed(&core::array::from_fn::<u8, 32, _>(|i| 0x90 + i as u8)).unwrap();
    let acct_msg = sign::account_message(&acct);
    let rot_msg = sign::account_rotation_message(&old_key.verifying_key().to_bytes(), &acct_msg);
    push("account_rotation", rot_msg.clone(), serde_json::json!({
        "kind": "account_rotation", "account_message_hex": hex::encode(&acct_msg),
        "old_signing_public_key_hex": hex::encode(old_key.verifying_key().to_bytes()),
        // 同一份訊息由舊金鑰簽（同意輪替），新金鑰的簽章在 signature_hex
        "old_key_signature_hex": hex::encode(old_key.sign(&rot_msg)),
    }));
    push("vault_delete", sign::vault_delete_message(vid, 5, ent), serde_json::json!({
        "kind": "vault_delete", "vault_id": vid, "expected_version": 5, "signer": ent,
    }));

    let env = b(20, 100);
    let zero = [0u8; 32];
    let m1 = sign::item_message(vid, iid, 1, &zero, &env, false, ent);
    let h1 = sign::record_hash(&m1);
    push("item_first", m1, serde_json::json!({
        "kind": "item", "vault_id": vid, "item_id": iid, "version": 1, "prev_hash_hex": hex::encode(zero),
        "envelope_hex": hex::encode(&env), "deleted": false, "signer": ent,
    }));
    let m2 = sign::item_message(vid, iid, 2, &h1, &[], true, ent);
    push("item_tombstone", m2.clone(), serde_json::json!({
        "kind": "item", "vault_id": vid, "item_id": iid, "version": 2, "prev_hash_hex": hex::encode(h1),
        "envelope_hex": "", "deleted": true, "signer": ent, "record_hash_hex": hex::encode(sign::record_hash(&m2)),
    }));
    fs::write(format!("{dir}/signing.json"), serde_json::to_string_pretty(&sig_cases).unwrap() + "\n").unwrap();
}
