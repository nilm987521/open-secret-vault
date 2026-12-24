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
        version: 3, schema_version: 3, public_key: &pubk, signing_public_key: &pk, encrypted_private_key: &epk,
        recovery_wrapped_private_key: &rpk, kdf_salt: &salt, kdf_memory_kib: 65536, kdf_iterations: 3, kdf_parallelism: 4,
    };
    push("account", sign::account_message(&acct), serde_json::json!({
        "kind": "account", "version": 3, "schema_version": 3,
        "public_key_hex": hex::encode(&pubk), "encrypted_private_key_hex": hex::encode(&epk),
        "recovery_wrapped_private_key_hex": hex::encode(&rpk), "kdf_salt_hex": hex::encode(&salt),
        "kdf_memory_kib": 65536, "kdf_iterations": 3, "kdf_parallelism": 4,
    }));

    let (meta, wk1, wk2) = (b(9, 40), b(10, 60), b(11, 60));
    let (pk1, sk1, pk2, sk2, fsk) = (b(50, 32), pk.to_vec(), b(60, 32), b(70, 32), b(80, 32));
    let members = [
        Member { entity: "entity-2222", role: "reader", wrapped_vault_key: &wk2, public_key: &pk2, signing_public_key: &sk2 },
        Member { entity: ent, role: "owner", wrapped_vault_key: &wk1, public_key: &pk1, signing_public_key: &sk1 },
    ];
    let md = sign::members_digest(&members);
    let former = [
        sign::FormerMember { entity: "entity-3333", role: "writer", signing_public_key: &fsk, removed_at: 4 },
        sign::FormerMember { entity: "entity-4444", role: "reader", signing_public_key: &sk2, removed_at: 6 },
    ];
    let fd = sign::former_members_digest(&former);
    let history = b(30, 49);
    let members_json = serde_json::json!([
        {"entity": "entity-2222", "role": "reader", "wrapped_vault_key_hex": hex::encode(&wk2), "public_key_hex": hex::encode(&pk2), "signing_public_key_hex": hex::encode(&sk2)},
        {"entity": ent, "role": "owner", "wrapped_vault_key_hex": hex::encode(&wk1), "public_key_hex": hex::encode(&pk1), "signing_public_key_hex": hex::encode(&sk1)},
    ]);
    let rec = |version, fd: &[u8; 32], history: &[u8], pending| sign::vault_message(&sign::VaultRecord {
        vault_id: vid, version, encrypted_metadata: &meta, members_digest: &md, former_members_digest: fd, key_history: history, rotation_pending: pending, signer: ent,
    });
    push("vault", rec(7, &fd, &history, true), serde_json::json!({
        "kind": "vault", "vault_id": vid, "version": 7, "encrypted_metadata_hex": hex::encode(&meta), "signer": ent,
        "key_history_hex": hex::encode(&history), "rotation_pending": true,
        "members": members_json,
        "former_members": [
            {"entity": "entity-3333", "role": "writer", "signing_public_key_hex": hex::encode(&fsk), "removed_at": 4},
            {"entity": "entity-4444", "role": "reader", "signing_public_key_hex": hex::encode(&sk2), "removed_at": 6},
        ],
        "members_digest_hex": hex::encode(md), "former_members_digest_hex": hex::encode(fd),
    }));
    let fd0 = sign::former_members_digest(&[]);
    push("vault_no_history", rec(1, &fd0, &[], false), serde_json::json!({
        "kind": "vault", "vault_id": vid, "version": 1, "encrypted_metadata_hex": hex::encode(&meta), "signer": ent,
        "key_history_hex": "", "rotation_pending": false,
        "members": members_json, "former_members": [],
        "members_digest_hex": hex::encode(md), "former_members_digest_hex": hex::encode(fd0),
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
    let item = |version, vault_version, prev: &[u8; 32], envelope: &[u8], deleted| sign::item_message(&sign::ItemRecord {
        vault_id: vid, item_id: iid, version, vault_version, prev_hash: prev, envelope, deleted, signer: ent,
    });
    let m1 = item(1, 1, &zero, &env, false);
    let h1 = sign::record_hash(&m1);
    push("item_first", m1, serde_json::json!({
        "kind": "item", "vault_id": vid, "item_id": iid, "version": 1, "vault_version": 1, "prev_hash_hex": hex::encode(zero),
        "envelope_hex": hex::encode(&env), "deleted": false, "signer": ent,
    }));
    let m2 = item(2, 7, &h1, &[], true);
    push("item_tombstone", m2.clone(), serde_json::json!({
        "kind": "item", "vault_id": vid, "item_id": iid, "version": 2, "vault_version": 7, "prev_hash_hex": hex::encode(h1),
        "envelope_hex": "", "deleted": true, "signer": ent, "record_hash_hex": hex::encode(sign::record_hash(&m2)),
    }));
    fs::write(format!("{dir}/signing.json"), serde_json::to_string_pretty(&sig_cases).unwrap() + "\n").unwrap();

    // 身分向量：Fingerprint 與 Share Code 都只由公鑰決定，格式固定後任何實作都要算出同樣的字串。
    let mut id_cases = vec![];
    for (name, seed, entity) in [("short_entity", 0x10u8, "entity-1111"), ("uuid_entity", 0x20u8, "0d2b4c4e-6a0e-4a52-9f0a-8e5f8f6b1c11")] {
        let xpk = crypto::wrap::PrivateKey::from_bytes(&core::array::from_fn::<u8, 32, _>(|i| seed + i as u8)).unwrap().public_key();
        let spk = SigningKey::from_seed(&core::array::from_fn::<u8, 32, _>(|i| seed.wrapping_add(0x80) + i as u8)).unwrap().verifying_key();
        let sc = crypto::identity::ShareCode::new(entity, &xpk, &spk).unwrap();
        id_cases.push(serde_json::json!({
            "name": name, "entity": entity,
            "public_key_hex": hex::encode(xpk.to_bytes()), "signing_public_key_hex": hex::encode(spk.to_bytes()),
            "fingerprint_hex": hex::encode(sc.fingerprint()),
            "fingerprint": crypto::identity::format_fingerprint(&sc.fingerprint()),
            "share_code": sc.encode(),
        }));
    }
    fs::write(format!("{dir}/identity.json"), serde_json::to_string_pretty(&id_cases).unwrap() + "\n").unwrap();
}
