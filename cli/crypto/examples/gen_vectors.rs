//! 產生 `testvectors/*.json`。執行：`cargo run -p crypto --example gen_vectors`
use crypto::{SymmetricKey, aead, kdf::{self, KdfParams}};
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
}
