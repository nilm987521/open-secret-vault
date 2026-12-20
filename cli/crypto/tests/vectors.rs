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
