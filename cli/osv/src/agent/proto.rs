//! agent 與 CLI 之間的訊息：每行一個 JSON。

use data_encoding::BASE64;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub const MAX_LINE: usize = 1 << 20;
pub const MAX_VALUE: usize = 64 * 1024;
pub const MAX_ENTRIES: usize = 256;

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Request {
    /// 不延長閒置計時。
    Status,
    Set { name: String, value: Zeroizing<String> },
    Get { name: String },
    Remove { name: String },
    /// 清除所有金鑰並結束 agent。
    Stop,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Response {
    Ok,
    Status { entries: usize, idle_secs_left: u64 },
    Value { value: Zeroizing<String> },
    NotFound,
    Error { message: String },
}

pub fn valid_name(n: &str) -> bool {
    !n.is_empty() && n.len() <= 64 && n.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-'))
}

pub fn encode_value(v: &[u8]) -> Zeroizing<String> {
    Zeroizing::new(BASE64.encode(v))
}

pub fn decode_value(s: &str) -> Option<Zeroizing<Vec<u8>>> {
    BASE64.decode(s.as_bytes()).ok().map(Zeroizing::new)
}
