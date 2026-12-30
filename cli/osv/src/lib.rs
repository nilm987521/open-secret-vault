//! `osv` CLI 的函式庫部分：設定、Secret Key 儲存與本地 agent。

pub mod account;
pub mod agent;
pub mod api;
pub mod complete;
pub mod config;
pub mod import;
pub mod item;
pub mod keys;
pub mod seen;
pub mod keystore;
pub mod oidc;
pub mod quick_unlock;

// 假封存後端只給測試用：最佳化（release）建置開了它就無法編譯，避免誤發佈。
#[cfg(all(feature = "test-sealer", not(debug_assertions)))]
compile_error!("the test-sealer feature is for tests only and must not be enabled in a release build");
pub mod kit;
pub mod reference;
pub mod resolve;
pub mod session;
pub mod net;
pub mod term;
pub mod token;
pub mod vault;
