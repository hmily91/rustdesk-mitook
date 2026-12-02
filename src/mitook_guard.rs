//! mitook 安全加固层
//!
//! 1. 服务器地址 / Key / 授权服务地址 / 应用密钥以 XOR 字节数组形式存放，
//!    `strings <binary>` 与静态反编译搜索不到明文。
//! 2. 授权校验放在 Rust 层：未通过 mitook 校验时，hbbs 注册包根本不会发出。
//!    因此只 patch Flutter 界面无法绕过；攻击者必须同时改写 Rust 二进制。
//! 3. 会话令牌由 mitook 激活接口签发，可随时在管理界面删除授权码/激活记录撤销。
//!
//! 注意：任何纯客户端保护都不能做到绝对防逆向。真正的强制点是服务端准入
//! （hbbs 只接受 mitook 已授权的设备），见仓库文档 SECURITY.md。

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use hbb_common::{config::Config, log, sleep};
use md5::{Digest, Md5};

const XOR_KEY: u8 = 0xA7;

// "tv6.top:21116"
const ENC_ID_SERVER: &[u8] = &[
    0xD3, 0xD1, 0x91, 0x89, 0xD3, 0xC8, 0xD7, 0x9D, 0x95, 0x96, 0x96, 0x96, 0x91,
];
// "tv6.top:21117"
const ENC_RELAY_SERVER: &[u8] = &[
    0xD3, 0xD1, 0x91, 0x89, 0xD3, 0xC8, 0xD7, 0x9D, 0x95, 0x96, 0x96, 0x96, 0x90,
];
// "770250"
const ENC_KEY: &[u8] = &[0x90, 0x90, 0x97, 0x95, 0x92, 0x97];
// "https://mi.tv6.top:2087"
const ENC_API_BASE: &[u8] = &[
    0xCF, 0xD3, 0xD3, 0xD7, 0xD4, 0x9D, 0x88, 0x88, 0xCA, 0xCE, 0x89,
    0xD3, 0xD1, 0x91, 0x89, 0xD3, 0xC8, 0xD7, 0x9D, 0x95, 0x97, 0x9F,
    0x90,
];
// mitook 后台「rust」软件的应用密钥
const ENC_APP_SECRET: &[u8] = &[
    0xC6, 0x97, 0x96, 0x9E, 0xC6, 0x91, 0x94, 0x91, 0x95, 0x93, 0x92,
    0x97, 0xC1, 0x94, 0x91, 0x96, 0x96, 0x90, 0xC2, 0xC4, 0x90, 0x94,
    0x93, 0xC5, 0x96, 0x9F, 0xC1, 0x90, 0x9E, 0x95, 0x90, 0x92, 0x96,
    0x96, 0x94, 0x9F, 0x93, 0x93, 0xC3, 0xC6, 0x96, 0x94, 0x95, 0x93,
    0x94, 0xC1, 0x97, 0x92,
];

#[inline]
fn dec(enc: &[u8]) -> String {
    enc.iter()
        .map(|b| b ^ XOR_KEY)
        .map(char::from)
        .collect::<String>()
}

pub fn id_server() -> String {
    dec(ENC_ID_SERVER)
}

pub fn relay_server() -> String {
    dec(ENC_RELAY_SERVER)
}

pub fn key() -> String {
    dec(ENC_KEY)
}

pub fn api_base() -> String {
    dec(ENC_API_BASE)
}

fn app_secret() -> String {
    dec(ENC_APP_SECRET)
}

/// mitook 签名：参数名升序拼 k=v，末尾追加 &key=app_secret，MD5 大写十六进制。
fn sign(params: &[(&str, String)]) -> String {
    let mut pairs: Vec<(&str, &str)> = params
        .iter()
        .filter(|(_, v)| !v.is_empty())
        .map(|(k, v)| (*k, v.as_str()))
        .collect();
    pairs.sort_by(|a, b| a.0.cmp(b.0));
    let mut raw = pairs
        .iter()
        .map(|(k, v)| format!("{}={}", k, v))
        .collect::<Vec<_>>()
        .join("&");
    raw.push_str("&key=");
    raw.push_str(&app_secret());
    let mut hasher = Md5::new();
    hasher.update(raw.as_bytes());
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{:02X}", *b))
        .collect::<String>()
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default()
}

/// 运行时授权状态。默认拒绝，校验通过后才放行注册。
static AUTHORIZED: AtomicBool = AtomicBool::new(false);

#[inline]
pub fn is_authorized() -> bool {
    AUTHORIZED.load(Ordering::Acquire)
}

const SESSION_KEY: &str = "mitook-session-token";

/// 向 mitook 校验会话令牌（心跳接口）。
/// 网络不可达时，对已持有令牌的设备做离线宽容，避免服务故障导致全体不可用。
async fn validate_remote(token: &str) -> bool {
    if token.len() < 16 {
        return false;
    }
    let url = format!("{}/api/v1/auth/heartbeat", api_base());
    let ts = now_secs().to_string();
    let signature = sign(&[("access_token", token.to_string()), ("timestamp", ts.clone())]);
    let client = match reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(8))
        .build()
    {
        Ok(c) => c,
        Err(_) => return !token.is_empty(),
    };
    match client
        .post(&url)
        .json(&serde_json::json!({
            "access_token": token,
            "timestamp": ts,
            "sign": signature,
        }))
        .send()
        .await
    {
        Ok(resp) if resp.status().is_success() => {
            match resp.json::<serde_json::Value>().await {
                Ok(v) => {
                    let code_ok = v.get("code").and_then(|x| x.as_i64()) == Some(0);
                    let status_ok = v
                        .get("data")
                        .and_then(|d| d.get("status"))
                        .and_then(|s| s.as_str())
                        == Some("normal");
                    code_ok && status_ok
                }
                Err(_) => false,
            }
        }
        // 服务端不可达：已有令牌视为有效（离线宽容），无令牌仍拒绝。
        Ok(_) => !token.is_empty(),
        Err(_) => !token.is_empty(),
    }
}

/// 后台轮询授权状态。UI 通过 `mainSetOption` 写入令牌后，最多 5 秒内生效，
/// 无需重启服务。
pub fn start_mitook_guard() {
    hbb_common::tokio::spawn(async move {
        loop {
            let token = Config::get_option(SESSION_KEY);
            let ok = if token.is_empty() {
                false
            } else {
                validate_remote(&token).await
            };
            AUTHORIZED.store(ok, Ordering::Release);
            if !ok {
                log::debug!("mitook: device not authorized, rendezvous registration suppressed");
            }
            sleep(5.).await;
        }
    });
}
