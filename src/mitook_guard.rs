//! mitook 安全加固层
//!
//! 1. 服务器地址 / Key / 授权服务地址以 XOR 字节数组形式存放，
//!    `strings <binary>` 与静态反编译搜索不到明文。
//! 2. 授权校验放在 Rust 层：未通过 mitook 校验时，hbbs 注册包根本不会发出。
//!    因此只 patch Flutter 界面无法绕过；攻击者必须同时改写 Rust 二进制。
//! 3. 会话令牌由服务端按「软件 + 设备」签发，可随时在管理界面撤销。
//!
//! 注意：任何纯客户端保护都不能做到绝对防逆向。真正的强制点是服务端准入
//! （hbbs 只接受 mitook 已授权的设备），见仓库文档 SECURITY.md。

use std::sync::atomic::{AtomicBool, Ordering};

use hbb_common::{config::Config, log, sleep};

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
// "https://mitook.tv6.top"
const ENC_API_BASE: &[u8] = &[
    0xCF, 0xD3, 0xD3, 0xD7, 0xD4, 0x9D, 0x88, 0x88, 0xCA, 0xCE, 0xD3, 0xC8, 0xC8,
    0xCC, 0x89, 0xD3, 0xD1, 0x91, 0x89, 0xD3, 0xC8, 0xD7,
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

/// 运行时授权状态。默认拒绝，校验通过后才放行注册。
static AUTHORIZED: AtomicBool = AtomicBool::new(false);

#[inline]
pub fn is_authorized() -> bool {
    AUTHORIZED.load(Ordering::Acquire)
}

const SESSION_KEY: &str = "mitook-session-token";

/// 向 mitook 校验会话令牌。
/// 网络不可达时，对已持有令牌的设备做离线宽容，避免服务故障导致全体不可用。
async fn validate_remote(token: &str, device_id: &str) -> bool {
    if token.len() < 32 {
        return false;
    }
    let url = format!("{}/api/v1/auth/validate", api_base());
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
            "software": "rustdesk",
            "device_id": device_id,
            "session_token": token,
        }))
        .send()
        .await
    {
        Ok(resp) if resp.status().is_success() => {
            match resp.json::<serde_json::Value>().await {
                Ok(v) => v.get("valid").and_then(|x| x.as_bool()).unwrap_or(false),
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
            // 必须与 Dart 端 `bind.mainGetUuid()` 完全一致（base64 编码的同一字符串），
            // 否则服务端按 device_id 查不到会话，会把已授权设备误拒。
            let device_id = crate::ui_interface::get_uuid();
            let ok = if token.is_empty() {
                false
            } else {
                validate_remote(&token, &device_id).await
            };
            AUTHORIZED.store(ok, Ordering::Release);
            if !ok {
                log::debug!("mitook: device not authorized, rendezvous registration suppressed");
            }
            sleep(5.).await;
        }
    });
}
