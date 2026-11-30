//! mitook 服务端准入门禁（用于 rustdesk-server 1.1.15 / 1.1.16）
//!
//! 在 hbbs 的 register_pk 处理中调用 `is_authorized(&rk.uuid)`。
//! 返回 false 时直接丢弃注册包 —— 此时无论客户端怎么破解，
//! 没有 mitook 授权的设备都无法出现在 hbbs 上。

use std::{collections::HashMap, sync::Arc, time::Duration};
use tokio::sync::Mutex;

static CACHE: std::sync::OnceLock<Mutex<HashMap<String, (bool, std::time::Instant)>>> =
    std::sync::OnceLock::new();

fn cache() -> &'static Mutex<HashMap<String, (bool, std::time::Instant)>> {
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn endpoint() -> String {
    std::env::var("MITOOK_URL").unwrap_or_else(|_| "http://127.0.0.1:7788".to_string())
}

fn internal_token() -> String {
    std::env::var("MITOOK_INTERNAL_TOKEN").unwrap_or_default()
}

/// 检查设备是否已在 mitook 授权。
/// 结果缓存 30 秒，避免每个注册包都打一次 HTTP。
/// 注意：mitook 不可达时默认拒绝（fail-closed），这是安全侧的正确选择。
pub async fn is_authorized(device_id: &str) -> bool {
    if device_id.is_empty() {
        return false;
    }
    {
        let c = cache().lock().await;
        if let Some((ok, at)) = c.get(device_id) {
            if at.elapsed() < Duration::from_secs(30) {
                return *ok;
            }
        }
    }

    let url = format!(
        "{}/api/internal/authorized?software=rustdesk&device_id={}",
        endpoint(),
        urlencoding::encode(device_id)
    );
    let token = internal_token();
    let client = match reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
    {
        Ok(c) => c,
        Err(_) => return false,
    };
    let ok = match client
        .get(&url)
        .header("X-Internal-Token", &token)
        .send()
        .await
    {
        Ok(resp) if resp.status().is_success() => resp
            .json::<serde_json::Value>()
            .await
            .ok()
            .and_then(|v| v.get("authorized")?.as_bool())
            .unwrap_or(false),
        _ => false,
    };

    cache().lock().await.insert(
        device_id.to_string(),
        (ok, std::time::Instant::now()),
    );
    if !ok {
        log::warn!("mitook admission: rejected device {}", device_id);
    }
    ok
}
