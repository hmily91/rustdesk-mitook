# hbbs 服务端准入门禁（可选，但强烈建议）

这是"破解客户端也没用"的真正防线。打上这个补丁后，hbbs 在 `register_pk` 阶段会向 mitook
查询设备是否已授权；未授权的设备直接被丢弃，永远不会出现在你的设备列表里。

## 原理

```text
客户端 register_pk(uuid)  ──>  hbbs  ──HTTP──>  mitook /api/internal/authorized
                                      <── {authorized: true/false} ──
                           false → 丢弃注册包
```

## 步骤

1. 准备 rustdesk-server 1.1.15 源码：

   ```bash
   git clone --depth 1 --branch 1.1.15 https://github.com/rustdesk/rustdesk-server.git
   cd rustdesk-server
   ```

2. 复制文件并打补丁：

   ```bash
   cp mitook_admission.rs src/
   patch -p1 < patch.diff
   ```

3. 确认 `Cargo.toml` 的 `[dependencies]` 里有（缺哪个补哪个）：

   ```toml
   reqwest = { version = "0.12", default-features = false, features = ["json", "rustls-tls"] }
   serde_json = "1"
   urlencoding = "2"
   ```

4. 构建：

   ```bash
   cargo build --release --bin hbbs
   ```

5. 部署时增加环境变量：

   ```yaml
   environment:
     MITOOK_URL: "http://192.168.31.3:7788"   # NAS 内容器可直连的地址
     MITOOK_INTERNAL_TOKEN: "换成强随机令牌"
   ```

6. mitook 容器同样设置 `MITOOK_INTERNAL_TOKEN`，与管理令牌分开。

## 行为说明

- 查询结果缓存 30 秒，管理界面撤销授权后最多 30 秒生效。
- **mitook 不可达时默认拒绝（fail-closed）**。这是安全优先的选择；如果你更看重可用性，
  可把 `mitook_admission.rs` 里的 `_ => false` 改为 `_ => true`。
- hbbs 与 hbbr 都要更新吗？只需更新 **hbbs**，因为注册只发生在 hbbs。

## 与客户端层的关系

| 攻击方式 | 仅客户端硬化 | 加上服务端准入 |
|---|---|---|
| 改 `RustDesk2.toml` 填回公共服务器 | 挡住 | 挡住 |
| patch Flutter UI 跳过门禁 | 挡住 | 挡住 |
| patch Rust 二进制跳过授权判断 | **可绕过** | 挡住 |
| 复制已授权设备的配置文件 | 可用 | 撤销后失效 |
| 抓包拿到 hbbs 地址直连 | 可用 | **挡住** |

> 最后一行是重点：客户端再怎么混淆，网络层目标 IP 总是可见的。只有服务端准入能挡住直连。
