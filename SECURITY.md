# 安全设计与真实边界

## 先说结论

**任何纯客户端的隐藏与校验，都无法做到"绝对防止反编译/破解"。** 程序运行在用户自己的设备上，
只要有足够时间和工具（IDA / Ghidra / Frida / gdb / patch 二进制），本地逻辑一定能被绕过。

因此本项目的策略是 **提高门槛 + 服务端兜底**：

| 层次 | 措施 | 能挡住什么 | 挡不住什么 |
|---|---|---|---|
| 静态隐藏 | 服务器地址 / Key / API 地址 / app_secret 以 XOR 字节数组编译，运行时解码 | `strings`、静态搜索、脚本小子 | 动态调试、内存 dump |
| UI 隐藏 | `hide-server-settings=Y`，界面不显示服务器配置 | 普通用户改配置 | 直接改 `RustDesk2.toml` |
| 配置锁定 | `OVERWRITE_SETTINGS` 覆盖 ID/中继/Key，UI 写入无效 | 通过界面改回公共服务器 | 逆向后改代码 |
| 底层门禁 | 授权校验在 Rust 后端，未授权不发 `register_pk` | 只 patch Flutter 界面 | patch Rust 二进制 |
| 服务端准入 | 见下文「真正的防线」 | 未授权设备即使破解客户端也连不上 | 管理员凭据泄露 |

## 已实现的硬化

1. **字符串混淆**：`src/mitook_guard.rs` 存的是 XOR 后的字节数组，`strings rustdesk.exe` 搜不到
   `tv6.top` / `21116` / `770250` / `https://mi.tv6.top:2087` / app_secret。Dart 侧
   `flutter/lib/mitook_auth.dart` 同样处理，避免明文进入 AOT 快照。
2. **Rust 层授权门禁**：`src/rendezvous_mediator.rs::register_pk()` 在发送注册包前检查
   `mitook_guard::is_authorized()`；后台任务每 5 秒调用 mitook `/api/v1/auth/heartbeat`
   校验一次 access_token。即使把 Flutter 的门禁 UI 整个删掉，未授权设备依然无法向 hbbs 注册。
3. **配置锁定 + 界面隐藏**：ID/中继/Key/API 由 Rust 启动代码强制写入 `OVERWRITE_SETTINGS`，
   用户界面完全看不到该分区（`hide-server-settings=Y`）。
4. **授权码安全**：对接 mitook 后台生成的 4 位授权码，有效期、未激活时效、最大激活次数由
   管理界面设置；服务端有单 IP 每分钟 10 次的验证限流和签名时间戳防重放。
5. **服务端可撤销**：管理界面删除授权码或激活记录后，access_token 立即失效，设备下次启动
   必须重新输入授权码。
6. **审计日志**：mitook 记录授权码生成、首次激活、异常 IP、心跳与撤销事件。

## 真正的防线：服务端准入

要让"破解客户端也没用"，必须让 **hbbs 只接受 mitook 已授权的设备**。推荐两种方案：

### 方案 A（推荐）：hbbs 按设备 UUID 白名单

在 rustdesk-server 的 `register_pk` 处理里，收到 `uuid` 后调用 mitook：

```text
GET http://mitook:7788/api/internal/authorized?software=rustdesk&device_id=<uuid>
```

返回 200 才继续注册，否则丢弃连接。改动量小（约 20 行 Rust），且客户端怎么改都没用。
需要自建并替换 NAS 上的 hbbs 镜像。mitook 需增加 `/api/internal/authorized` 端点（见下）。

### 方案 B：轮换 key

hbbs 启动时 `-k <随机 key>`，只有 mitook 在授权成功后才把当前 key 下发给客户端；
定期轮换 key 即可让所有未续期设备失效。缺点是需要改客户端把 key 从"内置"改为"授权后下发"。

> 本项目当前实现的是客户端侧硬化，**尚未包含服务端准入改造**。如果需要，我可以继续做方案 A。

## 还需要补强的点（建议）

1. mitook 增加 `/api/internal/authorized` 内部端点，供 hbbs 查询，使用独立 Internal-Token。
2. 当前mitook客户端接口要求内置 `app_secret` 做 MD5 签名；逆向者仍可提取该密钥。
   更稳妥的做法是改为服务端下发一次性 challenge，由客户端签名，不在包内长期保存应用密钥。
3. 管理界面已通过 HTTPS 暴露在 `mi.tv6.top:2087`，建议再加 IP 白名单/二次验证，并定期更换管理员密码。
4. 会话令牌（access_token）由 mitook 签发，删除授权码或激活记录即可批量吊销。
5. 客户端二进制做签名，启动时校验自身哈希，检测被 patch（只能提高门槛，非绝对）。
6. 关键配置写入 `HARD_SETTINGS` 而非 `OVERWRITE_SETTINGS`，进一步阻止运行时修改。

## 重要提醒

- 4 位授权码只有 10000 种组合。即便有次数限制，也**不要把 mitook 管理界面暴露到公网裸奔**。
- 桌面 `API.txt` 里的 GitHub PAT、Docker Hub PAT、阿里云 AK/SK 都是明文，建议尽快轮换。
