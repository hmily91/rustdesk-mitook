# mitook 定制版改动清单

基于 `rustdesk/rustdesk` master（1.5.3）定制。

## 1. 内置默认中继服务器，界面隐藏且不可改

| 文件 | 改动 |
|---|---|
| `src/mitook_guard.rs` | ID/中继/Key/API 地址以 XOR 字节数组存放，运行时解码；提供授权校验 |
| `src/common.rs` | `init_mitook_builtin_settings()` 写入 `OVERWRITE_SETTINGS` 与 `BUILTIN_SETTINGS`：`hide-server-settings=Y`、`register-device=N`、`api-server=''` |
| `src/ui_interface.rs` | `get_option()` 优先返回内置值，防止 UI 缓存覆盖 |
| `src/flutter_ffi.rs` | 桌面端 FFI 初始化时同样注入内置设置 |

效果：界面不再出现「ID/中继服务器」配置区；用户即使改配置文件，启动后也会被内置值覆盖。

## 2. 首次启动 4 位授权码

| 文件 | 改动 |
|---|---|
| `flutter/lib/mitook_auth.dart` | 全屏门禁组件 `MitookGate`：请求挑战 → 用户输入 4 位码 → 校验 → 持久化会话令牌 |
| `flutter/lib/main.dart` | `runApp(MitookGate(child: App()))` 包住桌面与移动端根组件 |
| `src/rendezvous_mediator.rs` | `register_pk()` 前检查 `mitook_guard::is_authorized()`，未授权不向 hbbs 注册 |
| `src/mitook_guard.rs` | 后台每 5 秒向 mitook 校验会话；网络故障时已授权设备离线宽容 |

授权维度：`software + device_id`（device_id 用 RustDesk 的 `mainGetUuid()`）。

## 3. mitook 服务

目录 `mitook/`：

- `app.py` — FastAPI 服务，SQLite 持久化，客户端 API + 管理 API + 内部准入 API
- `static/` — 管理界面（待授权、已授权设备、软件列表、授权日志）
- `Dockerfile` / `docker-compose.yml`
- `hbbs-admission/` — 服务端准入补丁（真正的防破解兜底）
- `README.md` / `SECURITY.md`

Docker Hub 镜像：`hamily/mitook:latest`、`hamily/mitook:1.0.0`

## 4. CI

`.github/workflows/flutter-tag.yml`：增加 `permissions: contents: write`，支持 `workflow_dispatch` 手动构建。
沿用官方 `flutter-build.yml` 构建 Windows exe 与 Android apk，产物发布到 GitHub Release。

## 5. mitook 授权码有效期可配置（v1.1.0）

- 新增 `settings` 表，`code_ttl_minutes` 持久化，**改完立即生效、无需重启**。
- 管理界面「待授权」页顶部可填 **1–1440 分钟**：`保存为默认` 写入全局；直接点「生成授权码」则按输入框数值**单次覆盖**。
- `POST /api/admin/authorize` 新增 `ttl_minutes` 参数；`auth_codes.ttl_seconds` 记录每个码的实际时长，列表显示「待输入 · 余 X 分 Y 秒」。
- 码仍有效时重复生成 → **沿用原码、只续期**，不会作废用户已收到的码。
- 新增 `GET/PUT /api/admin/settings`；设置变更与每次生成均写入授权日志。

## 客户端默认地址

| 项 | 值 |
|---|---|
| ID 服务器 | `tv6.top:21116` |
| 中继服务器 | `tv6.top:21117` |
| Key | `770250` |
| API 服务器 | 空（OSS 版无 API） |
| mitook | `https://mitook.tv6.top` |

> 上述明文只出现在文档里；二进制中均为 XOR 编码。

## 构建产物

GitHub Release：`https://github.com/hmily91/rustdesk-mitook/releases/tag/v1.5.3`
