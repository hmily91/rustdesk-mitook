# mitook

统一授权服务：按「**软件 + 设备**」维度管理授权，为 RustDesk 及后续软件提供首次启动的 4 位数字授权码生成与校验。

## 快速启动

```bash
docker run -d \
  --name mitook \
  -p 7788:7788 \
  -v $(pwd)/data:/data \
  -e MITOOK_ADMIN_TOKEN=your-secret-token \
  hamily/mitook:latest
```

管理界面：<http://服务器IP:7788/?token=your-secret-token>

> 若未设置 `MITOOK_ADMIN_TOKEN`，管理界面无需令牌，仅限内网使用。**公网部署务必设置。**

## 环境变量

| 变量 | 默认值 | 说明 |
|---|---|---|
| `MITOOK_PORT` | `7788` | 监听端口 |
| `MITOOK_DATA_DIR` | `/data` | SQLite 数据库目录 |
| `MITOOK_CODE_TTL` | `300` | 授权码有效期（秒） |
| `MITOOK_MAX_ATTEMPTS` | `5` | 单个授权码最多尝试次数 |
| `MITOOK_ADMIN_TOKEN` | 空 | 管理接口令牌，空表示不鉴权 |
| `MITOOK_INTERNAL_TOKEN` | 空 | 供 hbbs 准入查询的内部令牌（见 `hbbs-admission/`） |

## 客户端接入流程

### 1. 首次启动 —— 请求挑战

```http
POST /api/v1/auth/challenge
Content-Type: application/json

{
  "software": "rustdesk",
  "device_id": "设备唯一标识",
  "device_name": "我的笔记本",
  "local_ip": "192.168.31.29",
  "version": "1.4.6"
}
```

响应：

```json
{ "status": "pending", "challenge_token": "xxx", "expires_in": 300, "message": "等待管理员输入 4 位授权码" }
```

若设备此前已授权，直接返回：

```json
{ "status": "authorized", "session_token": "xxx", "message": "设备已授权" }
```

### 2. 管理员生成授权码

管理界面「待授权」页点击「生成授权码」，或直接调：

```http
POST /api/admin/authorize?challenge_token=xxx
X-Admin-Token: your-token
```

响应（**明文仅此一次**）：

```json
{ "code": "3821", "expires_in": 300, "software": "rustdesk", "device_id": "..." }
```

### 3. 客户端提交授权码

```http
POST /api/v1/auth/verify
Content-Type: application/json

{ "challenge_token": "xxx", "code": "3821" }
```

成功后返回长期 `session_token`，客户端须本地持久化。

### 4. 后续启动校验会话

```http
POST /api/v1/auth/validate
Content-Type: application/json

{ "software": "rustdesk", "device_id": "...", "session_token": "..." }
```

响应 `{"valid": true}` 则直接放行；`false` 则重新走第 1 步。

## 管理 API

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/api/admin/stats` | 概览统计 |
| GET | `/api/admin/pending` | 待授权请求 |
| GET | `/api/admin/devices?software=` | 设备列表 |
| POST | `/api/admin/authorize?challenge_token=` | 生成 4 位授权码 |
| DELETE | `/api/admin/devices/{software}/{device_id}` | 删除授权 |
| GET | `/api/admin/software` | 已登记软件列表 |
| POST | `/api/admin/software` | 登记新软件 |
| DELETE | `/api/admin/software/{name}` | 删除软件 |
| GET | `/api/admin/events?limit=50` | 授权日志 |

所有管理接口需带 `X-Admin-Token` 头（若已设置令牌）。

## 数据模型

SQLite 五张表：

- `software_registry` —— 软件登记（内置 `rustdesk`），隔离授权维度
- `devices` —— 设备信息：软件、设备 ID、名称、本地 IP、来源 IP、首次/最近连接、最近授权
- `auth_codes` —— 4 位授权码、挑战令牌、尝试次数、过期时间、是否已用
- `auth_sessions` —— 长期会话令牌（软件 + 设备唯一）
- `auth_events` —— 授权事件日志

## 接入新软件

无需改服务端代码，管理界面「接入软件」页登记后，客户端在挑战请求里带上对应 `software` 标识即可：

```json
{ "software": "homeassistant", "device_id": "...", ... }
```

授权记录、会话、日志天然按软件隔离，互不干扰。

## 安全建议

1. 4 位码只有 10000 种组合，服务端已限制 **5 次尝试 + 5 分钟过期 + 一次使用即失效**，仍建议配合网络层限流。
2. 管理界面令牌不要使用默认值；公网部署建议加 HTTPS 反代。
3. 数据库文件在挂载目录 `data/mitook.db`，请定期备份。
