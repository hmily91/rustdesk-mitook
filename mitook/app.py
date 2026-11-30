"""
mitook - 统一授权服务
================================================================
按「软件 + 设备」维度管理授权，为 RustDesk 及后续软件提供
首次启动 4 位数字授权码的生成与校验。

API 分为两组：
  /api/v1/*   —— 客户端调用（挑战、校验、会话验证）
  /api/admin/*—— 管理界面调用（查看设备、批准授权、删除授权）
================================================================
"""
from __future__ import annotations

import os
import secrets
import sqlite3
import time
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

# ---------------------------------------------------------------------------
# 配置
# ---------------------------------------------------------------------------
DATA_DIR = Path(os.environ.get("MITOOK_DATA_DIR", "/data"))
DATA_DIR.mkdir(parents=True, exist_ok=True)
DB_PATH = DATA_DIR / "mitook.db"

# 授权码有效期：优先取环境变量（秒），也可在管理界面按「分钟」随时调整
CODE_TTL_DEFAULT_MINUTES = max(1, int(os.environ.get("MITOOK_CODE_TTL", "300")) // 60 or 5)
CODE_TTL_MIN_MINUTES = 1
CODE_TTL_MAX_MINUTES = 1440                                            # 上限 24 小时
MAX_ATTEMPTS = int(os.environ.get("MITOOK_MAX_ATTEMPTS", "5"))        # 最多尝试 5 次
SESSION_TTL_DAYS = int(os.environ.get("MITOOK_SESSION_TTL_DAYS", "3650"))
ADMIN_TOKEN = os.environ.get("MITOOK_ADMIN_TOKEN", "")                # 可选：管理界面访问令牌
INTERNAL_TOKEN = os.environ.get("MITOOK_INTERNAL_TOKEN", "")          # 供 hbbs 准入查询

app = FastAPI(title="mitook Authorization Service", version="1.1.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ---------------------------------------------------------------------------
# 数据库
# ---------------------------------------------------------------------------
def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _parse(ts: Optional[str]) -> Optional[datetime]:
    if not ts:
        return None
    try:
        return datetime.fromisoformat(ts)
    except ValueError:
        return None


@contextmanager
def db():
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db() -> None:
    with db() as c:
        c.executescript(
            """
            CREATE TABLE IF NOT EXISTS software_registry (
                name          TEXT PRIMARY KEY,
                display_name  TEXT NOT NULL,
                description   TEXT DEFAULT '',
                created_at    TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS devices (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                software      TEXT NOT NULL,
                device_id     TEXT NOT NULL,
                device_name   TEXT DEFAULT '',
                local_ip      TEXT DEFAULT '',
                client_ip     TEXT DEFAULT '',
                version       TEXT DEFAULT '',
                status        TEXT NOT NULL DEFAULT 'pending',
                first_seen    TEXT NOT NULL,
                last_seen     TEXT NOT NULL,
                last_auth_at  TEXT,
                UNIQUE(software, device_id)
            );

            CREATE TABLE IF NOT EXISTS auth_codes (
                id              INTEGER PRIMARY KEY AUTOINCREMENT,
                code            TEXT NOT NULL,
                software        TEXT NOT NULL,
                device_id       TEXT NOT NULL,
                challenge_token TEXT NOT NULL UNIQUE,
                attempts        INTEGER NOT NULL DEFAULT 0,
                used            INTEGER NOT NULL DEFAULT 0,
                expires_at      TEXT NOT NULL,
                created_at      TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS auth_sessions (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                software      TEXT NOT NULL,
                device_id     TEXT NOT NULL,
                token         TEXT NOT NULL UNIQUE,
                created_at    TEXT NOT NULL,
                last_used_at  TEXT NOT NULL,
                UNIQUE(software, device_id)
            );

            CREATE TABLE IF NOT EXISTS auth_events (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                software    TEXT NOT NULL,
                device_id   TEXT NOT NULL,
                event       TEXT NOT NULL,
                detail      TEXT DEFAULT '',
                created_at  TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS settings (
                key         TEXT PRIMARY KEY,
                value       TEXT NOT NULL,
                updated_at  TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_devices_status ON devices(status);
            CREATE INDEX IF NOT EXISTS idx_codes_expiry   ON auth_codes(expires_at);
            CREATE INDEX IF NOT EXISTS idx_events_time    ON auth_events(created_at);
            """
        )
        # 兼容旧库：为 auth_codes 补 ttl_seconds 列（记录该码实际配置的有效期）
        cols = {r["name"] for r in c.execute("PRAGMA table_info(auth_codes)").fetchall()}
        if "ttl_seconds" not in cols:
            c.execute("ALTER TABLE auth_codes ADD COLUMN ttl_seconds INTEGER NOT NULL DEFAULT 0")
        c.execute(
            "INSERT OR IGNORE INTO software_registry (name, display_name, description, created_at) VALUES (?,?,?,?)",
            ("rustdesk", "RustDesk", "远程桌面客户端", _now()),
        )


init_db()


# ---------------------------------------------------------------------------
# 运行时设置（可持久化，无需重启）
# ---------------------------------------------------------------------------
def _get_setting(c: sqlite3.Connection, key: str, default: str = "") -> str:
    row = c.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    return row["value"] if row else default


def _set_setting(c: sqlite3.Connection, key: str, value: str) -> None:
    c.execute(
        """INSERT INTO settings (key, value, updated_at) VALUES (?,?,?)
           ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at""",
        (key, value, _now()),
    )


def _clamp_ttl(minutes: int) -> int:
    return max(CODE_TTL_MIN_MINUTES, min(CODE_TTL_MAX_MINUTES, int(minutes)))


def get_code_ttl_minutes(c: Optional[sqlite3.Connection] = None) -> int:
    """当前生效的授权码有效期（分钟）。数据库设置优先，其次环境变量默认值。"""
    if c is not None:
        raw = _get_setting(c, "code_ttl_minutes", "")
        try:
            return _clamp_ttl(int(raw)) if raw else CODE_TTL_DEFAULT_MINUTES
        except ValueError:
            return CODE_TTL_DEFAULT_MINUTES
    with db() as conn:
        return get_code_ttl_minutes(conn)


def _log(c: sqlite3.Connection, software: str, device_id: str, event: str, detail: str = "") -> None:
    c.execute(
        "INSERT INTO auth_events (software, device_id, event, detail, created_at) VALUES (?,?,?,?,?)",
        (software, device_id, event, detail, _now()),
    )


# ---------------------------------------------------------------------------
# 请求模型
# ---------------------------------------------------------------------------
class ChallengeIn(BaseModel):
    software: str = Field(..., min_length=1, max_length=64)
    device_id: str = Field(..., min_length=1, max_length=256)
    device_name: str = Field("", max_length=256)
    local_ip: str = Field("", max_length=64)
    version: str = Field("", max_length=64)


class VerifyIn(BaseModel):
    challenge_token: str
    code: str = Field(..., min_length=4, max_length=4)


class ValidateIn(BaseModel):
    software: str
    device_id: str
    session_token: str


class SoftwareIn(BaseModel):
    name: str = Field(..., min_length=1, max_length=64)
    display_name: str = Field(..., min_length=1, max_length=128)
    description: str = ""


class SettingsIn(BaseModel):
    code_ttl_minutes: int = Field(..., ge=CODE_TTL_MIN_MINUTES, le=CODE_TTL_MAX_MINUTES)


# ---------------------------------------------------------------------------
# 管理接口鉴权（可选）
# ---------------------------------------------------------------------------
def _check_admin(request: Request) -> None:
    if not ADMIN_TOKEN:
        return
    token = request.headers.get("X-Admin-Token") or request.query_params.get("token", "")
    if token != ADMIN_TOKEN:
        raise HTTPException(status_code=401, detail="管理员令牌无效")


# ---------------------------------------------------------------------------
# 客户端 API
# ---------------------------------------------------------------------------
@app.get("/api/health")
def health() -> Dict[str, Any]:
    return {"status": "ok", "service": "mitook", "time": _now()}


@app.get("/api/internal/authorized")
def internal_authorized(request: Request, software: str = "rustdesk", device_id: str = "") -> Dict[str, Any]:
    """
    服务端准入口：供自建 hbbs 在 register_pk 时查询。

    只有 mitook 中状态为 authorized 且会话令牌有效的设备才返回 authorized=true。
    这是「破解客户端也没用」的真正防线。需要 X-Internal-Token 头。
    """
    expected = INTERNAL_TOKEN or ADMIN_TOKEN
    if not expected:
        raise HTTPException(status_code=503, detail="内部令牌未配置")
    supplied = request.headers.get("X-Internal-Token", "")
    if not secrets.compare_digest(supplied, expected):
        raise HTTPException(status_code=401, detail="内部令牌无效")
    if not device_id:
        return {"authorized": False}

    with db() as c:
        session = c.execute(
            "SELECT * FROM auth_sessions WHERE software=? AND device_id=?",
            (software.strip().lower(), device_id.strip()),
        ).fetchone()
        device = c.execute(
            "SELECT status FROM devices WHERE software=? AND device_id=?",
            (software.strip().lower(), device_id.strip()),
        ).fetchone()
    ok = bool(
        session
        and device
        and device["status"] == "authorized"
        and len(session["token"]) >= 32
    )
    return {"authorized": ok, "software": software, "device_id": device_id}


@app.post("/api/v1/auth/challenge")
def challenge(payload: ChallengeIn, request: Request) -> Dict[str, Any]:
    """客户端首次启动发起授权挑战；返回令牌，等待管理员批准。"""
    software = payload.software.strip().lower()
    device_id = payload.device_id.strip()
    client_ip = request.client.host if request.client else ""

    with db() as c:
        # 新软件首次接入时自动登记，管理界面无需手工添加即可看到。
        c.execute(
            "INSERT OR IGNORE INTO software_registry (name, display_name, description, created_at) VALUES (?,?,?,?)",
            (software, software, "客户端自动接入", _now()),
        )
        row = c.execute(
            "SELECT * FROM devices WHERE software=? AND device_id=?", (software, device_id)
        ).fetchone()
        if row:
            c.execute(
                """UPDATE devices SET device_name=?, local_ip=?, client_ip=?, version=?,
                   last_seen=? WHERE software=? AND device_id=?""",
                (payload.device_name, payload.local_ip, client_ip, payload.version, _now(), software, device_id),
            )
        else:
            c.execute(
                """INSERT INTO devices
                   (software, device_id, device_name, local_ip, client_ip, version, status, first_seen, last_seen)
                   VALUES (?,?,?,?,?,?,?,?,?)""",
                (software, device_id, payload.device_name, payload.local_ip, client_ip,
                 payload.version, "pending", _now(), _now()),
            )
            _log(c, software, device_id, "device_registered", f"本地IP={payload.local_ip}")

        # 已有有效会话则直接放行（避免重复授权）
        session = c.execute(
            "SELECT * FROM auth_sessions WHERE software=? AND device_id=?", (software, device_id)
        ).fetchone()
        if session:
            c.execute(
                "UPDATE devices SET status='authorized', last_auth_at=? WHERE software=? AND device_id=?",
                (_now(), software, device_id),
            )
            return {
                "status": "authorized",
                "session_token": session["token"],
                "message": "设备已授权",
            }

        # 幂等：同一设备重复请求时复用仍有效的未使用挑战，避免管理列表堆积。
        existing = c.execute(
            """SELECT * FROM auth_codes
               WHERE software=? AND device_id=? AND used=0
               ORDER BY id DESC LIMIT 1""",
            (software, device_id),
        ).fetchone()
        now_dt = datetime.now(timezone.utc)
        if existing:
            exp = _parse(existing["expires_at"])
            if exp and exp > now_dt:
                token = existing["challenge_token"]
                return {
                    "status": "pending",
                    "challenge_token": token,
                    "expires_in": max(0, int((exp - now_dt).total_seconds())),
                    "message": "等待管理员输入 4 位授权码",
                }
            # 过期则标记作废，重新发起
            c.execute("UPDATE auth_codes SET used=1 WHERE id=?", (existing["id"],))

        token = secrets.token_urlsafe(32)
        ttl_seconds = get_code_ttl_minutes(c) * 60
        c.execute(
            """INSERT INTO auth_codes (code, software, device_id, challenge_token, expires_at, created_at, ttl_seconds)
               VALUES ('',?,?,?,?,?,?)""",
            (software, device_id, token,
             (now_dt + timedelta(seconds=ttl_seconds)).isoformat(timespec="seconds"),
             _now(), ttl_seconds),
        )
        _log(c, software, device_id, "challenge_created",
             f"token={token[:8]}... ttl={ttl_seconds // 60}分钟")
        return {
            "status": "pending",
            "challenge_token": token,
            "expires_in": ttl_seconds,
            "ttl_minutes": ttl_seconds // 60,
            "message": "等待管理员输入 4 位授权码",
        }


@app.post("/api/v1/auth/verify")
def verify(payload: VerifyIn) -> Dict[str, Any]:
    """客户端提交 4 位授权码。"""
    code = payload.code.strip()
    if not code.isdigit() or len(code) != 4:
        raise HTTPException(status_code=400, detail="授权码必须为 4 位数字")

    with db() as c:
        rec = c.execute(
            "SELECT * FROM auth_codes WHERE challenge_token=?", (payload.challenge_token,)
        ).fetchone()
        if not rec:
            raise HTTPException(status_code=404, detail="授权请求不存在")
        if rec["used"]:
            raise HTTPException(status_code=409, detail="该授权码已使用")
        expiry = _parse(rec["expires_at"])
        if expiry and datetime.now(timezone.utc) > expiry:
            raise HTTPException(status_code=410, detail="授权码已过期，请重新启动客户端")
        if rec["attempts"] >= MAX_ATTEMPTS:
            raise HTTPException(status_code=429, detail="尝试次数过多，请重新启动客户端")

        software, device_id = rec["software"], rec["device_id"]
        if not rec["code"]:
            raise HTTPException(status_code=425, detail="管理员尚未生成授权码")

        if not secrets.compare_digest(code, rec["code"]):
            c.execute("UPDATE auth_codes SET attempts=attempts+1 WHERE id=?", (rec["id"],))
            _log(c, software, device_id, "verify_failed", f"剩余次数={MAX_ATTEMPTS - rec['attempts'] - 1}")
            left = MAX_ATTEMPTS - rec["attempts"] - 1
            raise HTTPException(status_code=401, detail=f"授权码错误，剩余尝试次数 {left}")

        # 成功：写入会话 + 更新设备
        c.execute("UPDATE auth_codes SET used=1, attempts=attempts+1 WHERE id=?", (rec["id"],))
        session_token = secrets.token_urlsafe(48)
        now = _now()
        c.execute(
            """INSERT INTO auth_sessions (software, device_id, token, created_at, last_used_at)
               VALUES (?,?,?,?,?)
               ON CONFLICT(software, device_id) DO UPDATE SET token=excluded.token,
                   created_at=excluded.created_at, last_used_at=excluded.last_used_at""",
            (software, device_id, session_token, now, now),
        )
        c.execute(
            "UPDATE devices SET status='authorized', last_auth_at=? WHERE software=? AND device_id=?",
            (now, software, device_id),
        )
        _log(c, software, device_id, "authorized", "4 位授权码校验通过")
        return {
            "status": "ok",
            "session_token": session_token,
            "software": software,
            "device_id": device_id,
            "message": "授权成功",
        }


@app.post("/api/v1/auth/validate")
def validate(payload: ValidateIn) -> Dict[str, Any]:
    """客户端后续启动校验本地会话是否有效。"""
    with db() as c:
        rec = c.execute(
            "SELECT * FROM auth_sessions WHERE software=? AND device_id=? AND token=?",
            (payload.software.strip().lower(), payload.device_id.strip(), payload.session_token),
        ).fetchone()
        if not rec:
            return {"valid": False, "message": "会话无效，请重新授权"}
        c.execute("UPDATE auth_sessions SET last_used_at=? WHERE id=?", (_now(), rec["id"]))
        c.execute(
            "UPDATE devices SET last_seen=? WHERE software=? AND device_id=?",
            (_now(), payload.software.strip().lower(), payload.device_id.strip()),
        )
        return {"valid": True, "message": "会话有效"}


# ---------------------------------------------------------------------------
# 管理 API
# ---------------------------------------------------------------------------
@app.get("/api/admin/stats")
def admin_stats(request: Request) -> Dict[str, Any]:
    _check_admin(request)
    with db() as c:
        total = c.execute("SELECT COUNT(*) FROM devices").fetchone()[0]
        authorized = c.execute("SELECT COUNT(*) FROM devices WHERE status='authorized'").fetchone()[0]
        pending = c.execute("SELECT COUNT(*) FROM devices WHERE status='pending'").fetchone()[0]
        software = c.execute("SELECT COUNT(*) FROM software_registry").fetchone()[0]
        today = datetime.now(timezone.utc).date().isoformat()
        today_auth = c.execute(
            "SELECT COUNT(*) FROM auth_events WHERE event='authorized' AND created_at LIKE ?",
            (today + "%",),
        ).fetchone()[0]
    return {
        "total_devices": total,
        "authorized_devices": authorized,
        "pending_devices": pending,
        "software_count": software,
        "today_auth": today_auth,
    }


@app.get("/api/admin/devices")
def admin_devices(request: Request, software: str = "") -> List[Dict[str, Any]]:
    _check_admin(request)
    sql = """SELECT d.*, s.display_name AS software_display
             FROM devices d LEFT JOIN software_registry s ON d.software=s.name"""
    params: tuple = ()
    if software:
        sql += " WHERE d.software=?"
        params = (software,)
    sql += " ORDER BY CASE d.status WHEN 'pending' THEN 0 ELSE 1 END, d.last_seen DESC"
    with db() as c:
        rows = c.execute(sql, params).fetchall()
        return [dict(r) for r in rows]


@app.get("/api/admin/pending")
def admin_pending(request: Request) -> List[Dict[str, Any]]:
    _check_admin(request)
    with db() as c:
        rows = c.execute(
            """SELECT d.*, ac.challenge_token, ac.expires_at, ac.attempts, ac.used, ac.code,
                      ac.ttl_seconds, s.display_name AS software_display
               FROM devices d
               JOIN auth_codes ac ON ac.software=d.software AND ac.device_id=d.device_id
               LEFT JOIN software_registry s ON d.software=s.name
               WHERE ac.used=0
               ORDER BY d.last_seen DESC"""
        ).fetchall()
        result = []
        now = datetime.now(timezone.utc)
        for r in rows:
            item = dict(r)
            expiry = _parse(item.get("expires_at"))
            item["expired"] = bool(expiry and now > expiry)
            item["code_generated"] = bool(item.get("code"))
            item["remaining_seconds"] = max(0, int((expiry - now).total_seconds())) if expiry else 0
            item["ttl_minutes"] = (item.get("ttl_seconds") or 0) // 60
            item.pop("code", None)  # 绝不把已生成的码回传列表
            result.append(item)
        return result


@app.post("/api/admin/authorize")
def admin_authorize(request: Request, challenge_token: str, ttl_minutes: Optional[int] = None) -> Dict[str, Any]:
    """
    管理员批准授权：生成 4 位随机码。仅本次返回明文。

    ttl_minutes 可选：本次授权码单独指定有效期（分钟），不传则用全局设置。
    """
    _check_admin(request)
    if ttl_minutes is not None and not (CODE_TTL_MIN_MINUTES <= ttl_minutes <= CODE_TTL_MAX_MINUTES):
        raise HTTPException(
            status_code=400,
            detail=f"有效期超出范围，应为 {CODE_TTL_MIN_MINUTES}–{CODE_TTL_MAX_MINUTES} 分钟",
        )
    with db() as c:
        rec = c.execute(
            "SELECT * FROM auth_codes WHERE challenge_token=?", (challenge_token,)
        ).fetchone()
        if not rec:
            raise HTTPException(status_code=404, detail="授权请求不存在")
        if rec["used"]:
            raise HTTPException(status_code=409, detail="该请求已完成授权")

        minutes = _clamp_ttl(ttl_minutes if ttl_minutes is not None else get_code_ttl_minutes(c))
        ttl_seconds = minutes * 60
        expires_at = (datetime.now(timezone.utc) + timedelta(seconds=ttl_seconds)).isoformat(timespec="seconds")

        expiry = _parse(rec["expires_at"])
        still_valid = bool(rec["code"] and expiry and datetime.now(timezone.utc) <= expiry)
        if still_valid:
            # 码仍有效：沿用原码，只按新设置续期
            code = rec["code"]
        else:
            # 未生成或已过期：重新生成
            code = f"{secrets.randbelow(10000):04d}"

        c.execute(
            "UPDATE auth_codes SET code=?, attempts=0, expires_at=?, ttl_seconds=? WHERE id=?",
            (code, expires_at, ttl_seconds, rec["id"]),
        )
        _log(c, rec["software"], rec["device_id"], "code_generated",
             f"token={challenge_token[:8]}... 有效期={minutes}分钟")
        return {
            "code": code,
            "expires_in": ttl_seconds,
            "ttl_minutes": minutes,
            "expires_at": expires_at,
            "software": rec["software"],
            "device_id": rec["device_id"],
        }


@app.delete("/api/admin/devices/{software}/{device_id}")
def admin_delete_device(software: str, device_id: str, request: Request) -> Dict[str, Any]:
    """删除授权：清空会话并重置设备为待授权。"""
    _check_admin(request)
    with db() as c:
        cur = c.execute(
            "DELETE FROM auth_sessions WHERE software=? AND device_id=?", (software, device_id)
        )
        if cur.rowcount == 0:
            raise HTTPException(status_code=404, detail="授权记录不存在")
        c.execute("UPDATE devices SET status='pending', last_auth_at=NULL WHERE software=? AND device_id=?",
                  (software, device_id))
        c.execute("UPDATE auth_codes SET used=1 WHERE software=? AND device_id=?", (software, device_id))
        _log(c, software, device_id, "authorization_revoked", "管理员删除授权")
        return {"status": "ok", "message": "授权已删除，设备下次启动需重新授权"}


@app.get("/api/admin/software")
def admin_software(request: Request) -> List[Dict[str, Any]]:
    _check_admin(request)
    with db() as c:
        rows = c.execute(
            """SELECT s.*, COUNT(d.id) AS device_count,
                      SUM(CASE WHEN d.status='authorized' THEN 1 ELSE 0 END) AS authorized_count
               FROM software_registry s LEFT JOIN devices d ON d.software=s.name
               GROUP BY s.name ORDER BY s.created_at"""
        ).fetchall()
        return [dict(r) for r in rows]


@app.post("/api/admin/software")
def admin_add_software(payload: SoftwareIn, request: Request) -> Dict[str, Any]:
    _check_admin(request)
    with db() as c:
        c.execute(
            "INSERT OR REPLACE INTO software_registry (name, display_name, description, created_at) VALUES (?,?,?,?)",
            (payload.name.strip().lower(), payload.display_name, payload.description, _now()),
        )
        return {"status": "ok", "name": payload.name.strip().lower()}


@app.delete("/api/admin/software/{name}")
def admin_delete_software(name: str, request: Request) -> Dict[str, Any]:
    _check_admin(request)
    if name == "rustdesk":
        raise HTTPException(status_code=400, detail="内置软件不可删除")
    with db() as c:
        c.execute("DELETE FROM software_registry WHERE name=?", (name,))
        return {"status": "ok"}


@app.get("/api/admin/settings")
def admin_get_settings(request: Request) -> Dict[str, Any]:
    _check_admin(request)
    with db() as c:
        return {
            "code_ttl_minutes": get_code_ttl_minutes(c),
            "code_ttl_min": CODE_TTL_MIN_MINUTES,
            "code_ttl_max": CODE_TTL_MAX_MINUTES,
            "max_attempts": MAX_ATTEMPTS,
        }


@app.put("/api/admin/settings")
def admin_put_settings(payload: SettingsIn, request: Request) -> Dict[str, Any]:
    """修改授权码有效期（分钟），立即生效且持久化。"""
    _check_admin(request)
    minutes = _clamp_ttl(payload.code_ttl_minutes)
    with db() as c:
        _set_setting(c, "code_ttl_minutes", str(minutes))
        _log(c, "-", "-", "settings_changed", f"授权码有效期={minutes}分钟")
    return {"status": "ok", "code_ttl_minutes": minutes}


@app.get("/api/admin/events")
def admin_events(request: Request, limit: int = 50) -> List[Dict[str, Any]]:
    _check_admin(request)
    with db() as c:
        rows = c.execute(
            "SELECT * FROM auth_events ORDER BY created_at DESC, id DESC LIMIT ?", (min(limit, 500),)
        ).fetchall()
        return [dict(r) for r in rows]


# ---------------------------------------------------------------------------
# 静态管理界面
# ---------------------------------------------------------------------------
STATIC_DIR = Path(__file__).parent / "static"
STATIC_DIR.mkdir(exist_ok=True)
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


@app.get("/")
def index() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html")


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=int(os.environ.get("MITOOK_PORT", "7788")))
