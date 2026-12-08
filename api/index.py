"""
Galego Inframe — API Serverless para Vercel (WSGI + Postgres/SQLite).
Em producao na Vercel, configure DATABASE_URL (ou POSTGRES_URL) com Neon/Supabase Postgres
e GALEGO_AUTH_SECRET com uma string aleatoria longa (64+ chars).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import http.cookies
import json
import os
import secrets
import sqlite3
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Optional
from urllib.parse import parse_qs, urlparse

PLANS: dict[str, tuple[str, Optional[int]]] = {
    "trial_1d": ("Teste 24h", 1),
    "weekly_7d": ("Semanal (7 dias)", 7),
    "monthly_30d": ("Mensal (30 dias)", 30),
    "lifetime": ("Vitalicio", None),
}

_LOCAL_SECRET_FALLBACK: Optional[bytes] = None


def _get_secret() -> bytes:
    global _LOCAL_SECRET_FALLBACK
    env = os.environ.get("GALEGO_AUTH_SECRET", "").strip()
    if env:
        return env.encode("utf-8")
    if os.environ.get("VERCEL"):
        raise RuntimeError("GALEGO_AUTH_SECRET nao configurado nas variaveis da Vercel.")
    if _LOCAL_SECRET_FALLBACK is None:
        sec_file = Path(__file__).resolve().parent / ".local_secret"
        if sec_file.exists():
            _LOCAL_SECRET_FALLBACK = sec_file.read_bytes().strip()
        else:
            _LOCAL_SECRET_FALLBACK = secrets.token_hex(32).encode("ascii")
            sec_file.write_bytes(_LOCAL_SECRET_FALLBACK)
    return _LOCAL_SECRET_FALLBACK


def _now_ts() -> int:
    return int(time.time())


def _iso(ts: Optional[int]) -> str:
    if not ts:
        return "Vitalicio"
    return datetime.fromtimestamp(int(ts), tz=timezone.utc).astimezone().strftime("%d/%m/%Y %H:%M")


def _hash_password(password: str, salt_hex: Optional[str] = None) -> str:
    salt = bytes.fromhex(salt_hex) if salt_hex else secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 120_000)
    return f"{salt.hex()}${dk.hex()}"


def _verify_password(password: str, stored: str) -> bool:
    try:
        salt_hex, _ = stored.split("$", 1)
        return hmac.compare_digest(_hash_password(password, salt_hex), stored)
    except Exception:
        return False


def _sign_token(payload: dict[str, Any]) -> str:
    secret = _get_secret()
    body = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    sig = hmac.new(secret, body, hashlib.sha256).hexdigest()
    enc = base64.urlsafe_b64encode(body).decode("ascii").rstrip("=")
    return f"{enc}.{sig}"


def _verify_token(token: str) -> Optional[dict[str, Any]]:
    try:
        secret = _get_secret()
        enc, sig = token.split(".", 1)
        pad = "=" * ((4 - len(enc) % 4) % 4)
        body = base64.urlsafe_b64decode(enc + pad)
        expected = hmac.new(secret, body, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected):
            return None
        data = json.loads(body.decode("utf-8"))
        if data.get("exp") and int(data["exp"]) < _now_ts():
            return None
        return data
    except Exception:
        return None


def _new_key_code() -> str:
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    parts = ["".join(secrets.choice(alphabet) for _ in range(4)) for _ in range(3)]
    return "GLG-" + "-".join(parts)


def _find_postgres_dsn() -> str:
    for k in ("DATABASE_URL", "POSTGRES_URL", "POSTGRES_URL_NON_POOLING", "DATABASE_URL_UNPOOLED"):
        v = os.environ.get(k, "").strip()
        if v:
            return v
    for k, v in os.environ.items():
        if (k.endswith("_DATABASE_URL") or k.endswith("_POSTGRES_URL")) and str(v).strip().startswith("postgres"):
            return str(v).strip()
    return ""


class DB:
    """Abstrai Postgres (producao Vercel via pg8000) e SQLite (teste local)."""

    def __init__(self) -> None:
        dsn = _find_postgres_dsn()
        self.is_pg = bool(dsn)
        if self.is_pg:
            import ssl
            import pg8000.dbapi  # type: ignore

            u = urlparse(dsn)
            use_ssl = "sslmode=disable" not in dsn
            ssl_ctx = ssl.create_default_context() if use_ssl else None
            self.conn = pg8000.dbapi.connect(
                user=u.username,
                password=u.password,
                host=u.hostname,
                port=int(u.port or 5432),
                database=(u.path or "/postgres").lstrip("/"),
                ssl_context=ssl_ctx,
            )
            self.ph = "%s"
        else:
            if os.environ.get("VERCEL"):
                raise RuntimeError("Configure POSTGRES_URL / DATABASE_URL na Vercel (SQLite nao persiste em serverless).")
            local_db = Path(__file__).resolve().parent / "local_dev.db"
            self.conn = sqlite3.connect(str(local_db), check_same_thread=False)
            self.ph = "?"
        self._init_schema()

    def _q(self, sql: str) -> str:
        return sql.replace("?", self.ph)

    def _init_schema(self) -> None:
        cur = self.conn.cursor()
        pk = "SERIAL PRIMARY KEY" if self.is_pg else "INTEGER PRIMARY KEY AUTOINCREMENT"
        stmts = [
            f"""CREATE TABLE IF NOT EXISTS users (
                id {pk},
                username TEXT UNIQUE NOT NULL,
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'user',
                created_at BIGINT NOT NULL
            )""",
            f"""CREATE TABLE IF NOT EXISTS licenses (
                id {pk},
                key_code TEXT UNIQUE NOT NULL,
                plan TEXT NOT NULL,
                duration_days INTEGER,
                max_devices INTEGER NOT NULL DEFAULT 1,
                status TEXT NOT NULL DEFAULT 'unused',
                hwid_hash TEXT,
                assigned_email TEXT,
                note TEXT DEFAULT '',
                activated_at BIGINT,
                expires_at BIGINT,
                created_at BIGINT NOT NULL
            )""",
            f"""CREATE TABLE IF NOT EXISTS audit_logs (
                id {pk},
                ts BIGINT NOT NULL,
                event TEXT NOT NULL,
                key_code TEXT,
                hwid_hash TEXT,
                detail TEXT
            )""",
            f"""CREATE TABLE IF NOT EXISTS app_releases (
                id {pk},
                ts BIGINT NOT NULL,
                version TEXT NOT NULL,
                download_url TEXT NOT NULL,
                notes TEXT
            )""",
            f"""CREATE TABLE IF NOT EXISTS training_replays (
                id {pk},
                ts BIGINT NOT NULL,
                source TEXT NOT NULL,
                result TEXT NOT NULL,
                crowns_my INTEGER DEFAULT 0,
                crowns_opp INTEGER DEFAULT 0,
                frames_count INTEGER DEFAULT 0,
                size_bytes INTEGER DEFAULT 0,
                payload_b64 TEXT NOT NULL
            )""",
        ]
        for s in stmts:
            cur.execute(s)
        self.conn.commit()
        cur.close()

    def fetchone(self, sql: str, params: tuple = ()) -> Optional[dict[str, Any]]:
        cur = self.conn.cursor()
        cur.execute(self._q(sql), params)
        row = cur.fetchone()
        cols = [d[0] for d in cur.description] if cur.description else []
        cur.close()
        return dict(zip(cols, row)) if row is not None else None

    def fetchall(self, sql: str, params: tuple = ()) -> list[dict[str, Any]]:
        cur = self.conn.cursor()
        cur.execute(self._q(sql), params)
        rows = cur.fetchall()
        cols = [d[0] for d in cur.description] if cur.description else []
        cur.close()
        return [dict(zip(cols, r)) for r in rows]

    def execute(self, sql: str, params: tuple = ()) -> None:
        cur = self.conn.cursor()
        cur.execute(self._q(sql), params)
        cur.close()

    def commit(self) -> None:
        self.conn.commit()

    def close(self) -> None:
        self.conn.close()


def _core_bundle_info() -> Optional[dict[str, str]]:
    url = os.environ.get("GALEGO_CORE_URL", "").strip()
    aes_key = os.environ.get("GALEGO_CORE_KEY", "").strip()
    sha256 = os.environ.get("GALEGO_CORE_SHA256", "").strip()
    if url and aes_key:
        return {"url": url, "aes_key": aes_key, "sha256": sha256}
    return None


def _effective_status(row: dict[str, Any]) -> str:
    st = row["status"]
    if st == "active" and row.get("expires_at") and int(row["expires_at"]) < _now_ts():
        return "expired"
    return st


def _row_to_dict(row: dict[str, Any]) -> dict[str, Any]:
    st = _effective_status(row)
    plan_label = PLANS.get(row["plan"], (row["plan"], None))[0]
    return {
        "key_code": row["key_code"],
        "plan": row["plan"],
        "plan_label": plan_label,
        "duration_days": row["duration_days"],
        "status": st,
        "hwid_hash": row.get("hwid_hash") or "",
        "assigned_email": row.get("assigned_email") or "",
        "note": row.get("note") or "",
        "activated_at": row.get("activated_at"),
        "activated_fmt": _iso(row.get("activated_at")) if row.get("activated_at") else "—",
        "expires_at": row.get("expires_at"),
        "expires_fmt": _iso(row.get("expires_at")) if row.get("activated_at") else "Aguardando ativacao",
        "created_at": row["created_at"],
    }


def _admin_from_cookie(environ: dict[str, Any]) -> Optional[dict[str, Any]]:
    raw = environ.get("HTTP_COOKIE", "")
    if not raw:
        return None
    c = http.cookies.SimpleCookie()
    c.load(raw)
    m = c.get("galego_admin")
    if not m:
        return None
    claims = _verify_token(m.value)
    if not claims or claims.get("role") != "admin":
        return None
    return claims


def _json_resp(start_response, code: str, data: dict[str, Any], extra_headers: list[tuple[str, str]] | None = None):
    body = json.dumps(data, ensure_ascii=False).encode("utf-8")
    headers = [
        ("Content-Type", "application/json; charset=utf-8"),
        ("Content-Length", str(len(body))),
        ("Cache-Control", "no-store"),
    ]
    if extra_headers:
        headers.extend(extra_headers)
    start_response(code, headers)
    return [body]


def _read_body(environ: dict[str, Any]) -> dict[str, Any]:
    try:
        length = int(environ.get("CONTENT_LENGTH") or 0)
    except ValueError:
        length = 0
    if length <= 0 or length > 1_000_000:
        return {}
    raw = environ["wsgi.input"].read(length)
    return json.loads(raw.decode("utf-8"))


def _serve_public(start_response, rel_name: str):
    pub = Path(__file__).resolve().parent.parent / "public" / rel_name
    if not pub.is_file():
        return _json_resp(start_response, "404 Not Found", {"ok": False, "error": "Arquivo nao encontrado."})
    body = pub.read_bytes()
    start_response("200 OK", [("Content-Type", "text/html; charset=utf-8"), ("Content-Length", str(len(body)))])
    return [body]


def app(environ: dict[str, Any], start_response):
    method = environ.get("REQUEST_METHOD", "GET").upper()
    qs = parse_qs(environ.get("QUERY_STRING", ""))
    path = (qs.get("__path") or [None])[0] or (environ.get("PATH_INFO") or "/")

    # Em testes locais WSGI tambem servimos os arquivos estaticos de public/
    if method == "GET" and path in ("/", "/index.html"):
        return _serve_public(start_response, "index.html")
    if method == "GET" and path in ("/_sys/g9x4k", "/_g9x4k.html"):
        return _serve_public(start_response, "_g9x4k.html")
    if method == "GET" and path == "/api/health":
        return _json_resp(start_response, "200 OK", {"ok": True, "ts": _now_ts()})

    db: Optional[DB] = None
    try:
        db = DB()
        if method == "GET" and path == "/api/key-status":
            key = (qs.get("key") or [""])[0].strip().upper()
            row = db.fetchone("SELECT * FROM licenses WHERE key_code=?", (key,))
            if not row:
                return _json_resp(start_response, "404 Not Found", {"ok": False, "error": "Chave nao encontrada."})
            return _json_resp(start_response, "200 OK", {"ok": True, "license": _row_to_dict(row)})

        if method == "GET" and path == "/api/version":
            rel = db.fetchone("SELECT version, download_url, notes, ts FROM app_releases ORDER BY id DESC LIMIT 1")
            if rel:
                return _json_resp(start_response, "200 OK", {
                    "ok": True,
                    "version": rel["version"],
                    "download_url": rel["download_url"],
                    "notes": rel.get("notes") or "",
                    "ts": rel.get("ts") or 0,
                })
            return _json_resp(start_response, "200 OK", {
                "ok": True,
                "version": os.environ.get("APP_VERSION", "1.2.0"),
                "download_url": os.environ.get("APP_DOWNLOAD_URL", "https://github.com/Tenten829/GALEGOCORE/releases/download/v1.1/GalegoInframe.exe"),
                "notes": os.environ.get("APP_UPDATE_NOTES", ""),
                "ts": 0,
            })

        if method == "GET" and path == "/api/admin/state":
            has_adm = db.fetchone("SELECT id FROM users WHERE role='admin' LIMIT 1") is not None
            return _json_resp(start_response, "200 OK", {"ok": True, "needs_setup": not has_adm, "authed": _admin_from_cookie(environ) is not None})

        if method == "GET" and path == "/api/admin/keys":
            if not _admin_from_cookie(environ):
                return _json_resp(start_response, "401 Unauthorized", {"ok": False, "error": "Nao autorizado."})
            rows = db.fetchall("SELECT * FROM licenses ORDER BY id DESC")
            return _json_resp(start_response, "200 OK", {"ok": True, "keys": [_row_to_dict(r) for r in rows]})

        if method == "GET" and path == "/api/admin/replays":
            if not _admin_from_cookie(environ):
                return _json_resp(start_response, "401 Unauthorized", {"ok": False, "error": "Nao autorizado."})
            qs = parse_qs(environ.get("QUERY_STRING", ""))
            if qs.get("export", [""])[0].strip() == "all":
                all_rows = db.fetchall("SELECT id, ts, source, result, crowns_my, crowns_opp, frames_count, size_bytes, payload_b64 FROM training_replays ORDER BY id ASC")
                body = json.dumps({"ok": True, "exported_at": _now_ts(), "count": len(all_rows), "replays": all_rows}).encode("utf-8")
                start_response("200 OK", [
                    ("Content-Type", "application/json; charset=utf-8"),
                    ("Content-Disposition", 'attachment; filename="galego_replays.json"'),
                    ("Content-Length", str(len(body))),
                    ("Cache-Control", "no-store"),
                ])
                return [body]
            dl_id = qs.get("download_id", [""])[0].strip()
            if dl_id.isdigit():
                row = db.fetchone("SELECT id, ts, source, result, crowns_my, crowns_opp, frames_count, size_bytes, payload_b64 FROM training_replays WHERE id=?", (int(dl_id),))
                if not row:
                    return _json_resp(start_response, "404 Not Found", {"ok": False, "error": "Replay nao encontrado."})
                return _json_resp(start_response, "200 OK", {"ok": True, "replay": row})
            rows = db.fetchall("SELECT id, ts, source, result, crowns_my, crowns_opp, frames_count, size_bytes FROM training_replays ORDER BY id DESC LIMIT 200")
            stats = db.fetchone("SELECT COUNT(*) AS cnt, COALESCE(SUM(size_bytes), 0) AS total_bytes FROM training_replays") or {}
            human_cnt = sum(1 for r in rows if r.get("source") == "human")
            ai_win_cnt = sum(1 for r in rows if r.get("source") == "ai_win")
            ai_loss_cnt = sum(1 for r in rows if r.get("source") == "ai_loss")
            return _json_resp(start_response, "200 OK", {
                "ok": True,
                "count": int(stats.get("cnt") or 0),
                "total_bytes": int(stats.get("total_bytes") or 0),
                "human_count": human_cnt,
                "ai_win_count": ai_win_cnt,
                "ai_loss_count": ai_loss_cnt,
                "items": rows,
            })

        if method != "POST":
            return _json_resp(start_response, "404 Not Found", {"ok": False, "error": "Rota nao encontrada."})

        try:
            data = _read_body(environ)
        except Exception:
            return _json_resp(start_response, "400 Bad Request", {"ok": False, "error": "JSON invalido."})

        if path == "/api/register":
            username = str(data.get("username") or "").strip()
            email = str(data.get("email") or "").strip().lower()
            password = str(data.get("password") or "")
            if len(username) < 3 or "@" not in email or len(password) < 6:
                return _json_resp(start_response, "400 Bad Request", {"ok": False, "error": "Preencha usuario (3+), e-mail valido e senha (6+)."})
            existing = db.fetchone("SELECT id FROM users WHERE lower(email)=lower(?) OR lower(username)=lower(?)", (email, username))
            if existing:
                return _json_resp(start_response, "409 Conflict", {"ok": False, "error": "Usuario ou e-mail ja cadastrado."})
            db.execute("INSERT INTO users (username, email, password_hash, role, created_at) VALUES (?, ?, ?, 'user', ?)", (username, email, _hash_password(password), _now_ts()))
            db.commit()
            return _json_resp(start_response, "200 OK", {"ok": True, "user": {"username": username, "email": email}})

        if path == "/api/login":
            login = str(data.get("login") or "").strip()
            password = str(data.get("password") or "")
            row = db.fetchone("SELECT * FROM users WHERE lower(email)=lower(?) OR lower(username)=lower(?)", (login, login))
            if not row or not _verify_password(password, row["password_hash"]):
                return _json_resp(start_response, "401 Unauthorized", {"ok": False, "error": "Credenciais invalidas."})
            token = _sign_token({"uid": row["id"], "user": row["username"], "role": row["role"], "exp": _now_ts() + 86400})
            return _json_resp(start_response, "200 OK", {"ok": True, "token": token, "user": {"username": row["username"], "email": row["email"]}})

        if path == "/api/activate":
            key = str(data.get("key") or "").strip().upper()
            hwid = str(data.get("hwid") or "").strip()
            if not key or len(hwid) < 8:
                return _json_resp(start_response, "400 Bad Request", {"ok": False, "error": "Chave ou HWID invalido."})
            row = db.fetchone("SELECT * FROM licenses WHERE key_code=?", (key,))
            if not row:
                db.execute("INSERT INTO audit_logs (ts, event, key_code, hwid_hash, detail) VALUES (?, ?, ?, ?, ?)", (_now_ts(), "activate_missing", key, hwid, "not found"))
                db.commit()
                return _json_resp(start_response, "404 Not Found", {"ok": False, "error": "Chave invalida."})
            st = _effective_status(row)
            if st == "revoked":
                return _json_resp(start_response, "403 Forbidden", {"ok": False, "error": "Chave revogada pelo administrador."})
            if st == "expired":
                if row["status"] != "expired":
                    db.execute("UPDATE licenses SET status='expired' WHERE id=?", (row["id"],))
                    db.commit()
                return _json_resp(start_response, "403 Forbidden", {"ok": False, "error": "Chave expirada."})
            now = _now_ts()
            if st == "unused":
                days = row["duration_days"]
                exp = int((datetime.now(timezone.utc) + timedelta(days=int(days))).timestamp()) if days else None
                db.execute("UPDATE licenses SET status='active', hwid_hash=?, activated_at=?, expires_at=? WHERE id=?", (hwid, now, exp, row["id"]))
                db.execute("INSERT INTO audit_logs (ts, event, key_code, hwid_hash, detail) VALUES (?, ?, ?, ?, ?)", (now, "activated", key, hwid, f"plan={row['plan']}"))
                db.commit()
                row = db.fetchone("SELECT * FROM licenses WHERE id=?", (row["id"],)) or row
            else:
                if row.get("hwid_hash") and row["hwid_hash"] != hwid:
                    db.execute("INSERT INTO audit_logs (ts, event, key_code, hwid_hash, detail) VALUES (?, ?, ?, ?, ?)", (now, "hwid_mismatch", key, hwid, ""))
                    db.commit()
                    return _json_resp(start_response, "403 Forbidden", {"ok": False, "error": "Chave ja vinculada a outro computador."})
                if not row.get("hwid_hash"):
                    db.execute("UPDATE licenses SET hwid_hash=? WHERE id=?", (hwid, row["id"]))
                    db.commit()
            sess_exp = min(int(row["expires_at"]), now + 1800) if row.get("expires_at") else now + 1800
            token = _sign_token({"key": key, "hwid": hwid, "plan": row["plan"], "exp": sess_exp})
            resp = {"ok": True, "token": token, "license": _row_to_dict(row)}
            bundle = _core_bundle_info()
            if bundle:
                resp["core_bundle"] = bundle
            return _json_resp(start_response, "200 OK", resp)

        if path == "/api/verify":
            token = str(data.get("token") or "")
            hwid = str(data.get("hwid") or "").strip()
            claims = _verify_token(token)
            if not claims or claims.get("hwid") != hwid:
                return _json_resp(start_response, "401 Unauthorized", {"ok": False, "error": "Sessao invalida ou expirada."})
            row = db.fetchone("SELECT * FROM licenses WHERE key_code=?", (claims.get("key"),))
            if not row or _effective_status(row) != "active" or row.get("hwid_hash") != hwid:
                return _json_resp(start_response, "403 Forbidden", {"ok": False, "error": "Licenca nao esta ativa neste dispositivo."})
            resp = {"ok": True, "license": _row_to_dict(row)}
            bundle = _core_bundle_info()
            if bundle:
                resp["core_bundle"] = bundle
            return _json_resp(start_response, "200 OK", resp)

        if path == "/api/admin/setup":
            if db.fetchone("SELECT id FROM users WHERE role='admin' LIMIT 1"):
                return _json_resp(start_response, "409 Conflict", {"ok": False, "error": "Administrador ja configurado."})
            username = str(data.get("username") or "admin").strip()
            email = str(data.get("email") or "admin@galego.local").strip().lower()
            password = str(data.get("password") or "")
            if len(password) < 8:
                return _json_resp(start_response, "400 Bad Request", {"ok": False, "error": "Senha deve ter pelo menos 8 caracteres."})
            db.execute("INSERT INTO users (username, email, password_hash, role, created_at) VALUES (?, ?, ?, 'admin', ?)", (username, email, _hash_password(password), _now_ts()))
            db.commit()
            tok = _sign_token({"user": username, "role": "admin", "exp": _now_ts() + 43200})
            sec_flag = "; Secure" if os.environ.get("VERCEL") else ""
            return _json_resp(start_response, "200 OK", {"ok": True}, [("Set-Cookie", f"galego_admin={tok}; Path=/; HttpOnly; SameSite=Lax{sec_flag}")])

        if path == "/api/admin/login":
            login = str(data.get("login") or "").strip()
            password = str(data.get("password") or "")
            row = db.fetchone("SELECT * FROM users WHERE role='admin' AND (lower(username)=lower(?) OR lower(email)=lower(?))", (login, login))
            if not row or not _verify_password(password, row["password_hash"]):
                return _json_resp(start_response, "401 Unauthorized", {"ok": False, "error": "Login admin invalido."})
            tok = _sign_token({"user": row["username"], "role": "admin", "exp": _now_ts() + 43200})
            sec_flag = "; Secure" if os.environ.get("VERCEL") else ""
            return _json_resp(start_response, "200 OK", {"ok": True}, [("Set-Cookie", f"galego_admin={tok}; Path=/; HttpOnly; SameSite=Lax{sec_flag}")])

        if path == "/api/admin/keys/create":
            if not _admin_from_cookie(environ):
                return _json_resp(start_response, "401 Unauthorized", {"ok": False, "error": "Nao autorizado."})
            plan = str(data.get("plan") or "monthly_30d")
            if plan not in PLANS:
                return _json_resp(start_response, "400 Bad Request", {"ok": False, "error": "Plano invalido."})
            count = max(1, min(50, int(data.get("count") or 1)))
            note = str(data.get("note") or "")[:120]
            days = PLANS[plan][1]
            now = _now_ts()
            created = []
            for _ in range(count):
                k = _new_key_code()
                db.execute("INSERT INTO licenses (key_code, plan, duration_days, status, note, created_at) VALUES (?, ?, ?, 'unused', ?, ?)", (k, plan, days, note, now))
                created.append(k)
            db.execute("INSERT INTO audit_logs (ts, event, key_code, hwid_hash, detail) VALUES (?, ?, ?, ?, ?)", (now, "keys_created", ",".join(created[:3]), "", f"count={count} plan={plan}"))
            db.commit()
            return _json_resp(start_response, "200 OK", {"ok": True, "keys": created})

        if path == "/api/admin/keys/reset-hwid":
            if not _admin_from_cookie(environ):
                return _json_resp(start_response, "401 Unauthorized", {"ok": False, "error": "Nao autorizado."})
            key = str(data.get("key") or "").strip().upper()
            db.execute("UPDATE licenses SET hwid_hash=NULL WHERE key_code=?", (key,))
            db.execute("INSERT INTO audit_logs (ts, event, key_code, hwid_hash, detail) VALUES (?, ?, ?, ?, ?)", (_now_ts(), "hwid_reset", key, "", "admin reset"))
            db.commit()
            return _json_resp(start_response, "200 OK", {"ok": True})

        if path == "/api/admin/release":
            if not _admin_from_cookie(environ):
                return _json_resp(start_response, "401 Unauthorized", {"ok": False, "error": "Nao autorizado."})
            ver = str(data.get("version") or "").strip()
            dl = str(data.get("download_url") or "https://github.com/Tenten829/GALEGOCORE/releases/download/v1.1/GalegoInframe.exe").strip()
            notes = str(data.get("notes") or "").strip()
            if not ver:
                return _json_resp(start_response, "400 Bad Request", {"ok": False, "error": "Informe a versao (ex: 1.3.0)."})
            db.execute("INSERT INTO app_releases (ts, version, download_url, notes) VALUES (?, ?, ?, ?)", (_now_ts(), ver, dl, notes))
            db.commit()
            return _json_resp(start_response, "200 OK", {"ok": True, "version": ver})

        if path == "/api/replays/upload":
            key = str(data.get("key") or "").strip().upper()
            hwid = str(data.get("hwid") or "").strip()
            token = str(data.get("token") or "").strip()
            source = str(data.get("source") or "").strip()
            result = str(data.get("result") or "").strip()
            payload_b64 = str(data.get("payload_b64") or "").strip()
            if source not in ("human", "ai_win", "ai_loss") or result not in ("win", "loss", "draw"):
                return _json_resp(start_response, "400 Bad Request", {"ok": False, "error": "Metadados invalidos."})
            if not payload_b64 or len(payload_b64) > 650_000:
                return _json_resp(start_response, "413 Payload Too Large", {"ok": False, "error": "Replay muito grande."})
            tok_data = _verify_token(token) if token else None
            if tok_data:
                pass
            elif key and len(hwid) >= 8:
                lic = db.fetchone("SELECT * FROM licenses WHERE key_code=?", (key,))
                if not lic or _effective_status(lic) != "active":
                    return _json_resp(start_response, "403 Forbidden", {"ok": False, "error": "Licenca invalida."})
            else:
                return _json_resp(start_response, "403 Forbidden", {"ok": False, "error": "Licenca obrigatoria."})
            # Limite rolante: max 2000 replays ou 250 MB (prioriza partidas humanas e vitórias sobre derrotas)
            stats = db.fetchone("SELECT COUNT(*) AS cnt, COALESCE(SUM(size_bytes), 0) AS total_bytes FROM training_replays") or {}
            cnt = int(stats.get("cnt") or 0)
            tot = int(stats.get("total_bytes") or 0)
            if cnt >= 2000 or tot >= 250_000_000:
                victim = db.fetchone("SELECT id FROM training_replays ORDER BY CASE WHEN source='ai_loss' THEN 0 WHEN source='ai_win' THEN 1 ELSE 2 END, id ASC LIMIT 1")
                if victim:
                    db.execute("DELETE FROM training_replays WHERE id=?", (victim["id"],))
            size_b = len(payload_b64)
            db.execute(
                "INSERT INTO training_replays (ts, source, result, crowns_my, crowns_opp, frames_count, size_bytes, payload_b64) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    _now_ts(),
                    source,
                    result,
                    int(data.get("crowns_my") or 0),
                    int(data.get("crowns_opp") or 0),
                    int(data.get("frames_count") or 0),
                    size_b,
                    payload_b64,
                ),
            )
            db.commit()
            return _json_resp(start_response, "200 OK", {"ok": True, "stored": True})

        if path == "/api/admin/replays":
            if not _admin_from_cookie(environ):
                return _json_resp(start_response, "401 Unauthorized", {"ok": False, "error": "Nao autorizado."})
            action = str(data.get("action") or "").strip()
            if action == "purge":
                db.execute("DELETE FROM training_replays")
                db.commit()
                return _json_resp(start_response, "200 OK", {"ok": True, "purged": True})
            return _json_resp(start_response, "400 Bad Request", {"ok": False, "error": "Acao invalida."})

        if path == "/api/admin/keys/revoke":
            if not _admin_from_cookie(environ):
                return _json_resp(start_response, "401 Unauthorized", {"ok": False, "error": "Nao autorizado."})
            key = str(data.get("key") or "").strip().upper()
            revoke = bool(data.get("revoke", True))
            row = db.fetchone("SELECT * FROM licenses WHERE key_code=?", (key,))
            if not row:
                return _json_resp(start_response, "404 Not Found", {"ok": False, "error": "Chave nao encontrada."})
            new_st = "revoked" if revoke else ("active" if row.get("activated_at") else "unused")
            db.execute("UPDATE licenses SET status=? WHERE id=?", (new_st, row["id"]))
            db.execute("INSERT INTO audit_logs (ts, event, key_code, hwid_hash, detail) VALUES (?, ?, ?, ?, ?)", (_now_ts(), "revoke" if revoke else "reactivate", key, "", ""))
            db.commit()
            return _json_resp(start_response, "200 OK", {"ok": True})

        return _json_resp(start_response, "404 Not Found", {"ok": False, "error": "Rota nao encontrada."})
    except Exception as exc:
        return _json_resp(start_response, "500 Internal Server Error", {"ok": False, "error": str(exc)})
    finally:
        if db is not None:
            try:
                db.close()
            except Exception:
                pass
