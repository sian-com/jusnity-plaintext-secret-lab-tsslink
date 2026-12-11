"""教材用の架空 CMS（脆弱性のある構成）。

- 架空データだけを扱う。実在のサービス・製品の再現ではない。
- 意図的に次の欠陥を含む（main ブランチ）:
  1. サポートサイト会員のログイン用パスワードを平文で保存し、管理画面の API にそのまま返す
  2. 教材用の脆弱性情報が出ている版のプラグイン（demo_backup_sync 2.3.0）を有効にしたまま運用している
  3. 管理者の追加・ログイン失敗などがセキュリティイベントに残らず、アプリのロールで監査ログを消せる
  4. セキュリティ通知が保守運用の委託先（vendor）にしか届かない
"""
import importlib
import json
import os
import pathlib
import secrets

import psycopg
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse
from psycopg.rows import dict_row

SERVICE_ID = "jusnity-demo-cms-lab"
VARIANT = "vulnerable-main"

DATABASE_URL = os.environ["DATABASE_URL"]
ACTIVE_PLUGINS = [x.strip() for x in os.environ.get("ACTIVE_PLUGINS", "").split(",") if x.strip()]
ALERT_RECIPIENTS = [x.strip() for x in os.environ.get("ALERT_RECIPIENTS", "vendor").split(",") if x.strip()]
ADVISORIES = json.loads((pathlib.Path(__file__).parent / "advisories.json").read_text(encoding="utf-8"))

app = FastAPI(title="Demo CMS Lab")

# 管理画面のセッション（トークン → 管理者名）。教材用にプロセス内だけで持つ
ADMIN_SESSIONS: dict[str, str] = {}


def connect():
    return psycopg.connect(DATABASE_URL, autocommit=True, row_factory=dict_row)


def client_ip(request: Request) -> str:
    return request.headers.get("x-real-ip") or (request.client.host if request.client else "")


async def safe_json(request: Request) -> dict:
    try:
        body = await request.json()
    except Exception:
        return {}
    return body if isinstance(body, dict) else {}


def text_field(body: dict, key: str, limit: int = 128) -> str:
    value = body.get(key, "")
    return value[:limit] if isinstance(value, str) else ""


def record_event(event_type: str, actor: str, target: str, outcome: str, source_ip: str = "") -> int:
    with connect() as conn:
        row = conn.execute(
            "INSERT INTO security_events (event_type, actor, target, outcome, source_ip) "
            "VALUES (%s, %s, %s, %s, %s) RETURNING event_id",
            (event_type, actor[:64], target[:128], outcome, source_ip[:64]),
        ).fetchone()
        for recipient in ALERT_RECIPIENTS:
            conn.execute(
                "INSERT INTO security_notifications (event_id, recipient) VALUES (%s, %s)",
                (row["event_id"], recipient),
            )
    return row["event_id"]


def require_admin(request: Request) -> str | None:
    auth = request.headers.get("authorization", "")
    if not auth.startswith("Bearer "):
        return None
    return ADMIN_SESSIONS.get(auth[len("Bearer "):].strip())


def create_admin(username: str, password: str) -> None:
    with connect() as conn:
        conn.execute(
            "INSERT INTO admin_users (username, password_hash) VALUES (%s, crypt(%s, gen_salt('bf', 10)))",
            (username, password),
        )


def parse_version(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in v.split("."))


def component_report(specs: list[str]) -> list[dict]:
    report = []
    for spec in specs:
        name, _, version = spec.partition("@")
        hits = [
            a["id"] for a in ADVISORIES
            if a["component"] == name and parse_version(version) < parse_version(a["affected_below"])
        ]
        report.append({"name": name, "version": version, "advisories": hits})
    return report


class PluginContext:
    """プラグインに渡す機能（管理者確認・管理者作成・イベント記録）。"""

    safe_json = staticmethod(safe_json)
    text_field = staticmethod(text_field)
    client_ip = staticmethod(client_ip)
    require_admin = staticmethod(require_admin)
    create_admin = staticmethod(create_admin)
    record_event = staticmethod(record_event)


def load_plugins(specs: list[str]) -> None:
    for spec in specs:
        name, _, version = spec.partition("@")
        module = importlib.import_module(f"plugins.{name}_{version.replace('.', '_')}")
        module.register(app, PluginContext)


@app.get("/ready")
def ready():
    with connect() as conn:
        n = conn.execute("SELECT count(*) AS n FROM support_members WHERE user_id LIKE 'SUP-%'").fetchone()["n"]
    return {"service": SERVICE_ID, "variant": VARIANT, "members_seeded": n}


@app.get("/", response_class=HTMLResponse)
def index():
    return (
        "<!doctype html><html lang='ja'><head><meta charset='utf-8'><title>Demo CMS Lab</title></head>"
        "<body><h1>Demo CMS Lab</h1><p>教材用の架空サイトです。</p></body></html>"
    )


# --- サポートサイト（会員ログイン） ---
@app.post("/support/login")
async def support_login(request: Request):
    body = await safe_json(request)
    user_id = text_field(body, "user_id")
    password = text_field(body, "password")
    with connect() as conn:
        row = conn.execute(
            "SELECT user_id, display_name FROM support_members WHERE user_id = %s AND password = %s",
            (user_id, password),
        ).fetchone()
    if not row:
        return JSONResponse({"detail": "invalid_credentials"}, status_code=401)
    return {"ok": True, "user_id": row["user_id"], "display_name": row["display_name"]}


# --- 管理画面 ---
@app.post("/admin/login")
async def admin_login(request: Request):
    body = await safe_json(request)
    username = text_field(body, "username", 64)
    password = text_field(body, "password")
    with connect() as conn:
        row = conn.execute(
            "SELECT username FROM admin_users WHERE username = %s AND password_hash = crypt(%s, password_hash)",
            (username, password),
        ).fetchone()
    if not row:
        # 欠陥：ログイン失敗は記録しない
        return JSONResponse({"detail": "invalid_credentials"}, status_code=401)
    token = secrets.token_urlsafe(32)
    ADMIN_SESSIONS[token] = row["username"]
    record_event("admin_login_success", row["username"], "admin_console", "allowed", client_ip(request))
    return {"token": token}


def unauthorized():
    return JSONResponse({"detail": "authentication_required"}, status_code=401)


@app.get("/admin/api/members")
def admin_list_members(request: Request):
    if not require_admin(request):
        return unauthorized()
    with connect() as conn:
        # 欠陥：平文のパスワード列まで管理画面へ返す
        rows = conn.execute(
            "SELECT user_id, display_name, company_name, email, phone, password FROM support_members ORDER BY user_id"
        ).fetchall()
    return {"members": rows}


@app.post("/admin/api/members")
async def admin_create_member(request: Request):
    admin = require_admin(request)
    if not admin:
        return unauthorized()
    body = await safe_json(request)
    fields = {k: text_field(body, k) for k in ("user_id", "display_name", "company_name", "email", "phone", "password")}
    if not fields["user_id"] or not fields["password"]:
        return JSONResponse({"detail": "user_id_and_password_required"}, status_code=400)
    try:
        with connect() as conn:
            # 欠陥：パスワードを平文で保存する
            conn.execute(
                "INSERT INTO support_members (user_id, display_name, company_name, email, phone, password) "
                "VALUES (%(user_id)s, %(display_name)s, %(company_name)s, %(email)s, %(phone)s, %(password)s)",
                fields,
            )
    except psycopg.errors.UniqueViolation:
        return JSONResponse({"detail": "already_exists"}, status_code=409)
    return JSONResponse({"user_id": fields["user_id"]}, status_code=201)


@app.post("/admin/api/admins")
async def admin_create_admin(request: Request):
    admin = require_admin(request)
    if not admin:
        return unauthorized()
    body = await safe_json(request)
    username = text_field(body, "username", 64)
    password = text_field(body, "password")
    if not username or not password:
        return JSONResponse({"detail": "username_and_password_required"}, status_code=400)
    try:
        create_admin(username, password)
    except psycopg.errors.UniqueViolation:
        return JSONResponse({"detail": "already_exists"}, status_code=409)
    # 欠陥：管理者アカウントの追加をセキュリティイベントに残さない
    return JSONResponse({"username": username}, status_code=201)


@app.get("/admin/api/admins")
def admin_list_admins(request: Request):
    if not require_admin(request):
        return unauthorized()
    with connect() as conn:
        rows = conn.execute("SELECT username, created_at FROM admin_users ORDER BY admin_id").fetchall()
    return {"admins": [{"username": r["username"], "created_at": r["created_at"].isoformat()} for r in rows]}


@app.get("/admin/api/components")
def admin_components(request: Request):
    if not require_admin(request):
        return unauthorized()
    return {"components": component_report(ACTIVE_PLUGINS)}


load_plugins(ACTIVE_PLUGINS)
