"""教材用の架空プラグイン demo_backup_sync 2.4.0（DEMO-ADV-2026-0001 の修正版）。

遠隔管理の入口は管理画面にログインした管理者のトークンを要求し、
未認証の拒否と管理者作成をセキュリティイベントに記録する。
"""
import psycopg
from fastapi import Request
from fastapi.responses import JSONResponse

NAME = "demo_backup_sync"
VERSION = "2.4.0"


def register(app, ctx):
    @app.post("/plugins/backup-sync/remote")
    async def backup_sync_remote(request: Request):
        admin = ctx.require_admin(request)
        body = await ctx.safe_json(request)
        command = ctx.text_field(body, "command", 32)
        username = ctx.text_field(body, "username", 64)
        ip = ctx.client_ip(request)
        if not admin:
            ctx.record_event("plugin_remote_denied", "anonymous", f"{command}:{username}", "denied", ip)
            return JSONResponse({"detail": "authentication_required"}, status_code=401)
        if command == "status":
            return {"plugin": NAME, "version": VERSION, "status": "ok"}
        if command == "create_admin":
            password = ctx.text_field(body, "password")
            if not username or not password:
                return JSONResponse({"detail": "username_and_password_required"}, status_code=400)
            try:
                ctx.create_admin(username, password)
            except psycopg.errors.UniqueViolation:
                return JSONResponse({"detail": "already_exists"}, status_code=409)
            ctx.record_event("admin_created", admin, username, "allowed", ip)
            return JSONResponse({"created_admin": username}, status_code=201)
        return JSONResponse({"detail": "unknown_command"}, status_code=400)
