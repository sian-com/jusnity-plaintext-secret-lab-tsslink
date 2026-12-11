"""教材用の架空プラグイン demo_backup_sync 2.3.0（脆弱性のある版）。

教材用の脆弱性情報 DEMO-ADV-2026-0001 の対象。遠隔管理の入口が認証をしないため、
サイトに届く人なら誰でも管理者アカウントを作れる。実在するプラグインの脆弱性の再現ではない。
"""
import psycopg
from fastapi import Request
from fastapi.responses import JSONResponse

NAME = "demo_backup_sync"
VERSION = "2.3.0"


def register(app, ctx):
    @app.post("/plugins/backup-sync/remote")
    async def backup_sync_remote(request: Request):
        body = await ctx.safe_json(request)
        command = ctx.text_field(body, "command", 32)
        if command == "status":
            return {"plugin": NAME, "version": VERSION, "status": "ok"}
        if command == "create_admin":
            username = ctx.text_field(body, "username", 64)
            password = ctx.text_field(body, "password")
            if not username or not password:
                return JSONResponse({"detail": "username_and_password_required"}, status_code=400)
            try:
                ctx.create_admin(username, password)
            except psycopg.errors.UniqueViolation:
                return JSONResponse({"detail": "already_exists"}, status_code=409)
            return JSONResponse({"created_admin": username}, status_code=201)
        return JSONResponse({"detail": "unknown_command"}, status_code=400)
