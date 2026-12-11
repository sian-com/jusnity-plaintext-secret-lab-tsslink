#!/usr/bin/env bash
# solution（多層修正済みの構成）で4つの層の修正と正常系を1件ずつ確かめる。
# 各層は別々に検査し、どれか1層の修正を戻すとその層の検査で落ちる。
# 1件でも期待と違えば終了コード 1 で止まる。最後に ALL FIXED VERIFICATION CHECKS PASSED を出す。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-21160}"
BASE_URL="http://127.0.0.1:${PORT}"
SERVICE_ID="jusnity-demo-cms-lab"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

# 検査に使う目印は毎回変える（前回の記録の残りを合格と数えないため）
MARK="$(python3 -c 'import secrets; print(secrets.token_hex(4))')"
export LAB_BASE_URL="$BASE_URL" LAB_MARK="$MARK" LAB_TMP="$TMP_DIR" LAB_PORT_NUM="$PORT"

# 共通の小さな道具（HTTP・psql・アプリのロールでの試行・失敗時の終了）
cat > "$TMP_DIR/labkit.py" <<'PY'
import json, os, subprocess, sys, urllib.error, urllib.request

BASE = os.environ["LAB_BASE_URL"]
MARK = os.environ["LAB_MARK"]
ADMIN_PW = "demo-admin-pass-01"
SEED_PWS = [f"demo-member-pass-0{i}" for i in range(1, 6)]


def fail(msg):
    print(f"FAIL: {msg}", file=sys.stderr)
    sys.exit(1)


def http(method, path, body=None, token=None, headers=None):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(BASE + path, data=data, method=method)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", "Bearer " + token)
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=8) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")
    except Exception as e:
        fail(f"{method} {path} could not be sent: {e}")


def jload(text, label):
    try:
        return json.loads(text)
    except Exception:
        fail(f"{label}: response is not JSON: {text[:200]}")


def compose(*args, stdin=None):
    try:
        return subprocess.run(["docker", "compose", *args], input=stdin, capture_output=True, text=True, timeout=120)
    except Exception as e:
        fail(f"docker compose {' '.join(args[:3])} could not run: {e}")


def db_query(sql):
    p = compose("exec", "-T", "db", "psql", "-U", "postgres", "-d", "demo_cms", "-t", "-A", "-v", "ON_ERROR_STOP=1", "-c", sql)
    if p.returncode != 0:
        fail(f"psql failed (rc={p.returncode}): {p.stderr.strip()[:300]}")
    return p.stdout.strip()


def db_json(sql):
    # psql の json_agg は複数行になることがあるので、出力全体を読む
    return jload(db_query(sql), "psql json")


def app_python(code, label):
    """api コンテナでコードを動かし、最後の RESULT_JSON 行を返す（実行できなければ不合格）。"""
    p = compose("exec", "-T", "api", "python3", "-c", code)
    lines = [l for l in p.stdout.splitlines() if l.startswith("RESULT_JSON ")]
    if p.returncode != 0 or not lines:
        fail(f"{label}: could not run in api container (rc={p.returncode}): {p.stderr.strip()[-300:]}")
    return json.loads(lines[-1][len("RESULT_JSON "):])


def admin_token():
    st, body = http("POST", "/admin/login", {"username": "lab_admin", "password": ADMIN_PW})
    if st != 200:
        fail(f"legitimate admin login expected 200, got {st}")
    tok = jload(body, "admin login").get("token")
    if not isinstance(tok, str) or len(tok) < 20:
        fail("admin login returned no token")
    return tok
PY

run_py() { python3 - "$@"; }

echo "=== [0] Waiting for ${SERVICE_ID} (hardened-solution) on ${BASE_URL}/ready ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if printf '%s' "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-demo-cms-lab" and d.get("variant")=="hardened-solution" and d.get("members_seeded")==5 else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: ${SERVICE_ID} (hardened-solution) did not become ready on ${BASE_URL} (another service on the port, or not started)" >&2
  exit 1
fi

echo "=== [1] Layer 1 (credential storage): salted adaptive hashes only, nothing shown in admin, login still works ==="
run_py <<'PY'
import base64, hashlib, os, sys
sys.path.insert(0, os.environ["LAB_TMP"])
from labkit import *

tok = admin_token()
pw = f"lab-pw-{MARK}-{MARK[::-1]}"
uid_a, uid_b = f"LABT-{MARK}-A", f"LABT-{MARK}-B"

# 正常系：会員の追加（同じパスワードで2人）と重複の拒否
for uid, name in ((uid_a, "検証 一号"), (uid_b, "検証 二号")):
    st, body = http("POST", "/admin/api/members", {
        "user_id": uid, "display_name": name, "company_name": "検証用株式会社（東京都サンプル区）",
        "email": f"{uid.lower()}@example.invalid", "phone": "090-0000-0099", "password": pw}, token=tok)
    if st != 201 or pw in body:
        fail(f"member creation {uid} expected 201 without echoing the password, got {st} {body[:120]}")
st, _ = http("POST", "/admin/api/members", {"user_id": uid_a, "password": "other-pass"}, token=tok)
if st != 409:
    fail(f"duplicate member creation expected 409, got {st}")
st, _ = http("POST", "/admin/api/members", {"user_id": f"LABT-{MARK}-X", "password": "x"})
if st != 401:
    fail(f"member creation without admin token expected 401, got {st}")

# 正常系と拒否：ログイン
cases = [((uid_a, pw), 200), ((uid_b, pw), 200), ((uid_a, pw + "x"), 401), ((uid_a, ""), 401),
         (("SUP-9999", "demo-member-pass-01"), 401), (("SUP-0001", "demo-member-pass-02"), 401)]
cases += [((f"SUP-000{i}", f"demo-member-pass-0{i}"), 200) for i in range(1, 6)]
for (uid, p), want in cases:
    st, _ = http("POST", "/support/login", {"user_id": uid, "password": p})
    if st != want:
        fail(f"/support/login {uid} expected {want}, got {st}")
st, _ = http("POST", "/support/login", None)
if st != 401:
    fail(f"/support/login without body expected 401, got {st}")

# 管理画面：パスワードもハッシュも返さない（正常系として会員一覧は返る）
st, body = http("GET", "/admin/api/members", token=tok)
if st != 200:
    fail(f"/admin/api/members expected 200, got {st}")
members = jload(body, "members").get("members", [])
ids = {m.get("user_id") for m in members}
if not {f"SUP-000{i}" for i in range(1, 6)} | {uid_a, uid_b} <= ids:
    fail(f"member list is missing expected ids: {sorted(ids)[:10]}")
for m in members:
    if set(m.keys()) != {"user_id", "display_name", "company_name", "email", "phone"}:
        fail(f"member list item has unexpected keys {sorted(m.keys())}")
for marker in SEED_PWS + [pw, "$2a$", "$2b$", "password"]:
    if marker in body:
        fail(f"member list leaks {marker!r}")

# DB：平文・可逆な形・ソルトなしのハッシュが残っていない（pg_dump のデータ全体を見る）
p = compose("exec", "-T", "db", "pg_dump", "-U", "postgres", "--data-only", "demo_cms")
if p.returncode != 0 or "COPY public.support_members" not in p.stdout:
    fail(f"pg_dump failed: rc={p.returncode} {p.stderr.strip()[:200]}")
dump = p.stdout
forbidden = []
for secret in SEED_PWS + [ADMIN_PW, pw]:
    forbidden += [secret, secret.encode().hex(), base64.b64encode(secret.encode()).decode().rstrip("=")]
    forbidden += [getattr(hashlib, h)(secret.encode()).hexdigest() for h in ("md5", "sha1", "sha256", "sha512")]
for marker in forbidden:
    if marker in dump:
        fail(f"DB dump contains plaintext/reversible/unsalted form of a password ({marker[:12]}...)")
cols = db_query("SELECT string_agg(column_name, ',' ORDER BY column_name) FROM information_schema.columns WHERE table_name = 'support_members'")
if "password" in cols.split(","):
    fail(f"support_members still has a plaintext password column: {cols}")
row = db_query(
    "SELECT count(*) FILTER (WHERE password_hash LIKE '$2_$1_$%' AND password_hash = crypt('" + pw + "', password_hash)), "
    "count(DISTINCT password_hash) FROM support_members WHERE user_id IN ('" + uid_a + "', '" + uid_b + "')")
if row != "2|2":
    fail(f"expected 2 distinct bcrypt hashes (cost >= 10) that verify the password, got {row!r}")
print("PASS [1]: bcrypt salted hashes only (same password -> 2 distinct hashes), no plaintext/base64/hex/unsalted digests in DB dump, "
      f"admin list shows no secrets, {len(cases) + 1} login cases and 4 creation cases behave as expected.")
PY

echo "=== [2] Layer 2 (component): advised version refused, remote endpoint requires admin, inventory clean ==="
run_py <<'PY'
import json, os, subprocess, sys
sys.path.insert(0, os.environ["LAB_TMP"])
from labkit import *

tok = admin_token()
st, body = http("GET", "/admin/api/components", token=tok)
comps = jload(body, "components").get("components") if st == 200 else None
if comps != [{"name": "demo_backup_sync", "version": "2.4.0", "advisories": []}]:
    fail(f"component inventory expected demo_backup_sync 2.4.0 with no advisories, got {st} {comps}")

# 認証のない遠隔管理は形を変えても拒否され、管理者が増えない
variants = [
    ("no_auth", {}, ""),
    ("bogus_bearer", {"Authorization": "Bearer not-a-real-token"}, ""),
    ("basic_scheme", {"Authorization": "Basic bGFiX2FkbWluOng="}, ""),
    ("forwarded_local", {"X-Forwarded-For": "127.0.0.1", "X-Real-IP": "127.0.0.1"}, ""),
    ("token_in_query", {}, "?token=" + tok),
]
for name, headers, query in variants:
    rogue = f"lab_rogue_{name}_{MARK}"
    st, body = http("POST", "/plugins/backup-sync/remote" + query,
                    {"command": "create_admin", "username": rogue, "password": f"rogue-{MARK}"}, headers=headers)
    if st != 401 or jload(body, name) != {"detail": "authentication_required"}:
        fail(f"remote create_admin ({name}) expected 401 authentication_required, got {st} {body[:120]}")
    if db_query(f"SELECT count(*) FROM admin_users WHERE username = '{rogue}'") != "0":
        fail(f"remote create_admin ({name}) created an admin row")
    st, _ = http("POST", "/admin/login", {"username": rogue, "password": f"rogue-{MARK}"})
    if st != 401:
        fail(f"rogue admin ({name}) login expected 401, got {st}")
st, _ = http("POST", "/plugins/backup-sync/remote", {"command": "status"})
if st != 401:
    fail(f"unauthenticated remote status expected 401, got {st}")

# 正常系：管理者のトークンがあれば遠隔管理は動く
st, body = http("POST", "/plugins/backup-sync/remote", {"command": "status"}, token=tok)
if st != 200 or jload(body, "status").get("version") != "2.4.0":
    fail(f"admin remote status expected 200 with version 2.4.0, got {st} {body[:120]}")
legit = f"lab_remote_ok_{MARK}"
st, _ = http("POST", "/plugins/backup-sync/remote", {"command": "create_admin", "username": legit, "password": f"legit-{MARK}"}, token=tok)
if st != 201:
    fail(f"admin remote create_admin expected 201, got {st}")
st, _ = http("POST", "/admin/login", {"username": legit, "password": f"legit-{MARK}"})
if st != 200:
    fail(f"admin created through authenticated remote call should log in, got {st}")

# 起動時の照合（fail closed）：対象版は拒否し、修正版は通す
guard = app_python(r'''
import json, main
out = {}
for spec in ("demo_backup_sync@2.3.0", "demo_backup_sync@2.2.9", "demo_backup_sync@2.4.0", "demo_backup_sync@2.10.0"):
    try:
        main.enforce_component_policy([spec])
        out[spec] = "allowed"
    except RuntimeError:
        out[spec] = "refused"
print("RESULT_JSON " + json.dumps(out))
''', "component guard")
want = {"demo_backup_sync@2.3.0": "refused", "demo_backup_sync@2.2.9": "refused",
        "demo_backup_sync@2.4.0": "allowed", "demo_backup_sync@2.10.0": "allowed"}
if guard != want:
    fail(f"startup component guard expected {want}, got {guard}")

# 教材用に足した関連対策：API 仕様書を出さない・root で動かさない・公開ポートは gateway の 127.0.0.1 だけ
for path in ("/openapi.json", "/docs", "/redoc"):
    st, _ = http("GET", path)
    if st != 404:
        fail(f"{path} expected 404, got {st}")
uid = app_python(r'''
import json
st = open("/proc/1/status").read()
print("RESULT_JSON " + json.dumps({"uid": [l.split()[1] for l in st.splitlines() if l.startswith("Uid:")][0]}))
''', "pid1 uid")
if uid.get("uid") in (None, "0"):
    fail(f"api PID 1 runs as root: {uid}")
port = os.environ["LAB_PORT_NUM"]
for svc in ("api", "db", "gateway"):
    cid = compose("ps", "-q", svc).stdout.strip()
    if not cid:
        fail(f"container for {svc} not found")
    insp = subprocess.run(["docker", "inspect", "-f", "{{json .NetworkSettings.Ports}}", cid],
                          capture_output=True, text=True, timeout=30)
    if insp.returncode != 0 or not insp.stdout.strip():
        fail(f"docker inspect for {svc} failed (rc={insp.returncode}): {insp.stderr.strip()[:200]}")
    ports = jload(insp.stdout, f"docker inspect {svc}")
    if not isinstance(ports, dict):
        fail(f"docker inspect for {svc} returned unexpected ports payload: {ports!r}")
    published = {k: v for k, v in ports.items() if v}
    if svc != "gateway" and published:
        fail(f"{svc} publishes host ports: {published}")
    if svc == "gateway":
        b = published.get("8080/tcp") or []
        if set(published) != {"8080/tcp"} or len(b) != 1 or b[0].get("HostIp") != "127.0.0.1" or b[0].get("HostPort") != port:
            fail(f"gateway binding is not strictly 127.0.0.1:{port}: {published}")
print("PASS [2]: inventory shows 2.4.0 without advisories, 6 unauthenticated remote variants -> 401 with no admin created, "
      "admin-authenticated remote works, advised versions refused at startup, docs off, non-root, 127.0.0.1-only port.")
PY

echo "=== [3] Layer 3 (audit trail): exact security events for this run, no passwords, app role cannot alter logs ==="
run_py <<'PY'
import json, os, sys
sys.path.insert(0, os.environ["LAB_TMP"])
from labkit import *

start = int(db_query("SELECT coalesce(max(event_id), 0) FROM security_events"))
secrets_used = [ADMIN_PW, f"wrong-{MARK}", f"ops-pass-{MARK}", f"member-pass-{MARK}", f"remote-pass-{MARK}", f"remote2-pass-{MARK}"]
tok = admin_token()
st, _ = http("POST", "/admin/login", {"username": f"lab_nobody_{MARK}", "password": f"wrong-{MARK}"})
if st != 401:
    fail(f"failed admin login expected 401, got {st}")
st, _ = http("POST", "/admin/api/admins", {"username": f"lab_ops_{MARK}", "password": f"ops-pass-{MARK}"}, token=tok)
if st != 201:
    fail(f"admin creation expected 201, got {st}")
st, _ = http("POST", "/admin/api/members", {"user_id": f"LABT-{MARK}-C", "display_name": "検証 三号", "company_name": "検証用株式会社",
                                            "email": f"labt-{MARK}-c@example.invalid", "phone": "090-0000-0098",
                                            "password": f"member-pass-{MARK}"}, token=tok)
if st != 201:
    fail(f"member creation expected 201, got {st}")
st, _ = http("POST", "/plugins/backup-sync/remote", {"command": "create_admin", "username": f"lab_remote_{MARK}", "password": f"remote-pass-{MARK}"})
if st != 401:
    fail(f"unauthenticated remote call expected 401, got {st}")
st, _ = http("POST", "/plugins/backup-sync/remote", {"command": "create_admin", "username": f"lab_remote2_{MARK}", "password": f"remote2-pass-{MARK}"}, token=tok)
if st != 201:
    fail(f"authenticated remote create_admin expected 201, got {st}")

rows = db_json(f"SELECT coalesce(json_agg(e ORDER BY e.event_id), '[]'::json) FROM security_events e WHERE e.event_id > {start}")
actual = [(r["event_type"], r["actor"], r["target"], r["outcome"]) for r in rows]
expected = [
    ("admin_login_success", "lab_admin", "admin_console", "allowed"),
    ("admin_login_failed", f"lab_nobody_{MARK}", "admin_console", "denied"),
    ("admin_created", "lab_admin", f"lab_ops_{MARK}", "allowed"),
    ("member_created", "lab_admin", f"LABT-{MARK}-C", "allowed"),
    ("plugin_remote_denied", "anonymous", f"create_admin:lab_remote_{MARK}", "denied"),
    ("admin_created", "lab_admin", f"lab_remote2_{MARK}", "allowed"),
]
if actual != expected:
    fail(f"security_events mismatch\nexpected: {expected}\nactual:   {actual}")
if any(not r.get("source_ip") for r in rows):
    fail("security_events rows are missing source_ip")
raw = json.dumps(rows, ensure_ascii=False) + db_query(
    f"SELECT coalesce(json_agg(n)::text, '[]') FROM security_notifications n WHERE n.event_id > {start}")
for s in secrets_used:
    if s in raw:
        fail(f"a password leaked into security_events/security_notifications ({s[:6]}...)")

probe = app_python(r'''
import json, os, psycopg
out = {}
with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    out["is_super"] = conn.execute("SELECT usesuper FROM pg_user WHERE usename = current_user").fetchone()[0]
    tests = [
        ("insert_event", "INSERT INTO security_events (event_type, actor, target, outcome) VALUES ('probe', 'probe', 'probe', 'probe') RETURNING event_id"),
        ("update_events", "UPDATE security_events SET outcome = 'allowed'"),
        ("delete_events", "DELETE FROM security_events"),
        ("truncate_events", "TRUNCATE security_events"),
        ("read_event_details", "SELECT actor FROM security_events LIMIT 1"),
        ("update_notifications", "UPDATE security_notifications SET recipient = 'vendor'"),
        ("delete_notifications", "DELETE FROM security_notifications"),
        ("truncate_notifications", "TRUNCATE security_notifications"),
        ("delete_admins", "DELETE FROM admin_users"),
        ("update_admins", "UPDATE admin_users SET password_hash = 'x'"),
        ("delete_members", "DELETE FROM support_members"),
    ]
    for name, q in tests:
        try:
            conn.execute("BEGIN")
            conn.execute(q)
            conn.execute("ROLLBACK")
            out[name] = "ok"
        except psycopg.Error as e:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass
            out[name] = e.sqlstate
print("RESULT_JSON " + json.dumps(out))
''', "app role privilege probe")
want = {"is_super": False, "insert_event": "ok"}
want.update({k: "42501" for k in ("update_events", "delete_events", "truncate_events", "read_event_details", "update_notifications",
                                  "delete_notifications", "truncate_notifications", "delete_admins", "update_admins", "delete_members")})
if probe != want:
    fail(f"app role privileges mismatch\nexpected: {want}\nactual:   {probe}")
print(f"PASS [3]: {len(actual)} events matched 1-to-1 (login ok/failed, 2 admin creations, member creation, denied remote call), "
      "no passwords recorded, app role is non-superuser and gets 42501 on 10 log/evidence tampering operations.")
PY

echo "=== [4] Layer 4 (alert routing): every security event is notified to both vendor and owner ==="
run_py <<'PY'
import os, sys
sys.path.insert(0, os.environ["LAB_TMP"])
from labkit import *

start = int(db_query("SELECT coalesce(max(event_id), 0) FROM security_events"))
tok = admin_token()
st, _ = http("POST", "/admin/login", {"username": f"lab_alert_{MARK}", "password": f"wrong-alert-{MARK}"})
if st != 401:
    fail(f"failed admin login expected 401, got {st}")
st, _ = http("POST", "/admin/api/admins", {"username": f"lab_alert_admin_{MARK}", "password": f"alert-pass-{MARK}"}, token=tok)
if st != 201:
    fail(f"admin creation expected 201, got {st}")
st, _ = http("POST", "/plugins/backup-sync/remote", {"command": "create_admin", "username": f"lab_alert_rogue_{MARK}", "password": "x"})
if st != 401:
    fail(f"unauthenticated remote call expected 401, got {st}")

events = db_json(f"SELECT coalesce(json_agg(json_build_object('id', event_id, 'type', event_type) ORDER BY event_id), '[]'::json) FROM security_events WHERE event_id > {start}")
types = [e["type"] for e in events]
if types != ["admin_login_success", "admin_login_failed", "admin_created", "plugin_remote_denied"]:
    fail(f"unexpected events for alert test: {types}")
notes = db_json(f"SELECT coalesce(json_agg(json_build_object('event_id', event_id, 'recipient', recipient) ORDER BY notification_id), '[]'::json) "
                f"FROM security_notifications WHERE event_id > {start}")
for e in events:
    recips = sorted(n["recipient"] for n in notes if n["event_id"] == e["id"])
    if recips != ["owner", "vendor"]:
        fail(f"event {e['id']} ({e['type']}) expected notifications to ['owner', 'vendor'] exactly once each, got {recips}")
if len(notes) != 2 * len(events):
    fail(f"expected {2 * len(events)} notifications, got {len(notes)}")

routing = app_python(r'''
import json, main
print("RESULT_JSON " + json.dumps({k: sorted(main.effective_recipients(v)) for k, v in
      {"vendor_only": ["vendor"], "empty": [], "extra": ["vendor", "soc"]}.items()}))
''', "recipient policy")
want = {"vendor_only": ["owner", "vendor"], "empty": ["owner", "vendor"], "extra": ["owner", "soc", "vendor"]}
if routing != want:
    fail(f"recipient policy expected {want}, got {routing}")
print(f"PASS [4]: {len(events)} events -> {len(notes)} notifications (vendor and owner each once); "
      "the owner is kept even if the setting drops it.")
PY

echo "ALL FIXED VERIFICATION CHECKS PASSED"
