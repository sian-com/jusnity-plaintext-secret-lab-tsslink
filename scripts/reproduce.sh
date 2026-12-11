#!/usr/bin/env bash
# main（脆弱性のある構成）で4つの欠陥が成立することを確かめる。
# 1件でも期待と違えば終了コード 1 で止まる。最後に ALL VULNERABILITY REPRODUCTION CHECKS PASSED を出す。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-21160}"
BASE_URL="http://127.0.0.1:${PORT}"
SERVICE_ID="jusnity-demo-cms-lab"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

# 検査に使う目印は毎回変える（前回の記録の残りを合格と数えないため）
MARK="$(python3 -c 'import secrets; print(secrets.token_hex(4))')"
export LAB_BASE_URL="$BASE_URL" LAB_MARK="$MARK" LAB_TMP="$TMP_DIR"

# 共通の小さな道具（HTTP・psql・失敗時の終了）
cat > "$TMP_DIR/labkit.py" <<'PY'
import json, os, subprocess, sys, urllib.error, urllib.request

BASE = os.environ["LAB_BASE_URL"]
MARK = os.environ["LAB_MARK"]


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


def admin_token():
    st, body = http("POST", "/admin/login", {"username": "lab_admin", "password": "demo-admin-pass-01"})
    if st != 200:
        fail(f"legitimate admin login expected 200, got {st}")
    tok = jload(body, "admin login").get("token")
    if not isinstance(tok, str) or len(tok) < 20:
        fail("admin login returned no token")
    return tok
PY

run_py() { python3 - "$@"; }

echo "=== [0] Waiting for ${SERVICE_ID} on ${BASE_URL}/ready ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if printf '%s' "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-demo-cms-lab" and d.get("members_seeded")==5 else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: ${SERVICE_ID} did not become ready on ${BASE_URL} (another service on the port, or not started)" >&2
  exit 1
fi

echo "=== [1] Credential storage: plaintext passwords in DB and in the admin screen ==="
run_py <<'PY'
import os, sys
sys.path.insert(0, os.environ["LAB_TMP"])
from labkit import *

tok = admin_token()
st, body = http("GET", "/admin/api/members", token=tok)
if st != 200:
    fail(f"/admin/api/members expected 200, got {st}")
members = {m.get("user_id"): m for m in jload(body, "members").get("members", [])}
for i in range(1, 6):
    uid, pw = f"SUP-000{i}", f"demo-member-pass-0{i}"
    if members.get(uid, {}).get("password") != pw:
        fail(f"expected admin screen to show plaintext password of {uid}")
stored = db_query("SELECT password FROM support_members WHERE user_id = 'SUP-0001'")
if stored != "demo-member-pass-01":
    fail(f"expected plaintext password in DB for SUP-0001, got {stored[:20]!r}")
st, _ = http("POST", "/support/login", {"user_id": "SUP-0001", "password": "demo-member-pass-01"})
if st != 200:
    fail(f"member login with the shown password expected 200, got {st}")
print("REPRODUCED [1]: admin screen returns 5 plaintext member passwords; DB column holds them as-is; they work for member login.")
PY

echo "=== [2] Vulnerable component: unauthenticated remote endpoint of demo_backup_sync 2.3.0 creates an admin ==="
run_py <<'PY'
import os, sys
sys.path.insert(0, os.environ["LAB_TMP"])
from labkit import *

rogue, rogue_pw = f"lab_rogue_{MARK}", f"rogue-pass-{MARK}"
st, body = http("POST", "/plugins/backup-sync/remote", {"command": "create_admin", "username": rogue, "password": rogue_pw})
if st != 201:
    fail(f"unauthenticated remote create_admin expected 201 on main, got {st} {body[:200]}")
if db_query(f"SELECT count(*) FROM admin_users WHERE username = '{rogue}'") != "1":
    fail("rogue admin row not found in admin_users")
st, _ = http("POST", "/admin/login", {"username": rogue, "password": rogue_pw})
if st != 200:
    fail(f"rogue admin login expected 200, got {st}")
st, body = http("GET", "/admin/api/components", token=admin_token())
comps = jload(body, "components").get("components", [])
hit = [c for c in comps if c.get("name") == "demo_backup_sync" and c.get("version") == "2.3.0" and "DEMO-ADV-2026-0001" in c.get("advisories", [])]
if st != 200 or not hit:
    fail(f"expected component report to flag demo_backup_sync 2.3.0 with DEMO-ADV-2026-0001, got {st} {comps}")
open(os.path.join(os.environ["LAB_TMP"], "rogue.txt"), "w").write(rogue)
print(f"REPRODUCED [2]: anonymous request created admin '{rogue}' and logged in; inventory still lists the advised version 2.3.0.")
PY

echo "=== [3] Audit trail: admin creation is not recorded, and the app role can erase security_events ==="
run_py <<'PY'
import json, os, sys
sys.path.insert(0, os.environ["LAB_TMP"])
from labkit import *

rogue = open(os.path.join(os.environ["LAB_TMP"], "rogue.txt")).read().strip()
ops = f"lab_ops_{MARK}"
st, body = http("POST", "/admin/api/admins", {"username": ops, "password": f"ops-pass-{MARK}"}, token=admin_token())
if st != 201:
    fail(f"legitimate admin creation expected 201, got {st}")
st, _ = http("POST", "/admin/login", {"username": f"lab_nobody_{MARK}", "password": "wrong-pass"})
if st != 401:
    fail(f"failed admin login expected 401, got {st}")
# 記録されるのは管理者ログインの成功だけ（[2] で不正な管理者がログインした記録は残る）。
# 管理者の追加（プラグイン経由・管理画面経由）とログイン失敗を示すイベントは1件も無い
for who in (rogue, ops, f"lab_nobody_{MARK}"):
    n = db_query(f"SELECT count(*) FROM security_events e WHERE row_to_json(e)::text LIKE '%{who}%' AND e.event_type <> 'admin_login_success'")
    if n != "0":
        fail(f"expected no event other than admin_login_success mentioning {who} on main, got {n}")
n = db_query(f"SELECT count(*) FROM security_events e WHERE row_to_json(e)::text LIKE '%lab_nobody_{MARK}%'")
if n != "0":
    fail(f"expected the failed login of lab_nobody_{MARK} to leave no event on main, got {n}")

probe = r'''
import json, os, psycopg
out = {}
with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    out["is_super"] = conn.execute("SELECT usesuper FROM pg_user WHERE usename = current_user").fetchone()[0]
    for name, q in [("delete_events", "DELETE FROM security_events"), ("truncate_notifications", "TRUNCATE security_notifications")]:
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
print("PROBE_JSON " + json.dumps(out))
'''
p = compose("exec", "-T", "api", "python3", "-c", probe)
lines = [l for l in p.stdout.splitlines() if l.startswith("PROBE_JSON ")]
if p.returncode != 0 or not lines:
    fail(f"app-role probe did not run: rc={p.returncode} {p.stderr.strip()[:300]}")
res = json.loads(lines[-1][len("PROBE_JSON "):])
if res.get("delete_events") != "ok" or res.get("truncate_notifications") != "ok":
    fail(f"expected the app role to be able to erase logs on main (rolled back), got {res}")
print(f"REPRODUCED [3]: rogue/legit admin creation and failed login left 0 events (only logins are logged); app role can DELETE/TRUNCATE the logs ({res}).")
PY

echo "=== [4] Alert routing: security notifications reach only the vendor, not the owner ==="
run_py <<'PY'
import os, sys
sys.path.insert(0, os.environ["LAB_TMP"])
from labkit import *

admin_token()
eid = db_query("SELECT max(event_id) FROM security_events WHERE event_type = 'admin_login_success' AND actor = 'lab_admin'")
if not eid.isdigit():
    fail(f"admin_login_success event not found: {eid!r}")
recips = db_query(f"SELECT coalesce(string_agg(DISTINCT recipient, ',' ORDER BY recipient), '') FROM security_notifications WHERE event_id = {eid}")
if recips != "vendor":
    fail(f"expected notifications to reach only 'vendor' on main, got {recips!r}")
print(f"REPRODUCED [4]: event {eid} (admin login) was notified to [{recips}] only; the owner is not informed.")
PY

echo "ALL VULNERABILITY REPRODUCTION CHECKS PASSED"
