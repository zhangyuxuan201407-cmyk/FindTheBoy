import base64, hashlib, hmac, json, os, re, secrets, sqlite3, threading, time
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

BASE = os.path.dirname(os.path.abspath(__file__))
os.chdir(BASE)
lock = threading.RLock()
online = {}
auth_hits = {}
_secret_file = os.path.join(BASE, ".jwt_secret")
if os.path.exists(_secret_file):
    JWT_SECRET = open(_secret_file).read().strip()
else:
    JWT_SECRET = secrets.token_hex(32)
    open(_secret_file, "w").write(JWT_SECRET)
    os.chmod(_secret_file, 0o600)

def make_jwt(uid, username):
    def b64(o):
        return base64.urlsafe_b64encode(json.dumps(o).encode()).rstrip(b"=").decode()
    head, payload = b64({"alg": "HS256", "typ": "JWT"}), b64(
        {"userId": uid, "username": username, "exp": int(time.time()) + 7 * 86400})
    sig = base64.urlsafe_b64encode(hmac.new(
        JWT_SECRET.encode(), f"{head}.{payload}".encode(), hashlib.sha256).digest()).rstrip(b"=").decode()
    return f"{head}.{payload}.{sig}"

def rate_limited(ip):
    now = time.time()
    hits = [t for t in auth_hits.get(ip, []) if now - t < 900]
    hits.append(now)
    auth_hits[ip] = hits
    return len(hits) > 10

db = sqlite3.connect(os.path.join(BASE, "players.db"), check_same_thread=False)
db.row_factory = sqlite3.Row
db.execute("""CREATE TABLE IF NOT EXISTS players (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id TEXT UNIQUE NOT NULL,
    uid TEXT UNIQUE,
    player_data TEXT DEFAULT '{}',
    updated_at INTEGER
)""")
db.execute("""CREATE TABLE IF NOT EXISTS accounts (
    username TEXT PRIMARY KEY,
    salt TEXT NOT NULL,
    pass_hash TEXT NOT NULL,
    player_id INTEGER NOT NULL,
    created_at INTEGER
)""")
db.commit()
try:
    db.execute("ALTER TABLE players ADD COLUMN version TEXT DEFAULT ''")
    db.commit()
except Exception:
    pass

MIN_VERSION = "8.9"
APK_URL = "/FindTheBoy.apk"
def ver_tuple(v):
    try:
        return tuple(int(x) for x in str(v).split("."))
    except Exception:
        return (0,)
DEVICE_RE = re.compile(r'^[a-zA-Z0-9_-]{16,128}$')
UID_RE = re.compile(r'^PLAYER_[0-9]{8}$')
# SHA-256 of the admin token; the token itself is kept out of this file.
ADMIN_TOKEN_SHA256 = "ab7151154c68f9356b06b5b8e4429334d3f2dc5eeac8887610616023e927abaa"

_issued_file = os.path.join(BASE, ".admin_issued_hashes.json")
_pair_file = os.path.join(BASE, ".admin_pair.json")

def _issued_hashes():
    try:
        return json.load(open(_issued_file))
    except Exception:
        return []

def admin_ok(handler):
    tok = handler.headers.get("X-Admin-Token") or ""
    digest = hashlib.sha256(tok.encode()).hexdigest()
    if hmac.compare_digest(digest, ADMIN_TOKEN_SHA256):
        return True
    return any(hmac.compare_digest(digest, h) for h in _issued_hashes())

def mask_device(device_id):
    if not device_id:
        return ""
    return device_id[:6] + "…" + device_id[-4:] if len(device_id) > 12 else device_id

def login(device_id):
    with lock:
        db.execute("INSERT OR IGNORE INTO players (device_id, updated_at) VALUES (?, ?)",
                   (device_id, int(time.time() * 1000)))
        row = db.execute("SELECT * FROM players WHERE device_id = ?", (device_id,)).fetchone()
        if not row["uid"]:
            uid = "PLAYER_" + str(row["id"]).zfill(8)
            db.execute("UPDATE players SET uid = ? WHERE device_id = ?", (uid, device_id))
            row = db.execute("SELECT * FROM players WHERE device_id = ?", (device_id,)).fetchone()
        db.commit()
        return row

class Handler(SimpleHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send_json(self, obj, code=200):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def read_json(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n > 1024 * 1024:
            return None
        try:
            return json.loads(self.rfile.read(n) or b"{}")
        except Exception:
            return None

    def do_GET(self):
        u = urlparse(self.path)
        if u.path == "/api/uid":
            device = (parse_qs(u.query).get("device") or [""])[0]
            if not DEVICE_RE.match(device):
                device = "legacy-device-0001"
            row = login(device)
            ver = (parse_qs(u.query).get("ver") or [""])[0][:16]
            if ver and ver_tuple(ver) < ver_tuple(MIN_VERSION):
                return self.send_json({"error": "版本太旧，请更新到 v" + MIN_VERSION, "min_version": MIN_VERSION, "apk": APK_URL}, 426)
            if ver:
                with lock:
                    db.execute("UPDATE players SET version = ? WHERE id = ?", (ver, row["id"]))
                    db.commit()
            return self.send_json({"uid": row["id"], "uidText": row["uid"]})
        if u.path in ("/admin", "/admin/"):
            try:
                body = open(os.path.join(BASE, "admin.html"), "rb").read()
            except Exception:
                return self.send_json({"error": "后台页面未部署"}, 404)
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if u.path == "/api/version":
            return self.send_json({"min_version": MIN_VERSION, "latest": MIN_VERSION, "apk": APK_URL})
        if u.path == "/api/online":
            now = time.time()
            with lock:
                valid = {r[0] for r in db.execute("SELECT id FROM players")}
            for k in [k for k, v in online.items() if now - v >= 20 or k not in valid]:
                online.pop(k, None)
            return self.send_json({"online": sorted(online)})
        if u.path == "/api/admin/overview":
            if not admin_ok(self):
                return self.send_json({"error": "管理员验证失败"}, 403)
            now = time.time()
            with lock:
                valid = {r[0] for r in db.execute("SELECT id FROM players")}
            for k in [k for k, v in online.items() if now - v >= 20 or k not in valid]:
                online.pop(k, None)
            online_ids = sorted(online)
            with lock:
                players = []
                for r in db.execute("SELECT * FROM players ORDER BY id").fetchall():
                    try:
                        data = json.loads(r["player_data"] or "{}")
                    except Exception:
                        data = {}
                    players.append({
                        "id": r["id"], "uid": r["id"], "uidText": r["uid"],
                        "device": mask_device(r["device_id"]),
                        "data": data, "updated_at": r["updated_at"],
                        "online": r["id"] in online_ids,
                        "version": r["version"] or "",
                    })
                accounts = [{
                    "username": r["username"], "player_id": r["player_id"],
                    "created_at": r["created_at"],
                } for r in db.execute("SELECT * FROM accounts ORDER BY created_at").fetchall()]
            return self.send_json({
                "ok": True, "server_time": int(now * 1000),
                "online": online_ids, "players": players, "accounts": accounts,
                "counts": {"players": len(players), "online": len(online_ids),
                           "accounts": len(accounts)},
            })
        return super().do_GET()

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, X-Admin-Token")
        self.end_headers()

    def do_POST(self):
        u = urlparse(self.path)
        if u.path == "/api/player/login":
            body = self.read_json() or {}
            device = body.get("deviceId", "")
            if not isinstance(device, str) or not DEVICE_RE.match(device):
                return self.send_json({"error": "设备标识无效"}, 400)
            row = login(device)
            return self.send_json({"success": True, "uid": row["uid"],
                                   "data": json.loads(row["player_data"] or "{}")})
        if u.path == "/api/player/save":
            body = self.read_json() or {}
            device, uid, data = body.get("deviceId"), body.get("uid"), body.get("data")
            if (not isinstance(device, str) or not isinstance(uid, str)
                    or not DEVICE_RE.match(device) or not UID_RE.match(uid)
                    or not isinstance(data, dict)):
                return self.send_json({"error": "数据无效"}, 400)
            with lock:
                cur = db.execute(
                    "UPDATE players SET player_data = ?, updated_at = ? WHERE device_id = ? AND uid = ?",
                    (json.dumps(data), int(time.time() * 1000), device, uid))
                db.commit()
            if not cur.rowcount:
                return self.send_json({"error": "玩家身份验证失败"}, 403)
            return self.send_json({"success": True, "saved": True})
        if u.path in ("/api/account/register", "/api/account/login"):
            if rate_limited(self.client_address[0]):
                return self.send_json({"error": "尝试太频繁，请15分钟后再试"}, 429)
            body = self.read_json() or {}
            username = str(body.get("username", "")).strip()
            password = str(body.get("password", ""))
            if not re.match(r'^[A-Za-z0-9_]{3,20}$', username):
                return self.send_json({"error": "用户名必须为3至20位字母、数字或下划线"}, 400)
            if u.path == "/api/account/register" and len(password) != 8:
                return self.send_json({"error": "密码必须为8位"}, 400)
            if u.path == "/api/account/register":
                salt = secrets.token_hex(16)
                pass_hash = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), 200000).hex()
                with lock:
                    if db.execute("SELECT 1 FROM accounts WHERE username=?", (username,)).fetchone():
                        return self.send_json({"error": "账号已存在，请直接登录"}, 409)
                    row = login("acct-" + username + "-0000000000")
                    db.execute("INSERT INTO accounts VALUES (?,?,?,?,?)",
                               (username, salt, pass_hash, row["id"], int(time.time()*1000)))
                    db.commit()
                return self.send_json({"success": True, "message": "注册成功", "username": username,
                                       "uid": row["id"], "uidText": row["uid"],
                                       "token": make_jwt(row["id"], username),
                                       "data": json.loads(row["player_data"] or "{}")})
            with lock:
                acct = db.execute("SELECT * FROM accounts WHERE username=?", (username,)).fetchone()
            if not acct:
                return self.send_json({"error": "账号不存在，请先注册"}, 404)
            calc = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(acct["salt"]), 200000).hex()
            if not hmac.compare_digest(calc, acct["pass_hash"]):
                calc = hashlib.sha256((acct["salt"] + password).encode()).hexdigest()
            if not hmac.compare_digest(calc, acct["pass_hash"]):
                return self.send_json({"error": "密码不正确"}, 403)
            row = login("acct-" + username + "-0000000000")
            return self.send_json({"success": True, "message": "登录成功", "username": username,
                                   "uid": row["id"], "uidText": row["uid"],
                                   "token": make_jwt(row["id"], username),
                                   "user": {"id": row["id"], "username": username},
                                   "data": json.loads(row["player_data"] or "{}")})
        if u.path in ("/api/admin/player/delete", "/api/admin/player/reset",
                      "/api/admin/player/setid"):
            if not admin_ok(self):
                return self.send_json({"error": "管理员验证失败"}, 403)
            body = self.read_json() or {}
            pid = body.get("id")
            if not isinstance(pid, int) or isinstance(pid, bool):
                return self.send_json({"error": "玩家 id 无效"}, 400)
            if u.path.endswith("/setid"):
                new_id = body.get("newId")
                if (not isinstance(new_id, int) or isinstance(new_id, bool)
                        or not 1 <= new_id <= 99999999):
                    return self.send_json({"error": "新 ID 必须是 1 到 99999999 的整数"}, 400)
                with lock:
                    if not db.execute("SELECT 1 FROM players WHERE id = ?", (pid,)).fetchone():
                        return self.send_json({"error": "玩家不存在"}, 404)
                    if new_id != pid and db.execute(
                            "SELECT 1 FROM players WHERE id = ?", (new_id,)).fetchone():
                        return self.send_json({"error": f"ID {new_id} 已被其他玩家占用"}, 409)
                    new_uid = "PLAYER_" + str(new_id).zfill(8)
                    db.execute("UPDATE players SET id = ?, uid = ? WHERE id = ?",
                               (new_id, new_uid, pid))
                    db.execute("UPDATE accounts SET player_id = ? WHERE player_id = ?",
                               (new_id, pid))
                    # Keep AUTOINCREMENT ahead of any custom ID so new
                    # players never collide with it.
                    db.execute(
                        "UPDATE sqlite_sequence SET seq = MAX(seq, ?) WHERE name = 'players'",
                        (new_id,))
                    db.commit()
                if pid in online:
                    online[new_id] = online.pop(pid)
                return self.send_json({"success": True, "id": new_id, "uidText": new_uid})
            with lock:
                if u.path.endswith("/delete"):
                    db.execute("DELETE FROM accounts WHERE player_id = ?", (pid,))
                    cur = db.execute("DELETE FROM players WHERE id = ?", (pid,))
                else:
                    cur = db.execute(
                        "UPDATE players SET player_data = '{}', updated_at = ? WHERE id = ?",
                        (int(time.time() * 1000), pid))
                db.commit()
            online.pop(pid, None)
            if not cur.rowcount:
                return self.send_json({"error": "玩家不存在"}, 404)
            return self.send_json({"success": True})
        if u.path == "/api/admin/pair-code":
            if not admin_ok(self):
                return self.send_json({"error": "管理员验证失败"}, 403)
            code = str(secrets.randbelow(1000000)).zfill(6)
            with lock:
                with open(_pair_file, "w") as f:
                    json.dump({"hash": hashlib.sha256(code.encode()).hexdigest(),
                               "exp": int(time.time()) + 300, "attempts": 0}, f)
                os.chmod(_pair_file, 0o600)
            return self.send_json({"success": True, "code": code, "expires_in": 300})
        if u.path == "/api/admin/pair":
            body = self.read_json() or {}
            code = str(body.get("code", "")).strip()
            with lock:
                try:
                    pair = json.load(open(_pair_file))
                except Exception:
                    pair = None
                if (not pair or pair.get("exp", 0) < time.time()
                        or pair.get("attempts", 0) >= 5):
                    return self.send_json({"error": "配对码已过期，请在后台重新生成"}, 403)
                if not hmac.compare_digest(
                        hashlib.sha256(code.encode()).hexdigest(), pair["hash"]):
                    pair["attempts"] = pair.get("attempts", 0) + 1
                    with open(_pair_file, "w") as f:
                        json.dump(pair, f)
                    return self.send_json({"error": "配对码不正确"}, 403)
                os.remove(_pair_file)
                token = secrets.token_urlsafe(32)
                hashes = _issued_hashes()
                hashes.append(hashlib.sha256(token.encode()).hexdigest())
                with open(_issued_file, "w") as f:
                    json.dump(hashes, f)
                os.chmod(_issued_file, 0o600)
            return self.send_json({"success": True, "token": token})
        if u.path == "/api/heartbeat":
            body = self.read_json() or {}
            uid = body.get("uid")
            if body.get("ver") and ver_tuple(body.get("ver")) < ver_tuple(MIN_VERSION):
                if isinstance(uid, int):
                    online.pop(uid, None)
                return self.send_json({"error": "版本太旧，请更新", "min_version": MIN_VERSION, "apk": APK_URL}, 426)
            if isinstance(uid, int) and not isinstance(uid, bool):
                with lock:
                    exists = db.execute(
                        "SELECT 1 FROM players WHERE id = ?", (uid,)).fetchone()
                    if exists:
                        online[uid] = time.time()
                        ver = str(body.get("ver", ""))[:16]
                        if ver:
                            db.execute("UPDATE players SET version = ? WHERE id = ?", (ver, uid))
                            db.commit()
                    else:
                        online.pop(uid, None)
            return self.send_json({"ok": True})
        return self.send_json({"error": "not found"}, 404)

if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 39520), Handler).serve_forever()
