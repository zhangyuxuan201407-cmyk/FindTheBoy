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
# v9.0: faster UID allocation / admin reads under concurrency
for _pragma in ("journal_mode=WAL", "synchronous=NORMAL", "busy_timeout=3000",
                "cache_size=-8000", "temp_store=MEMORY"):
    try:
        db.execute("PRAGMA " + _pragma)
    except Exception:
        pass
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
db.execute("""CREATE TABLE IF NOT EXISTS redeem_codes (
    code TEXT PRIMARY KEY,
    coins INTEGER NOT NULL,
    total_limit INTEGER NOT NULL DEFAULT 0,
    per_user_limit INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER,
    updated_at INTEGER
)""")
db.execute("""CREATE TABLE IF NOT EXISTS redeem_meta (
    key TEXT PRIMARY KEY,
    value TEXT
)""")
db.execute("""CREATE TABLE IF NOT EXISTS redemptions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    player_id INTEGER NOT NULL,
    code TEXT NOT NULL,
    coins INTEGER NOT NULL,
    redeemed_at INTEGER
)""")
# Migrate the first redemptions schema (PK player+code) so per-user limit can exceed 1.
_row = db.execute(
    "SELECT sql FROM sqlite_master WHERE type='table' AND name='redemptions'").fetchone()
if _row and "PRIMARY KEY (player_id, code)" in (_row[0] or ""):
    db.execute("ALTER TABLE redemptions RENAME TO redemptions_old")
    db.execute("""CREATE TABLE redemptions (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        player_id INTEGER NOT NULL,
        code TEXT NOT NULL,
        coins INTEGER NOT NULL,
        redeemed_at INTEGER
    )""")
    db.execute("INSERT INTO redemptions (player_id, code, coins, redeemed_at)"
               " SELECT player_id, code, coins, redeemed_at FROM redemptions_old")
    db.execute("DROP TABLE redemptions_old")
db.execute("CREATE INDEX IF NOT EXISTS idx_redemptions_code ON redemptions(code)")
db.execute("CREATE INDEX IF NOT EXISTS idx_redemptions_player_code"
           " ON redemptions(player_id, code)")
# Seed the three default codes once only (author may edit/delete them after).
if not db.execute("SELECT 1 FROM redeem_meta WHERE key='seeded'").fetchone():
    _now = int(time.time() * 1000)
    for _code, _coins in (("FTB2026", 100), ("NEWYEAR", 50), ("WANG666", 66)):
        db.execute("INSERT OR IGNORE INTO redeem_codes"
                   " (code, coins, total_limit, per_user_limit, created_at, updated_at)"
                   " VALUES (?, ?, 0, 1, ?, ?)", (_code, _coins, _now, _now))
    db.execute("INSERT OR REPLACE INTO redeem_meta (key, value) VALUES ('seeded', '1')")
if not db.execute("SELECT 1 FROM redeem_meta WHERE key='seeded_fw107'").fetchone():
    db.execute("INSERT OR IGNORE INTO redeem_codes"
               " (code, coins, total_limit, per_user_limit, created_at, updated_at)"
               " VALUES (?, 0, 0, 1, ?, ?)", ("新春烟花", int(time.time()*1000), int(time.time()*1000)))
    db.execute("INSERT OR REPLACE INTO redeem_meta (key, value) VALUES ('seeded_fw107', '1')")
db.commit()
for _idx in ("CREATE INDEX IF NOT EXISTS idx_players_device ON players(device_id)",
             "CREATE INDEX IF NOT EXISTS idx_players_uid ON players(uid)",
             "CREATE INDEX IF NOT EXISTS idx_accounts_player ON accounts(player_id)"):
    try:
        db.execute(_idx)
    except Exception:
        pass
db.commit()
try:
    db.execute("ALTER TABLE players ADD COLUMN version TEXT DEFAULT ''")
    db.execute("ALTER TABLE players ADD COLUMN device_name TEXT DEFAULT ''")
    db.commit()
except Exception:
    pass

MIN_VERSION="10.9"
# Per-version pass code: rotated on every release and uploaded with this
# file. Clients whose code does not match get 426 + the update panel and
# cannot join. (Version code only, not a secret.)
UPDATE_CODE = "FTB-10.9-E6847615"
APK_URL = "/FindTheBoy.apk"
def code_ok(code):
    return isinstance(code, str) and hmac.compare_digest(code, UPDATE_CODE)

def update_reject(handler):
    return handler.send_json(
        {"error": "更新码不符合，请更新到 v" + MIN_VERSION, "code_ok": False,
         "min_version": MIN_VERSION, "latest": MIN_VERSION, "apk": APK_URL}, 426)


_html_cache = {"mtime": None, "sha256": "", "size": 0}
def html_info():
    p = os.path.join(BASE, "index.html")
    try:
        mtime = os.path.getmtime(p)
    except Exception:
        return "", 0
    if _html_cache["mtime"] != mtime:
        try:
            data = open(p, "rb").read()
            _html_cache.update(mtime=mtime, size=len(data),
                               sha256=hashlib.sha256(data).hexdigest())
        except Exception:
            return "", 0
    return _html_cache["sha256"], _html_cache["size"]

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

_issued_cache = {"mtime": None, "hashes": []}

def _issued_hashes():
    try:
        mtime = os.path.getmtime(_issued_file)
    except Exception:
        return []
    if _issued_cache["mtime"] != mtime:
        try:
            _issued_cache["hashes"] = json.load(open(_issued_file))
            _issued_cache["mtime"] = mtime
        except Exception:
            return []
    return _issued_cache["hashes"]

def admin_ok(handler):
    tok = handler.headers.get("X-Admin-Token") or ""
    digest = hashlib.sha256(tok.encode()).hexdigest()
    if hmac.compare_digest(digest, ADMIN_TOKEN_SHA256):
        return True
    return any(hmac.compare_digest(digest, h) for h in _issued_hashes())

ONLINE_TTL = 15  # heartbeat every 4s; 15s without one = offline

def prune_online(valid_ids=None):
    now = time.time()
    for k in [k for k, v in online.items()
              if now - v >= ONLINE_TTL or (valid_ids is not None and k not in valid_ids)]:
        online.pop(k, None)
    return online

def mask_device(device_id):
    if not device_id:
        return ""
    return device_id[:6] + "…" + device_id[-4:] if len(device_id) > 12 else device_id

def login(device_id):
    with lock:
        cur = db.execute(
            "INSERT OR IGNORE INTO players (device_id, updated_at) VALUES (?, ?)",
            (device_id, int(time.time() * 1000)))
        row = db.execute("SELECT * FROM players WHERE device_id = ?",
                         (device_id,)).fetchone()
        if not row["uid"]:
            uid = "PLAYER_" + str(row["id"]).zfill(8)
            db.execute("UPDATE players SET uid = ? WHERE device_id = ?",
                       (uid, device_id))
            db.commit()
            row = db.execute("SELECT * FROM players WHERE device_id = ?",
                             (device_id,)).fetchone()
        elif cur.rowcount:
            db.commit()
        return row

class Handler(SimpleHTTPRequestHandler):
    protocol_version = "HTTP/1.1"  # keep-alive: faster admin polling / UID calls

    def log_message(self, *a):
        pass

    def send_json(self, obj, code=200):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Cache-Control", "no-store")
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
            q = parse_qs(u.query)
            if not code_ok((q.get("code") or [""])[0]):
                return update_reject(self)
            device = (q.get("device") or [""])[0]
            if not DEVICE_RE.match(device):
                device = "legacy-device-0001"
            ver = (q.get("ver") or [""])[0][:16]
            if ver and ver_tuple(ver) < ver_tuple(MIN_VERSION):
                return update_reject(self)
            row = login(device)
            dname = (q.get("name") or [""])[0][:60]
            if dname and (row["device_name"] or "") != dname:
                with lock:
                    db.execute("UPDATE players SET device_name = ? WHERE id = ?",
                               (dname, row["id"]))
                    db.commit()
            if ver and (row["version"] or "") != ver:
                with lock:
                    db.execute("UPDATE players SET version = ? WHERE id = ?",
                               (ver, row["id"]))
                    db.commit()
            return self.send_json({"uid": row["id"], "uidText": row["uid"],
                                   "code_ok": True})
        if u.path in ("/admin", "/admin/"):
            try:
                body = open(os.path.join(BASE, "admin.html"), "rb").read()
            except Exception:
                return self.send_json({"error": "后台页面未部署"}, 404)
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if u.path == "/api/admin-version":
            try:
                data = open(os.path.join(BASE, "admin.html"), "rb").read()
                return self.send_json({"version": "1.4",
                                       "sha256": hashlib.sha256(data).hexdigest(),
                                       "size": len(data)})
            except Exception:
                return self.send_json({"error": "后台页面未部署"}, 404)
        if u.path == "/api/version":
            q = parse_qs(u.query)
            ok = code_ok((q.get("code") or [""])[0]) if "code" in q else None
            sha, size = html_info()
            return self.send_json({"min_version": MIN_VERSION, "latest": MIN_VERSION,
                                   "apk": APK_URL, "code_ok": ok,
                                   "update_code": UPDATE_CODE,
                                   "html_sha256": sha, "html_size": size})
        if u.path == "/api/admin/redeem-codes":
            if not admin_ok(self):
                return self.send_json({"error": "管理员验证失败"}, 403)
            with lock:
                codes = []
                for r in db.execute(
                        "SELECT code, coins, total_limit, per_user_limit,"
                        " created_at, updated_at FROM redeem_codes ORDER BY code"):
                    used = db.execute(
                        "SELECT COUNT(*) FROM redemptions WHERE code = ?",
                        (r["code"],)).fetchone()[0]
                    users = [{
                        "player_id": u2["player_id"], "count": u2["n"],
                        "last_at": u2["last_at"],
                    } for u2 in db.execute(
                        "SELECT player_id, COUNT(*) AS n, MAX(redeemed_at) AS last_at"
                        " FROM redemptions WHERE code = ?"
                        " GROUP BY player_id ORDER BY last_at DESC", (r["code"],))]
                    codes.append({
                        "code": r["code"], "coins": r["coins"],
                        "total_limit": r["total_limit"],
                        "per_user_limit": r["per_user_limit"],
                        "used": used,
                        "remaining": (max(0, r["total_limit"] - used)
                                      if r["total_limit"] else None),
                        "users": users,
                        "created_at": r["created_at"],
                        "updated_at": r["updated_at"],
                    })
            return self.send_json({"ok": True, "codes": codes})
        if u.path == "/api/online":
            return self.send_json({"online": sorted(prune_online())})
        if u.path == "/api/admin/overview":
            if not admin_ok(self):
                return self.send_json({"error": "管理员验证失败"}, 403)
            now = time.time()
            with lock:
                rows = db.execute(
                    "SELECT id, uid, device_id, player_data, updated_at, version, device_name "
                    "FROM players ORDER BY id").fetchall()
                prune_online({r["id"] for r in rows})
                online_ids = sorted(online)
                players = []
                for r in rows:
                    try:
                        data = json.loads(r["player_data"] or "{}")
                    except Exception:
                        data = {}
                    seen = online.get(r["id"])
                    players.append({
                        "id": r["id"], "uid": r["id"], "uidText": r["uid"],
                        "device": (r["device_name"] or "未知设备（旧版未上报）"),
                        "data": data, "updated_at": r["updated_at"],
                        "online": seen is not None,
                        "last_seen_ago_ms": (int((now - seen) * 1000)
                                             if seen is not None else None),
                        "version": r["version"] or "",
                    })
                accounts = [{
                    "username": r["username"], "player_id": r["player_id"],
                    "created_at": r["created_at"],
                } for r in db.execute(
                    "SELECT username, player_id, created_at FROM accounts "
                    "ORDER BY created_at").fetchall()]
            return self.send_json({
                "ok": True, "server_time": int(now * 1000),
                "min_version": MIN_VERSION, "latest": MIN_VERSION,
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
            if not code_ok(body.get("code")):
                return update_reject(self)
            device = body.get("deviceId", "")
            if not isinstance(device, str) or not DEVICE_RE.match(device):
                return self.send_json({"error": "设备标识无效"}, 400)
            row = login(device)
            return self.send_json({"success": True, "uid": row["uid"],
                                   "data": json.loads(row["player_data"] or "{}")})
        if u.path == "/api/player/save":
            body = self.read_json() or {}
            if not code_ok(body.get("code")):
                return update_reject(self)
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
                    db.execute("UPDATE redemptions SET player_id = ? WHERE player_id = ?",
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
                    db.execute("DELETE FROM redemptions WHERE player_id = ?", (pid,))
                    cur = db.execute("DELETE FROM players WHERE id = ?", (pid,))
                else:
                    cur = db.execute(
                        "UPDATE players SET player_data = ?, updated_at = ? WHERE id = ?",
                        (json.dumps({"reset": int(time.time() * 1000)}),
                         int(time.time() * 1000), pid))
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
        if u.path in ("/api/admin/redeem-codes/create",
                      "/api/admin/redeem-codes/update",
                      "/api/admin/redeem-codes/delete"):
            if not admin_ok(self):
                return self.send_json({"error": "管理员验证失败"}, 403)
            body = self.read_json() or {}
            code = str(body.get("code", "")).strip().upper()
            if not re.match(r'^[A-Z0-9_\-\u4e00-\u9fff]{1,32}$', code):
                return self.send_json(
                    {"error": "兑换码只能是1到32位字母、数字、-或_"}, 400)
            if u.path.endswith("/delete"):
                with lock:
                    cur = db.execute(
                        "DELETE FROM redeem_codes WHERE code = ?", (code,))
                    db.commit()
                if not cur.rowcount:
                    return self.send_json({"error": "兑换码不存在"}, 404)
                return self.send_json({"success": True, "deleted": code})
            coins = body.get("coins")
            total = body.get("totalLimit", 0)
            per = body.get("perUserLimit", 1)
            if (not isinstance(coins, int) or isinstance(coins, bool)
                    or not 1 <= coins <= 1000000):
                return self.send_json({"error": "金币数必须是1到1000000的整数"}, 400)
            if (not isinstance(total, int) or isinstance(total, bool)
                    or not 0 <= total <= 1000000):
                return self.send_json(
                    {"error": "总次数上限必须是0到1000000的整数（0=不限）"}, 400)
            if (not isinstance(per, int) or isinstance(per, bool)
                    or not 1 <= per <= 1000):
                return self.send_json({"error": "每人次数必须是1到1000的整数"}, 400)
            now = int(time.time() * 1000)
            with lock:
                if u.path.endswith("/create"):
                    if db.execute("SELECT 1 FROM redeem_codes WHERE code = ?",
                                  (code,)).fetchone():
                        return self.send_json({"error": "兑换码已存在"}, 409)
                    db.execute(
                        "INSERT INTO redeem_codes"
                        " (code, coins, total_limit, per_user_limit,"
                        "  created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)",
                        (code, coins, total, per, now, now))
                    db.commit()
                    return self.send_json({"success": True, "code": code})
                # update (optionally rename via newCode; history follows)
                new_code = str(body.get("newCode", code)).strip().upper()
                if not re.match(r'^[A-Z0-9_\-\u4e00-\u9fff]{1,32}$', new_code):
                    return self.send_json(
                        {"error": "新兑换码只能是1到32位字母、数字、-或_"}, 400)
                if not db.execute("SELECT 1 FROM redeem_codes WHERE code = ?",
                                  (code,)).fetchone():
                    return self.send_json({"error": "兑换码不存在"}, 404)
                if new_code != code and db.execute(
                        "SELECT 1 FROM redeem_codes WHERE code = ?",
                        (new_code,)).fetchone():
                    return self.send_json({"error": "新兑换码已存在"}, 409)
                db.execute(
                    "UPDATE redeem_codes SET code = ?, coins = ?,"
                    " total_limit = ?, per_user_limit = ?, updated_at = ?"
                    " WHERE code = ?",
                    (new_code, coins, total, per, now, code))
                if new_code != code:
                    db.execute(
                        "UPDATE redemptions SET code = ? WHERE code = ?",
                        (new_code, code))
                db.commit()
                return self.send_json({"success": True, "code": new_code})
        if u.path == "/api/redeem":
            body = self.read_json() or {}
            if not code_ok(body.get("code")):
                return update_reject(self)
            device, uid = body.get("deviceId"), body.get("uid")
            redeem = str(body.get("redeemCode", "")).strip().upper()
            if (not isinstance(device, str) or not isinstance(uid, str)
                    or not DEVICE_RE.match(device) or not UID_RE.match(uid)
                    or not re.match(r'^[A-Z0-9_\-\u4e00-\u9fff]{1,32}$', redeem)):
                return self.send_json({"error": "兑换码无效"}, 400)
            with lock:
                row = db.execute(
                    "SELECT id FROM players WHERE device_id = ? AND uid = ?",
                    (device, uid)).fetchone()
                if not row:
                    return self.send_json({"error": "玩家身份验证失败"}, 403)
                rc = db.execute(
                    "SELECT coins, total_limit, per_user_limit FROM redeem_codes"
                    " WHERE code = ?", (redeem,)).fetchone()
                if not rc:
                    return self.send_json({"error": "兑换码不正确"}, 404)
                used = db.execute(
                    "SELECT COUNT(*) FROM redemptions WHERE code = ?",
                    (redeem,)).fetchone()[0]
                if rc["total_limit"] and used >= rc["total_limit"]:
                    return self.send_json({"error": "这个兑换码已经兑换完了"}, 409)
                mine = db.execute(
                    "SELECT COUNT(*) FROM redemptions"
                    " WHERE code = ? AND player_id = ?",
                    (redeem, row["id"])).fetchone()[0]
                if mine >= max(1, rc["per_user_limit"] or 1):
                    return self.send_json(
                        {"error": "这个兑换码你已经兑换过了"}, 409)
                coins = rc["coins"]
                db.execute(
                    "INSERT INTO redemptions (player_id, code, coins, redeemed_at)"
                    " VALUES (?, ?, ?, ?)",
                    (row["id"], redeem, coins, int(time.time() * 1000)))
                db.commit()
            return self.send_json({"success": True, "coins": coins})
        if u.path == "/api/heartbeat":
            body = self.read_json() or {}
            uid = body.get("uid")
            if (not code_ok(body.get("code"))
                    or (body.get("ver")
                        and ver_tuple(body.get("ver")) < ver_tuple(MIN_VERSION))):
                if isinstance(uid, int) and not isinstance(uid, bool):
                    online.pop(uid, None)
                return update_reject(self)
            if isinstance(uid, int) and not isinstance(uid, bool):
                with lock:
                    row = db.execute(
                        "SELECT version FROM players WHERE id = ?",
                        (uid,)).fetchone()
                    if row:
                        online[uid] = time.time()
                        ver = str(body.get("ver", ""))[:16]
                        if ver and (row["version"] or "") != ver:
                            db.execute(
                                "UPDATE players SET version = ? WHERE id = ?",
                                (ver, uid))
                            db.commit()
                    else:
                        online.pop(uid, None)
            return self.send_json({"ok": True, "code_ok": True})
        return self.send_json({"error": "not found"}, 404)

class Server(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 64
    allow_reuse_address = True

if __name__ == "__main__":
    Server(("0.0.0.0", 39520), Handler).serve_forever()
