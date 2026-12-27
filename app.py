import os, re, sqlite3, ipaddress
from datetime import datetime, timezone
from functools import wraps
from urllib.parse import urlparse
from flask import Flask, request, jsonify, session, send_file, make_response
from werkzeug.security import generate_password_hash, check_password_hash
from flask_cors import CORS
from io import StringIO
import csv

ROOT = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(ROOT, "cyber_shield.db")
app = Flask(__name__, static_folder="frontend", static_url_path="")
app.secret_key = os.environ.get("SECRET_KEY", "change-this-secret-before-deployment")
app.config.update(
    SESSION_COOKIE_SAMESITE="None",
    SESSION_COOKIE_SECURE=True
)

CORS(
    app,
    resources={r"/api/*": {"origins": "https://madhesh78.github.io"}},
    supports_credentials=True
)

SUSPICIOUS_TERMS = {
    "verify account": 18, "update payment": 16, "password expired": 18,
    "urgent action": 15, "suspended": 12, "login immediately": 16,
    "claim prize": 20, "lottery": 15, "gift card": 12, "bank details": 18,
    " otp": 12, "one time password": 18, "click here": 8, "free money": 18,
    "limited time": 7, "confirm identity": 16, "account locked": 18,
    "wire transfer": 15, "crypto giveaway": 18
}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly"}

def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    with db() as con:
        con.execute("""CREATE TABLE IF NOT EXISTS users(
            id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'user', created_at TEXT NOT NULL)""")
        con.execute("""CREATE TABLE IF NOT EXISTS scans(
            id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL,
            scan_type TEXT NOT NULL, input_text TEXT NOT NULL,
            verdict TEXT NOT NULL, risk_score INTEGER NOT NULL,
            details TEXT NOT NULL, created_at TEXT NOT NULL,
            FOREIGN KEY(user_id) REFERENCES users(id))""")

def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")

def classify(score):
    score = max(0, min(100, int(score)))
    if score >= 60: return "HIGH RISK"
    if score >= 30: return "SUSPICIOUS"
    return "LOW RISK"

def inspect_url(raw):
    raw = raw.strip()
    candidate = raw if "://" in raw else "http://" + raw
    parsed = urlparse(candidate)
    host = (parsed.hostname or "").lower()
    reasons, score = [], 0
    if not host:
        return {"verdict":"INVALID", "risk_score":100, "details":["The input is not a valid URL."]}
    if len(raw) > 100:
        score += 10; reasons.append("Unusually long URL")
    if "@" in parsed.netloc:
        score += 25; reasons.append("Contains @ in the address")
    if host.startswith("xn--") or ".xn--" in host:
        score += 20; reasons.append("Internationalized/punycode domain")
    try:
        ipaddress.ip_address(host)
        score += 25; reasons.append("Uses an IP address instead of a domain")
    except ValueError:
        pass
    if not parsed.scheme == "https":
        score += 8; reasons.append("Does not use HTTPS")
    if host in SHORTENERS:
        score += 25; reasons.append("Uses a URL-shortening service")
    if len(host.split(".")) > 4:
        score += 10; reasons.append("Many subdomains")
    if host.count("-") >= 2:
        score += 8; reasons.append("Multiple hyphens in domain")
    suspicious_words = ("login", "verify", "secure", "account", "update", "wallet", "bank", "bonus", "free", "gift")
    found = [w for w in suspicious_words if w in raw.lower()]
    if found:
        score += min(24, 6 * len(found))
        reasons.append("Contains sensitive-action terms: " + ", ".join(found))
    if parsed.port and parsed.port not in (80, 443):
        score += 8; reasons.append("Uses an unusual port")
    if not reasons:
        reasons.append("No obvious URL risk indicators found by the local heuristic scanner")
    verdict = classify(score)
    return {"verdict":verdict, "risk_score":min(score,100), "details":reasons,
            "host":host, "scheme":parsed.scheme}

def inspect_text(raw, scan_type):
    text = raw.strip()
    if not text:
        return {"verdict":"INVALID", "risk_score":100, "details":["Please enter content to scan."]}
    low = text.lower()
    score, reasons = 0, []
    for term, points in SUSPICIOUS_TERMS.items():
        if term in low:
            score += points
            reasons.append("Suspicious phrase detected: " + term.strip())
    urls = re.findall(r'https?://[^\s<>"\']+|www\.[^\s<>"\']+', text, flags=re.I)
    for u in urls[:5]:
        result = inspect_url(u)
        if result["risk_score"] >= 30:
            score += min(25, result["risk_score"] // 3)
            reasons.append("Contains a URL with risk indicators: " + u[:90])
    if re.search(r'\b\d{4,8}\b', text) and any(k in low for k in ("otp", "password", "bank", "account")):
        score += 12; reasons.append("Requests or references a sensitive verification code")
    if text.count("!") >= 4:
        score += 5; reasons.append("Excessive urgent punctuation")
    category_rules = {
        "Fake giveaway / prize": ["free iphone", "you won", "winner", "claim your prize", "lucky draw", "giveaway"],
        "Gaming reward scam": ["free diamonds", "free uc", "free skins", "free robux", "game currency"],
        "Account / OTP trick": ["share otp", "send otp", "verification code", "password", "account locked"],
        "Impersonation warning": ["i am your friend", "new number", "send me money", "pretending to be"],
        "Bullying / threat language": ["i will expose", "send your photo", "i will hurt you", "everyone will see"],
        "Suspicious stranger contact": ["keep this secret", "don't tell your parents", "meet me alone", "send your address"]
    }
    matched_categories = []
    for category, phrases in category_rules.items():
        if any(phrase in low for phrase in phrases):
            matched_categories.append(category)
    if matched_categories:
        reasons.extend(["Possible pattern: " + category for category in matched_categories])
        score += min(20, 8 * len(matched_categories))
    if not reasons:
        reasons.append("No common scam phrases or risky links detected by the local heuristic scanner")
    advice = []
    if any("OTP" in x or "Account" in x for x in matched_categories) or "password" in low or "otp" in low:
        advice.append("Never share your password or OTP with anyone, even if they claim to be support.")
    if any("giveaway" in x.lower() or "Gaming" in x for x in matched_categories):
        advice.append("Check rewards only through the game's or brand's official app/site. Do not pay to unlock a prize.")
    if any("Bullying" in x or "stranger" in x.lower() for x in matched_categories):
        advice.append("Stop replying, save evidence safely, block/report the account, and tell a trusted adult.")
    if not advice:
        advice.append("If you are unsure, pause before clicking or replying and ask a trusted adult to help verify it.")
    return {"verdict":classify(score), "risk_score":min(score,100), "details":reasons,
            "urls_found":len(urls), "scan_type":scan_type,
            "possible_categories":matched_categories, "safety_advice":advice}

def save_scan(user_id, scan_type, text, result):
    # Privacy-first: do not store pasted email/SMS/social messages.
    # For URLs, keep only the hostname, not query strings or paths.
    if scan_type == "url":
        parsed = urlparse(text if "://" in text else "http://" + text)
        stored_input = parsed.hostname or "[URL not retained]"
    else:
        stored_input = "[Private content not stored]"
    with db() as con:
        cur = con.execute("""INSERT INTO scans
            (user_id,scan_type,input_text,verdict,risk_score,details,created_at)
            VALUES(?,?,?,?,?,?,?)""",
            (user_id, scan_type, stored_input, result["verdict"], result["risk_score"],
             " | ".join(result["details"]), now()))
        return cur.lastrowid

def current_user():
    if not session.get("user_id"): return None
    with db() as con:
        row = con.execute("SELECT id,name,email,role FROM users WHERE id=?", (session["user_id"],)).fetchone()
    return dict(row) if row else None

def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not current_user(): return jsonify({"error":"Please log in first."}), 401
        return fn(*args, **kwargs)
    return wrapper

@app.get("/")
def home(): return app.send_static_file("index.html")

@app.get("/api/health")
def health(): return jsonify({"status":"ok","application":"Cyber Shield AI","mode":"local heuristic detection"})

@app.post("/api/register")
def register():
    data = request.get_json(silent=True) or {}
    name, email, password = (data.get("name") or "").strip(), (data.get("email") or "").strip().lower(), data.get("password") or ""
    if not name or not email or len(password) < 8:
        return jsonify({"error":"Enter your name, a valid email, and a password with at least 8 characters."}), 400
    try:
        with db() as con:
            cur = con.execute("INSERT INTO users(name,email,password_hash,role,created_at) VALUES(?,?,?,?,?)",
                (name,email,generate_password_hash(password),"user",now()))
            session["user_id"] = cur.lastrowid
    except sqlite3.IntegrityError:
        return jsonify({"error":"An account with this email already exists."}), 409
    return jsonify({"user":current_user()})

@app.post("/api/login")
def login():
    data = request.get_json(silent=True) or {}
    email, password = (data.get("email") or "").strip().lower(), data.get("password") or ""
    with db() as con:
        row = con.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
    if not row or not check_password_hash(row["password_hash"], password):
        return jsonify({"error":"Incorrect email or password."}), 401
    session["user_id"] = row["id"]
    return jsonify({"user":current_user()})

@app.post("/api/logout")
def logout():
    session.clear()
    return jsonify({"ok":True})

@app.get("/api/me")
def me():
    user = current_user()
    return jsonify({"user":user}), (200 if user else 401)

@app.post("/api/scan")
@login_required
def scan():
    data = request.get_json(silent=True) or {}
    scan_type = data.get("type","").lower()
    text = (data.get("input") or "").strip()
    if scan_type not in ("url","email","message"):
        return jsonify({"error":"Scan type must be url, email, or message."}), 400
    if not text or len(text) > 4000:
        return jsonify({"error":"Enter content up to 4,000 characters."}), 400
    result = inspect_url(text) if scan_type == "url" else inspect_text(text, scan_type)
    result["scan_id"] = save_scan(session["user_id"], scan_type, text, result)
    result["created_at"] = now()
    result["disclaimer"] = "Heuristic screening only; not a guarantee that content is safe or malicious."
    return jsonify(result)

@app.get("/api/dashboard")
@login_required
def dashboard():
    uid = session["user_id"]
    with db() as con:
        total = con.execute("SELECT COUNT(*) n FROM scans WHERE user_id=?", (uid,)).fetchone()["n"]
        high = con.execute("SELECT COUNT(*) n FROM scans WHERE user_id=? AND verdict='HIGH RISK'", (uid,)).fetchone()["n"]
        suspicious = con.execute("SELECT COUNT(*) n FROM scans WHERE user_id=? AND verdict='SUSPICIOUS'", (uid,)).fetchone()["n"]
        low = con.execute("SELECT COUNT(*) n FROM scans WHERE user_id=? AND verdict='LOW RISK'", (uid,)).fetchone()["n"]
        recent = con.execute("SELECT id,scan_type,verdict,risk_score,created_at,input_text FROM scans WHERE user_id=? ORDER BY id DESC LIMIT 8", (uid,)).fetchall()
    return jsonify({"total":total,"high_risk":high,"suspicious":suspicious,"low_risk":low,"recent":[dict(r) for r in recent]})

@app.get("/api/history")
@login_required
def history():
    with db() as con:
        rows = con.execute("SELECT id,scan_type,input_text,verdict,risk_score,details,created_at FROM scans WHERE user_id=? ORDER BY id DESC LIMIT 200", (session["user_id"],)).fetchall()
    return jsonify({"scans":[dict(r) for r in rows]})

@app.get("/api/export.csv")
@login_required
def export_csv():
    with db() as con:
        rows = con.execute("SELECT id,scan_type,input_text,verdict,risk_score,details,created_at FROM scans WHERE user_id=? ORDER BY id DESC", (session["user_id"],)).fetchall()
    output = StringIO()
    writer = csv.writer(output)
    writer.writerow(["ID","Type","Input","Verdict","Risk score","Details","Created at"])
    for row in rows: writer.writerow(list(row))
    response = make_response("\ufeff" + output.getvalue())
    response.headers["Content-Type"] = "text/csv; charset=utf-8"
    response.headers["Content-Disposition"] = "attachment; filename=cyber-shield-scan-report.csv"
    return response

@app.get("/api/admin/summary")
@login_required
def admin_summary():
    user = current_user()
    if user["role"] != "admin": return jsonify({"error":"Admin access required."}), 403
    with db() as con:
        users = con.execute("SELECT COUNT(*) n FROM users").fetchone()["n"]
        scans = con.execute("SELECT COUNT(*) n FROM scans").fetchone()["n"]
        threats = con.execute("SELECT COUNT(*) n FROM scans WHERE verdict='HIGH RISK'").fetchone()["n"]
    return jsonify({"users":users,"scans":scans,"high_risk":threats})

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)

