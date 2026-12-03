import os
import re
from datetime import timedelta, datetime, timezone
from zoneinfo import ZoneInfo
from flask import Flask, request, jsonify, send_from_directory, make_response
from flask_cors import CORS
from flask_jwt_extended import JWTManager, jwt_required, create_access_token, get_jwt_identity
from werkzeug.security import generate_password_hash, check_password_hash
from dotenv import load_dotenv
from pathlib import Path
from io import BytesIO
import sqlite3
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.enums import TA_LEFT
from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer
from xml.sax.saxutils import escape

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")

# Local demo mode controls safe demo features.
DEMO_MODE = os.getenv("DEMO_MODE", "true").lower() == "true"

app = Flask(__name__)
app.config["JWT_SECRET_KEY"] = os.getenv("JWT_SECRET_KEY", "CHANGE_THIS_SECRET")
app.config["JWT_ACCESS_TOKEN_EXPIRES"] = timedelta(hours=1)

CORS(app)
JWTManager(app)

# Serve the frontend from the API origin for local development. This avoids
# cross-origin fetch failures when the app is opened from a separate server.
FRONTEND_DIR = BASE_DIR / "frontend"

@app.get("/")
def frontend_index():
    return send_from_directory(FRONTEND_DIR, "index.html")

@app.get("/<path:filename>")
def frontend_file(filename):
    return send_from_directory(FRONTEND_DIR, filename)

DB_PATH = Path(os.getenv("DATABASE_PATH", str(BASE_DIR / "backend" / "cybershield.db")))
DB_PATH.parent.mkdir(parents=True, exist_ok=True)

def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    with db() as conn:
        conn.execute("""CREATE TABLE IF NOT EXISTS users (
            email TEXT PRIMARY KEY, password TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'ANALYST',
            full_name TEXT NOT NULL, display_role TEXT NOT NULL, is_active INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL, last_login TEXT)""")
        conn.execute("""CREATE TABLE IF NOT EXISTS activity_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT NOT NULL,
            email TEXT NOT NULL, action TEXT NOT NULL, details TEXT)""")
        conn.execute("""CREATE TABLE IF NOT EXISTS security_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT NOT NULL, email TEXT NOT NULL,
            event_type TEXT NOT NULL, title TEXT NOT NULL, category TEXT NOT NULL,
            severity TEXT NOT NULL, score INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'Completed', details TEXT)""")
        # Seed the initial administrator only when the database has no users.
        if conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
            admin_email = os.getenv("DEMO_ADMIN_EMAIL", "admin@example.com").lower()
            conn.execute("INSERT INTO users(email,password,role,full_name,display_role,created_at) VALUES(?,?,?,?,?,?)",
                (admin_email, generate_password_hash(os.getenv("DEMO_ADMIN_PASSWORD", "adminpassword")),
                 "ADMIN", "CyberShield Administrator", "Administrator", datetime.now(timezone.utc).isoformat()))

def get_user(email):
    with db() as conn:
        row = conn.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
        return dict(row) if row else None

def record_activity(email, action, details=""):
    timestamp = datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    with db() as conn:
        conn.execute("INSERT INTO activity_logs(timestamp,email,action,details) VALUES(?,?,?,?)", (timestamp,email,action,details))
        conn.execute("DELETE FROM activity_logs WHERE id NOT IN (SELECT id FROM activity_logs ORDER BY id DESC LIMIT 1000)")

def get_activities(limit=100):
    with db() as conn:
        return [dict(r) for r in conn.execute("SELECT timestamp,email,action,details FROM activity_logs ORDER BY id DESC LIMIT ?", (limit,)).fetchall()]

def record_security_event(email, event_type, title, category, severity, score, details="", status="Completed"):
    timestamp = datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    with db() as conn:
        conn.execute("INSERT INTO security_events(timestamp,email,event_type,title,category,severity,score,status,details) VALUES(?,?,?,?,?,?,?,?,?)",
                     (timestamp,email,event_type,title[:180],category,severity,int(score),status,details[:500]))
        conn.execute("DELETE FROM security_events WHERE id NOT IN (SELECT id FROM security_events ORDER BY id DESC LIMIT 1000)")

def recent_security_events(email, event_type=None, limit=20):
    with db() as conn:
        if event_type and event_type != "all":
            rows = conn.execute("SELECT * FROM security_events WHERE email=? AND event_type=? ORDER BY id DESC LIMIT ?", (email,event_type,limit)).fetchall()
        else:
            rows = conn.execute("SELECT * FROM security_events WHERE email=? ORDER BY id DESC LIMIT ?", (email,limit)).fetchall()
    return [dict(r) for r in rows]

init_db()


@app.get("/api/health")
def health():
    return jsonify(status="online")

@app.post("/api/auth/signup")
def signup():
    data = request.get_json(silent=True) or {}
    full_name = data.get("full_name", "").strip()
    email = data.get("email", "").strip().lower()
    password = data.get("password", "")
    display_role = (data.get("display_role") or data.get("role") or "Analyst").strip()

    if not re.fullmatch(r"[A-Za-z0-9. ]{1,80}", full_name) or not re.search(r"[A-Za-z]", full_name):
        return jsonify(message="Name may contain only letters, numbers, spaces, and dots."), 400
    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9]*@[A-Za-z]+(?:\.[A-Za-z]+)?", email):
        return jsonify(message="Enter an email with a letter at the start, such as exampleemail@gmail.com or abhijjjith@gmail. Numeric-only addresses are not allowed."), 400
    if not display_role or len(display_role) > 60 or not re.fullmatch(r"[A-Za-z0-9 ._-]+", display_role):
        return jsonify(message="Role must be 1–60 characters and use letters, numbers, spaces, dots, underscores, or hyphens."), 400
    if not (len(password) >= 8 and re.search(r"[A-Z]", password) and re.search(r"[a-z]", password) and re.search(r"\d", password) and re.search(r"[^A-Za-z0-9]", password)):
        return jsonify(message="Password must be at least 8 characters and include one uppercase letter, one lowercase letter, one number, and one symbol."), 400

    # User-entered role is a display label only; permissions remain ANALYST.
    role = "ANALYST"

    if get_user(email):
        return jsonify(message="An account with this email already exists"), 409

    with db() as conn:
        conn.execute("INSERT INTO users(email,password,role,full_name,display_role,created_at) VALUES(?,?,?,?,?,?)",
            (email, generate_password_hash(password), role, full_name, display_role, datetime.now(timezone.utc).isoformat()))

    record_activity(email, "ACCOUNT_CREATED", "New analyst account created")
    return jsonify(success=True, message="Account created. You can now sign in."), 201

@app.post("/api/auth/login")
def login():
    data = request.get_json(silent=True) or {}
    email = data.get("email", "").strip().lower()
    password = data.get("password", "")

    user = get_user(email)
    if not user or not user["is_active"] or not check_password_hash(user["password"], password):
        return jsonify(message="Invalid credentials or inactive account"), 401

    with db() as conn:
        conn.execute("UPDATE users SET last_login=? WHERE email=?", (datetime.now(timezone.utc).isoformat(), email))
    record_activity(email, "LOGIN", "Successful password login")
    return jsonify(
        success=True,
        access_token=create_access_token(identity=email),
        user={
            "email": user["email"],
            "full_name": user["full_name"],
            "role": user["role"],
            "display_role": user.get("display_role", user["role"].title())
        }
    )

@app.get("/api/admin/overview")
@jwt_required()
def admin_overview():
    email = get_jwt_identity()
    user = get_user(email)
    if not user or user.get("role") != "ADMIN" or not user.get("is_active", 1):
        return jsonify(message="Admin access required"), 403
    with db() as conn:
        rows = conn.execute("SELECT email,full_name,role,display_role,is_active,created_at,last_login FROM users ORDER BY created_at DESC").fetchall()
    users = []
    for u in rows:
        last = next((a for a in get_activities(100) if a["email"] == u["email"]), None)
        users.append({**dict(u), "last_activity": last["timestamp"] if last else None})
    record_activity(email, "ADMIN_VIEW", "Viewed user and analyst activity")
    return jsonify(users=users, activities=get_activities(50))

@app.patch("/api/admin/users/<path:target_email>/role")
@jwt_required()
def admin_change_role(target_email):
    actor = get_user(get_jwt_identity())
    if not actor or actor["role"] != "ADMIN" or not actor["is_active"]:
        return jsonify(message="Admin access required"), 403
    data = request.get_json(silent=True) or {}
    role = str(data.get("role", "")).upper()
    if role not in {"ADMIN", "ANALYST"}:
        return jsonify(message="Role must be ADMIN or ANALYST"), 400
    target_email = target_email.lower()
    target = get_user(target_email)
    if not target:
        return jsonify(message="User not found"), 404
    if target_email == actor["email"] and role != "ADMIN":
        return jsonify(message="You cannot remove your own administrator role"), 400
    with db() as conn:
        conn.execute("UPDATE users SET role=? WHERE email=?", (role, target_email))
    record_activity(actor["email"], "ROLE_CHANGED", f"Changed {target_email} role to {role}")
    return jsonify(success=True, message="User role updated", role=role)

@app.patch("/api/admin/users/<path:target_email>/status")
@jwt_required()
def admin_change_status(target_email):
    actor = get_user(get_jwt_identity())
    if not actor or actor["role"] != "ADMIN" or not actor["is_active"]:
        return jsonify(message="Admin access required"), 403
    data = request.get_json(silent=True) or {}
    active = data.get("active")
    if not isinstance(active, bool):
        return jsonify(message="active must be true or false"), 400
    target_email = target_email.lower()
    if target_email == actor["email"] and not active:
        return jsonify(message="You cannot deactivate your own account"), 400
    with db() as conn:
        cur = conn.execute("UPDATE users SET is_active=? WHERE email=?", (1 if active else 0, target_email))
        if cur.rowcount == 0:
            return jsonify(message="User not found"), 404
    record_activity(actor["email"], "ACCOUNT_ACTIVATED" if active else "ACCOUNT_DEACTIVATED", target_email)
    return jsonify(success=True, message="Account status updated")

@app.get("/api/auth/me")
@jwt_required()
def auth_me():
    user = get_user(get_jwt_identity())
    if not user or not user["is_active"]:
        return jsonify(message="Account unavailable"), 401
    return jsonify(user={"email":user["email"],"full_name":user["full_name"],"role":user["role"],"display_role":user["display_role"]})

@app.get("/api/profile")
@jwt_required()
def get_profile():
    email = get_jwt_identity()
    user = get_user(email)
    if not user:
        return jsonify(message="Account not found"), 404
    return jsonify(full_name=user["full_name"], email=user["email"], display_role=user.get("display_role", user["role"].title()), access_role=user["role"])

@app.patch("/api/profile")
@jwt_required()
def update_profile():
    old_email = get_jwt_identity()
    user = get_user(old_email)
    if not user:
        return jsonify(message="Account not found"), 404
    data = request.get_json(silent=True) or {}
    full_name = str(data.get("full_name", user["full_name"])).strip()
    email = str(data.get("email", user["email"])).strip().lower()
    display_role = str(data.get("display_role", user.get("display_role", user["role"].title()))).strip()
    if not re.fullmatch(r"[A-Za-z0-9. ]{1,80}", full_name) or not re.search(r"[A-Za-z]", full_name):
        return jsonify(message="Name may contain only letters, numbers, spaces, and dots."), 400
    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9]*@[A-Za-z]+(?:\.[A-Za-z]+)?", email):
        return jsonify(message="Enter an email with a letter at the start, such as exampleemail@gmail.com or abhijjjith@gmail. Numeric-only addresses are not allowed."), 400
    if email != old_email and get_user(email):
        return jsonify(message="That email address is already in use."), 409
    if not display_role or len(display_role) > 60 or not re.fullmatch(r"[A-Za-z0-9 ._-]+", display_role):
        return jsonify(message="Role must be 1–60 characters and use letters, numbers, spaces, dots, underscores, or hyphens."), 400
    with db() as conn:
        conn.execute("UPDATE users SET full_name=?,email=?,display_role=? WHERE email=?", (full_name,email,display_role,old_email))
    token = create_access_token(identity=email) if email != old_email else None
    record_activity(email, "PROFILE_UPDATED", "Profile details updated")
    return jsonify(success=True, message="Profile updated successfully.", full_name=full_name, email=email, display_role=display_role, access_token=token)

@app.get("/api/admin/logs.pdf")
@jwt_required()
def download_admin_logs_pdf():
    email = get_jwt_identity()
    user = get_user(email)
    if not user or user.get("role") != "ADMIN" or not user.get("is_active", 1):
        return jsonify(message="Admin access required"), 403

    buffer = BytesIO()
    ist = ZoneInfo("Asia/Kolkata")
    generated_ist = datetime.now(timezone.utc).astimezone(ist).strftime("%d %b %Y, %I:%M:%S %p IST")

    def format_timestamp_ist(value):
        try:
            parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                parsed = parsed.replace(tzinfo=timezone.utc)
            return parsed.astimezone(ist).strftime("%d %b %Y, %I:%M:%S %p IST")
        except (TypeError, ValueError):
            return str(value or "")

    # Landscape layout gives the log columns room to wrap into a readable table.
    doc = SimpleDocTemplate(
        buffer, pagesize=landscape(A4),
        rightMargin=28, leftMargin=28, topMargin=30, bottomMargin=30,
        title="CyberShield Activity Log"
    )
    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "CyberShieldTitle", parent=styles["Title"], fontName="Helvetica-Bold",
        fontSize=16, leading=20, textColor=colors.HexColor("#183153"),
        alignment=TA_LEFT, spaceAfter=6
    )
    meta_style = ParagraphStyle(
        "CyberShieldMeta", parent=styles["Normal"], fontName="Helvetica",
        fontSize=8, leading=11, textColor=colors.HexColor("#475569"), spaceAfter=12
    )
    cell_style = ParagraphStyle(
        "LogCell", parent=styles["Normal"], fontName="Helvetica",
        fontSize=7, leading=9, textColor=colors.HexColor("#183153"),
        wordWrap="CJK"
    )
    header_style = ParagraphStyle(
        "LogHeader", parent=cell_style, fontName="Helvetica-Bold",
        textColor=colors.white
    )

    story = [
        Paragraph("CyberShield - Activity Log", title_style),
        Paragraph("Generated: " + escape(generated_ist), meta_style),
        Spacer(1, 4)
    ]
    headers = ["Timestamp (IST)", "Email", "Action", "Details"]
    data = [[Paragraph(escape(h), header_style) for h in headers]]
    for activity in get_activities(1000):
        values = [
            format_timestamp_ist(activity.get("timestamp", "")),
            activity.get("email", ""),
            activity.get("action", ""),
            activity.get("details", "")
        ]
        data.append([
            Paragraph(escape(str(value or "")).replace("\n", "<br/>"), cell_style)
            for value in values
        ])

    available_width = landscape(A4)[0] - doc.leftMargin - doc.rightMargin
    col_widths = [available_width * 0.24, available_width * 0.22, available_width * 0.16, available_width * 0.38]
    table = Table(data, colWidths=col_widths, repeatRows=1, hAlign="LEFT")
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#183153")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("BACKGROUND", (0, 1), (-1, -1), colors.HexColor("#FFFCF6")),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.HexColor("#FFFCF6"), colors.HexColor("#F7F5EF")]),
        ("GRID", (0, 0), (-1, -1), 0.45, colors.HexColor("#E5DED0")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("TOPPADDING", (0, 0), (-1, -1), 5),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
    ]))
    story.append(table)
    doc.build(story)

    response = make_response(buffer.getvalue())
    response.headers["Content-Type"] = "application/pdf"
    response.headers["Content-Disposition"] = 'attachment; filename="CyberShield_Activity_Log.pdf"'
    return response

@app.get("/api/recent-activity")
@jwt_required()
def recent_activity():
    event_type = request.args.get("type", "all")
    try:
        limit = max(1, min(100, int(request.args.get("limit", 20))))
    except ValueError:
        limit = 20
    return jsonify(events=recent_security_events(get_jwt_identity(), event_type, limit))

@app.get("/api/dashboard/summary")
@jwt_required()
def summary():
    return jsonify(
        link_checks=24,
        critical_threats=3,
        malware_scans=28,
        open_alerts=7,
        fraud_checks=46,
        protected_endpoints=18,
        uptime="99.98%"
    )

@app.post("/api/phishing/check")
@jwt_required()
def phishing_check():
    data = request.get_json(silent=True) or {}
    raw = (data.get("url") or "").strip()
    if not raw:
        return jsonify(message="URL is required"), 400

    from urllib.parse import urlparse
    import ipaddress

    candidate = raw if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", raw) else "https://" + raw
    try:
        parsed = urlparse(candidate)
    except Exception:
        return jsonify(message="Invalid URL"), 400
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return jsonify(message="Enter a valid HTTP or HTTPS URL"), 400

    host = parsed.hostname.lower()
    path = (parsed.path or "") + (parsed.query or "")
    indicators = []

    try:
        ipaddress.ip_address(host)
        indicators.append({"name":"IP-address host","severity":"MEDIUM","description":"The link uses a raw IP address instead of a domain name."})
    except ValueError:
        pass
    if "@" in parsed.netloc:
        indicators.append({"name":"Credential-style URL","severity":"HIGH","description":"The URL contains '@' before the hostname, which can obscure the actual destination."})
    if "xn--" in host:
        indicators.append({"name":"Punycode domain","severity":"MEDIUM","description":"The hostname contains punycode, which can be used in look-alike domains."})
    if host.count('.') >= 3:
        indicators.append({"name":"Many subdomains","severity":"LOW","description":"The hostname contains several subdomain levels; verify the registered domain carefully."})
    suspicious_words = ["login", "verify", "verification", "secure", "account", "password", "wallet", "payment", "prize", "gift", "urgent", "update"]
    matches = [w for w in suspicious_words if w in (host + path).lower()]
    if matches:
        indicators.append({"name":"Sensitive-action keywords","severity":"MEDIUM","description":"The URL contains terms commonly used on credential, payment, or urgency-themed phishing pages: " + ", ".join(matches[:6]) + "."})
    if len(candidate) > 120:
        indicators.append({"name":"Unusually long URL","severity":"LOW","description":"The URL is unusually long; verify the destination and parameters before opening it."})
    if parsed.scheme == "http":
        indicators.append({"name":"HTTP instead of HTTPS","severity":"MEDIUM","description":"The link does not use HTTPS. This alone does not prove phishing, but sensitive data should not be submitted over plain HTTP."})

    score = 10
    for i in indicators:
        score += {"LOW":10,"MEDIUM":20,"HIGH":35}[i["severity"]]
    score = min(score, 100)
    level = "HIGH" if score >= 70 else ("MEDIUM" if score >= 40 else "LOW")
    record_activity(get_jwt_identity(), "PHISHING_CHECK", raw[:180])
    return jsonify(
        url=raw,
        risk_score=score,
        risk_level=level,
        indicators=indicators,
        message="Demo structural analysis completed. The destination was not opened or contacted. A risk result is not proof that a URL is malicious; verify the domain through a trusted source."
    )

@app.post("/api/spam-fraud/analyze")
@jwt_required()
def fraud():
    data = request.get_json(silent=True) or {}
    content = data.get("content", "").lower()
    score = 82 if any(x in content for x in ["urgent","verify","payment","prize","otp","click"]) else 18
    level = "HIGH" if score >= 70 else ("MEDIUM" if score >= 40 else "LOW")
    indicators = [x for x in ["urgent","verify","payment","prize","otp","click"] if x in content]
    record_activity(get_jwt_identity(), "FRAUD_CHECK", content[:180])
    record_security_event(get_jwt_identity(), "spam-fraud", content[:90] or "Text analysis", "Phishing / Fraud" if indicators else "Legitimate", level, score, content[:500])
    return jsonify(
        risk_score=score,
        risk_level=level,
        category="Phishing / Fraud" if indicators else "Low-risk content",
        indicators=indicators,
        recommendation="Do not click links or share credentials; verify the sender independently." if indicators else "No major demo fraud indicators detected."
    )

@app.post("/api/scam-alerts/check-email")
@jwt_required()
def check_email_scam():
    data = request.get_json(silent=True) or {}
    sender = (data.get("sender") or "").strip()
    subject = (data.get("subject") or "").strip()
    content = (data.get("content") or "").strip()

    if not content and not subject and not sender:
        return jsonify(message="Enter an email sender, subject, or message to analyze"), 400

    text = f"{sender} {subject} {content}".lower()
    indicators = []

    urgent = [x for x in ["urgent", "immediately", "act now", "within 24 hours", "final warning"] if x in text]
    if urgent:
        indicators.append({"name":"Urgency language","severity":"MEDIUM","description":"The email uses urgency or pressure to encourage immediate action."})

    credential = [x for x in ["verify your account", "verify account", "confirm your password", "login", "sign in", "password", "otp", "one-time password"] if x in text]
    if credential:
        indicators.append({"name":"Credential or verification request","severity":"HIGH","description":"The email contains language requesting account verification, login details, passwords, or OTPs."})

    money = [x for x in ["payment", "bank", "refund", "invoice", "gift card", "crypto", "bitcoin", "transfer money"] if x in text]
    if money:
        indicators.append({"name":"Financial request","severity":"HIGH","description":"The email contains payment, banking, money-transfer, or financial terms that should be independently verified."})

    reward = [x for x in ["you won", "winner", "prize", "reward", "lottery", "free gift"] if x in text]
    if reward:
        indicators.append({"name":"Prize or reward claim","severity":"MEDIUM","description":"The message contains prize, lottery, reward, or unexpected gift language."})

    link_count = len(re.findall(r"https?://|www\.", text))
    if link_count >= 2:
        indicators.append({"name":"Multiple links","severity":"LOW","description":"The message contains multiple web links. Verify destinations before opening them."})

    suspicious_sender = bool(sender and ("xn--" in sender.lower() or sender.lower().endswith(".ru") or sender.lower().endswith(".tk")))
    if suspicious_sender:
        indicators.append({"name":"Sender-domain review","severity":"MEDIUM","description":"The sender address contains a domain pattern that deserves additional verification. This is not proof of a scam."})

    score = min(100, 8 + sum({"LOW":10,"MEDIUM":20,"HIGH":35}[i["severity"]] for i in indicators))
    level = "HIGH" if score >= 70 else ("MEDIUM" if score >= 35 else "LOW")
    verdict = "Potential scam/phishing indicators detected. Verify the sender through an independent trusted channel before taking action." if level != "LOW" else "No major demo scam indicators detected, but this does not prove the email is safe."

    record_activity(get_jwt_identity(), "EMAIL_SCAM_CHECK", f"{sender} | {subject}"[:180])
    record_security_event(get_jwt_identity(), "scam-alert", subject or sender or "Email scam check", "Email scam / phishing", level, score, f"{sender} | {content}"[:500], "Open" if level != "LOW" else "Reviewed")
    return jsonify(
        risk_score=score,
        risk_level=level,
        verdict=verdict,
        indicators=indicators,
        message="Demo text analysis only. The email was not sent, opened, or contacted, and the result is not proof that an email is malicious."
    )

@app.get("/api/scam-alerts")
@jwt_required()
def scams():
    return jsonify(recent_security_events(get_jwt_identity(), "scam-alert", 50))

@app.post("/api/malware/scan")
@jwt_required()
def malware():
    if "file" not in request.files:
        return jsonify(message="File required"), 400
    f = request.files["file"]
    name = f.filename or "unknown"
    lower = name.lower()
    demo_malicious = any(x in lower for x in ["eicar", "malware", "virus", "trojan", "ransom"])
    record_activity(get_jwt_identity(), "FILE_SCAN", name[:180])
    verdict = "SUSPICIOUS" if demo_malicious else "CLEAN"
    record_security_event(get_jwt_identity(), "malicious-file", name, "Malicious file scan", "HIGH" if demo_malicious else "LOW", 91 if demo_malicious else 7, "Filename-based demo check; file was not executed.", "Contained" if demo_malicious else "Completed")
    return jsonify(
        status="COMPLETED",
        demo=True,
        filename=name,
        verdict="SUSPICIOUS" if demo_malicious else "CLEAN",
        risk_score=91 if demo_malicious else 7,
        detections=["DEMO-MALWARE-SIGNATURE"] if demo_malicious else [],
        message=("Demo signature match detected. File was not executed." if demo_malicious
                 else "Demo analysis completed. No demo signatures detected. File was not executed.")
    )

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
