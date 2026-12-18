"""
demostore - SECURE / hardened OTP login  (lab companion to vulnerable_app.py)
=============================================================================

Same 2-step login as vulnerable_app.py, but the OTP step is now defended.
Re-running the brute-force attack from attack/otp_bruteforce.py against THIS
app should fail quickly and leave a clear alert in the log.

Defenses added (each one maps to a weakness in the vulnerable version):

  1. Attempt lockout (per ACCOUNT)
       After MAX_OTP_ATTEMPTS wrong codes, the account is locked for
       LOCKOUT_SECONDS. Per-account (not per-session) so an attacker cannot
       reset the counter by logging in again for a fresh session.

  2. OTP expiry
       The code is valid for OTP_TTL seconds only. After that it is useless,
       so the attacker has no time to sweep the keyspace.

  3. Rate limiting (per IP)
       At most RATE_LIMIT_MAX OTP submissions per RATE_LIMIT_WINDOW seconds
       from one IP. A high-speed brute force is throttled to a crawl.

  4. Hygiene
       - Fresh random OTP on every login (full 100000-999999 range).
       - Constant-time comparison (hmac.compare_digest) to avoid timing leaks.
       - Generic error message (never reveal "wrong" vs "expired" vs attempts
         left) so the attacker learns nothing from the response.
       - A BRUTE_FORCE_ALERT log line the moment a lockout is triggered.

Note on the lockout trade-off: locking an account can be abused to deny
service to the real user. Production systems soften this (CAPTCHA, step-up
challenges, risk scoring). We keep a simple timed lockout for the lab.
"""

import hmac
import logging
import os
import random
import secrets
from collections import deque
from datetime import datetime, timedelta

from flask import (
    Flask,
    make_response,
    redirect,
    render_template,
    request,
    url_for,
)

app = Flask(__name__)

DEMO_USERS = {
    "alice": "password123",
}

# ---- Defense settings -----------------------------------------------------
OTP_TTL = 60             # seconds a code stays valid (defense #2)
MAX_OTP_ATTEMPTS = 5     # wrong codes before the account locks (defense #1)
LOCKOUT_SECONDS = 300    # how long the account stays locked
RATE_LIMIT_MAX = 5       # OTP submissions allowed... (defense #3)
RATE_LIMIT_WINDOW = 60   # ...per this many seconds, per IP

# ---------------------------------------------------------------------------
# Logging (separate file so secure/vulnerable runs don't mix)
# ---------------------------------------------------------------------------
LOG_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "logs")
os.makedirs(LOG_DIR, exist_ok=True)
LOG_FILE = os.path.join(LOG_DIR, "demostore_secure.log")

logger = logging.getLogger("demostore_secure")
logger.setLevel(logging.INFO)
if not logger.handlers:
    _fmt = logging.Formatter("%(asctime)s | %(levelname)s | %(message)s",
                             datefmt="%Y-%m-%d %H:%M:%S")
    _file = logging.FileHandler(LOG_FILE)
    _file.setFormatter(_fmt)
    _console = logging.StreamHandler()
    _console.setFormatter(_fmt)
    logger.addHandler(_file)
    logger.addHandler(_console)


def log_event(level, event, **fields):
    parts = [event] + [f"{k}={v}" for k, v in fields.items()]
    logger.log(getattr(logging, level), " | ".join(parts))


# ---------------------------------------------------------------------------
# Server-side state
# ---------------------------------------------------------------------------
SESSIONS = {}                 # sid -> {"user", "otp", "created", "otp_verified"}
ACCOUNTS = {}                 # user -> {"fails": int, "locked_until": datetime|None}
IP_HITS = {}                  # ip  -> deque[datetime]  (recent OTP submissions)


def client_ip():
    return request.remote_addr or "unknown"


def get_session():
    sid = request.cookies.get("sid")
    if sid and sid in SESSIONS:
        return sid, SESSIONS[sid]
    return None, None


def account_state(user):
    return ACCOUNTS.setdefault(user, {"fails": 0, "locked_until": None})


def is_locked(user):
    st = account_state(user)
    if st["locked_until"] and datetime.now() < st["locked_until"]:
        return True
    # Lock expired -> reset so the user can try again.
    if st["locked_until"] and datetime.now() >= st["locked_until"]:
        st["fails"] = 0
        st["locked_until"] = None
    return False


def rate_limited(ip):
    """Record this IP's attempt and return True if it is over the limit."""
    now = datetime.now()
    hits = IP_HITS.setdefault(ip, deque())
    # Drop timestamps older than the window.
    while hits and (now - hits[0]).total_seconds() > RATE_LIMIT_WINDOW:
        hits.popleft()
    hits.append(now)
    return len(hits) > RATE_LIMIT_MAX


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------
@app.route("/")
def home():
    return render_template("home.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return render_template("login.html")

    username = request.form.get("username", "")
    password = request.form.get("password", "")

    # Even with the correct password, a locked account cannot proceed.
    if is_locked(username):
        log_event("WARNING", "LOGIN_BLOCKED_LOCKED", ip=client_ip(), user=username)
        return render_template("login.html",
                               error="This account is temporarily locked. Try again later."), 423

    if DEMO_USERS.get(username) == password:
        sid = secrets.token_hex(16)
        otp = f"{random.randint(100000, 999999):06d}"   # fresh, full-range code
        SESSIONS[sid] = {
            "user": username,
            "otp": otp,
            "created": datetime.now(),
            "otp_verified": False,
        }
        log_event("INFO", "LOGIN_SUCCESS", ip=client_ip(), user=username)
        log_event("INFO", "OTP_SENT", ip=client_ip(), user=username, otp=otp)
        resp = make_response(redirect(url_for("otp")))
        resp.set_cookie("sid", sid, httponly=True, samesite="Lax")
        return resp

    log_event("WARNING", "LOGIN_FAIL", ip=client_ip(), user=username)
    return render_template("login.html", error="Invalid username or password."), 401


@app.route("/otp", methods=["GET", "POST"])
def otp():
    sid, session = get_session()
    if session is None:
        return redirect(url_for("login"))

    if request.method == "GET":
        return render_template("otp.html", user=session["user"])

    user = session["user"]
    ip = client_ip()
    submitted = request.form.get("otp", "").strip()

    # Generic message shown to the client for ANY failure. The client should
    # never be able to tell "wrong code" from "expired" from "attempt 4 of 5".
    GENERIC = "Incorrect or expired code."

    # --- Defense #1: account lockout ------------------------------------
    if is_locked(user):
        log_event("WARNING", "OTP_LOCKED", ip=ip, user=user)
        return render_template("otp.html", user=user,
                               error="Too many attempts. Account locked, try again later."), 423

    # --- Defense #3: per-IP rate limiting -------------------------------
    if rate_limited(ip):
        log_event("WARNING", "OTP_RATELIMIT", ip=ip, user=user)
        return render_template("otp.html", user=user,
                               error="Too many requests. Please slow down."), 429

    # --- Defense #2: OTP expiry -----------------------------------------
    age = (datetime.now() - session["created"]).total_seconds()
    if age > OTP_TTL:
        log_event("WARNING", "OTP_EXPIRED", ip=ip, user=user)
        return render_template("otp.html", user=user, error=GENERIC), 401

    # --- Constant-time comparison (defense #4) --------------------------
    if hmac.compare_digest(submitted, session["otp"]):
        session["otp_verified"] = True
        account_state(user)["fails"] = 0          # clear counter on success
        log_event("INFO", "OTP_SUCCESS", ip=ip, user=user)
        return redirect(url_for("dashboard"))

    # Wrong code: count it against the account.
    st = account_state(user)
    st["fails"] += 1
    log_event("WARNING", "OTP_FAIL", ip=ip, user=user, tried=submitted)

    if st["fails"] >= MAX_OTP_ATTEMPTS:
        st["locked_until"] = datetime.now() + timedelta(seconds=LOCKOUT_SECONDS)
        # Loud alert for the blue team / SIEM: a lockout triggered by guessing.
        log_event("ERROR", "BRUTE_FORCE_ALERT", ip=ip, user=user,
                  fails=st["fails"], action="account_locked")
        return render_template("otp.html", user=user,
                               error="Too many attempts. Account locked, try again later."), 423

    return render_template("otp.html", user=user, error=GENERIC), 401


@app.route("/dashboard")
def dashboard():
    sid, session = get_session()
    if session is None or not session.get("otp_verified"):
        return redirect(url_for("login"))
    return render_template("dashboard.html", user=session["user"])


@app.route("/logout")
def logout():
    sid, _ = get_session()
    if sid:
        SESSIONS.pop(sid, None)
    resp = make_response(redirect(url_for("home")))
    resp.delete_cookie("sid")
    return resp


if __name__ == "__main__":
    print("=" * 60)
    print(" demostore  -  SECURE / hardened app  (lab)")
    print(f" Defenses: lockout={MAX_OTP_ATTEMPTS} tries, OTP TTL={OTP_TTL}s,")
    print(f"           rate limit={RATE_LIMIT_MAX}/{RATE_LIMIT_WINDOW}s per IP")
    print(f" Logs:     {LOG_FILE}")
    print("=" * 60)
    app.run(host="0.0.0.0", port=5000, threaded=True, debug=False)
