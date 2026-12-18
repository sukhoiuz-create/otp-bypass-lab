"""
demostore - INTENTIONALLY VULNERABLE OTP login (FOR EDUCATION ONLY)
===================================================================

This is a deliberately insecure training application. It demonstrates how a
2-step login (password + one-time code / OTP) can be bypassed by brute force
when the OTP verification is not protected.

DO NOT deploy this on the internet or any real system.
Run it only inside an isolated lab network.

Intentional weaknesses in THIS version:
  1. No rate limiting on OTP attempts  -> attacker can guess unlimited times.
  2. OTP never expires                 -> attacker has unlimited time.
  3. A wrong OTP does NOT destroy the   -> attacker keeps one session and
     session, and keeps the same code      hammers it with thousands of guesses.

The secure version (secure_app.py) fixes all three.
"""

import logging
import os
import random
import secrets
from datetime import datetime

from flask import (
    Flask,
    make_response,
    redirect,
    render_template,
    request,
    url_for,
)

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

app = Flask(__name__)

# Demo account. In a real app passwords are hashed and stored in a database.
# Here we hardcode one user to keep the lab simple. The scenario is that the
# attacker already knows this password (leaked / phished) and only the OTP
# stands between them and the account.
DEMO_USERS = {
    "alice": "password123",
}

# DEMO_MODE shrinks the OTP keyspace so the live classroom demo finishes in
# seconds instead of minutes. The OTP is STILL a real 6-digit number, we just
# restrict the random range. This is a teaching convenience, NOT the actual
# vulnerability. Set DEMO_MODE=0 for a full 100000-999999 range.
DEMO_MODE = os.environ.get("DEMO_MODE", "1") == "1"

# ---------------------------------------------------------------------------
# Logging  (this is what the detection step later reads)
# ---------------------------------------------------------------------------

LOG_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "logs")
os.makedirs(LOG_DIR, exist_ok=True)
LOG_FILE = os.path.join(LOG_DIR, "demostore.log")

logger = logging.getLogger("demostore")
logger.setLevel(logging.INFO)
# Avoid adding duplicate handlers if the module is reloaded.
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
    """Write one structured log line that the detector can parse easily.

    Example line:
      2026-12-18 18:50:02 | WARNING | OTP_FAIL | ip=10.10.10.20 | user=alice | tried=000123
    """
    parts = [event] + [f"{k}={v}" for k, v in fields.items()]
    message = " | ".join(parts)
    logger.log(getattr(logging, level), message)


# ---------------------------------------------------------------------------
# Server-side session store
# ---------------------------------------------------------------------------
# We keep the OTP on the SERVER (in this dict), not in the browser cookie.
# The cookie only holds a random session id (sid). This forces an attacker to
# GUESS the OTP rather than read it out of the cookie.
SESSIONS = {}  # sid -> {"user", "otp", "otp_verified", "created"}


def client_ip():
    """Return the client's IP address (the attacker's IP in the lab)."""
    return request.remote_addr or "unknown"


def get_session():
    """Return the server-side session dict for the current browser, or None."""
    sid = request.cookies.get("sid")
    if sid and sid in SESSIONS:
        return sid, SESSIONS[sid]
    return None, None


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

    # Step 1: check the password.
    if DEMO_USERS.get(username) == password:
        # Password correct -> create a session and generate an OTP.
        sid = secrets.token_hex(16)
        if DEMO_MODE:
            # Narrow range so the demo is fast (still a 6-digit string).
            otp = f"{random.randint(100000, 100999):06d}"
        else:
            otp = f"{random.randint(100000, 999999):06d}"

        SESSIONS[sid] = {
            "user": username,
            "otp": otp,
            "otp_verified": False,
            "created": datetime.now(),
        }

        # Simulate "sending" the OTP by printing it to the log/console,
        # the way a real app would text it to the user's phone.
        log_event("INFO", "LOGIN_SUCCESS", ip=client_ip(), user=username)
        log_event("INFO", "OTP_SENT", ip=client_ip(), user=username, otp=otp)

        resp = make_response(redirect(url_for("otp")))
        resp.set_cookie("sid", sid, httponly=True, samesite="Lax")
        return resp

    # Wrong password.
    log_event("WARNING", "LOGIN_FAIL", ip=client_ip(), user=username)
    return render_template("login.html", error="Invalid username or password."), 401


@app.route("/otp", methods=["GET", "POST"])
def otp():
    sid, session = get_session()
    if session is None:
        # No valid session -> must log in first.
        return redirect(url_for("login"))

    if request.method == "GET":
        return render_template("otp.html", user=session["user"])

    submitted = request.form.get("otp", "").strip()

    # ---- VULNERABLE CHECK ----------------------------------------------
    # There is NO counter, NO lockout, NO expiry here. Every guess is
    # allowed, the session survives wrong guesses, and the OTP stays the
    # same. This is exactly what makes brute force possible.
    if submitted == session["otp"]:
        session["otp_verified"] = True
        log_event("INFO", "OTP_SUCCESS", ip=client_ip(), user=session["user"])
        return redirect(url_for("dashboard"))

    log_event("WARNING", "OTP_FAIL", ip=client_ip(), user=session["user"], tried=submitted)
    return render_template("otp.html", user=session["user"],
                           error="Incorrect code. Please try again."), 401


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
    mode = "DEMO (OTP range 100000-100999)" if DEMO_MODE else "FULL (OTP range 100000-999999)"
    print("=" * 60)
    print(" demostore  -  VULNERABLE training app  (lab use only)")
    print(f" OTP mode: {mode}")
    print(f" Logs:     {LOG_FILE}")
    print("=" * 60)
    # host=0.0.0.0 makes the app reachable from other machines on the lab LAN
    # (e.g. the Kali attacker). threaded=True lets it handle many parallel
    # brute-force requests.
    app.run(host="0.0.0.0", port=5000, threaded=True, debug=False)
