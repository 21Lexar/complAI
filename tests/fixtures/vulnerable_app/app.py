"""
tests/fixtures/vulnerable_app/app.py
=====================================
Deliberately insecure Flask application.

PURPOSE: This file contains INTENTIONAL security flaws for testing
         Compl-AI's scanners.  Every vulnerability is annotated with
         the Bandit / Semgrep rule that should detect it.

DO NOT use this code in production.  It exists solely as a test fixture
to verify that the SAST scanners produce the expected findings.

Planted flaws:
    1. Hardcoded secret / password          (B105, hardcoded-password)
    2. SQL injection                        (B608, sql-injection)
    3. Weak hashing (MD5)                   (B303, weak-hash)
    4. subprocess with shell=True           (B602, subprocess-shell-true)
    5. Flask debug=True                     (B201, flask-debug-true)
    6. exec() usage                         (exec-use)
    7. pickle deserialization               (B301, avoid-pickle)
    8. Unsafe YAML loading                  (insecure-yaml-load)
    9. eval() usage                         (eval-use)
   10. Hardcoded bind to 0.0.0.0           (B104)
"""

import hashlib
import os
import pickle
import sqlite3
import subprocess

import yaml
from flask import Flask, request

# ── 1. Hardcoded secret (B105, hardcoded-password) ───────────────────
SECRET_KEY = "super_secret_key_12345"
DATABASE_PASSWORD = "admin123"
API_TOKEN = "ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"

app = Flask(__name__)
app.config["SECRET_KEY"] = SECRET_KEY


# ── 2. SQL injection (B608, sql-injection) ───────────────────────────
@app.route("/user")
def get_user():
    username = request.args.get("username", "")
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()
    # VULNERABLE: string formatting in SQL query
    query = "SELECT * FROM users WHERE username = '%s'" % username
    cursor.execute(query)
    results = cursor.fetchall()
    conn.close()
    return str(results)


# ── 3. Weak hashing – MD5 (B303, weak-hash) ─────────────────────────
@app.route("/hash")
def hash_password():
    password = request.args.get("password", "")
    # VULNERABLE: MD5 is cryptographically broken
    hashed = hashlib.md5(password.encode()).hexdigest()
    return {"hash": hashed}


# ── 4. subprocess with shell=True (B602, subprocess-shell-true) ──────
@app.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    # VULNERABLE: shell injection via user-controlled input
    result = subprocess.run(
        f"ping -c 1 {host}",
        shell=True,
        capture_output=True,
        text=True,
    )
    return {"output": result.stdout}


# ── 5. Flask debug=True (B201, flask-debug-true) ────────────────────
# (see __main__ block at bottom)


# ── 6. exec() usage (exec-use) ──────────────────────────────────────
@app.route("/run")
def run_code():
    code = request.args.get("code", "")
    # VULNERABLE: arbitrary code execution
    exec(code)
    return {"status": "executed"}


# ── 7. pickle deserialization (B301, avoid-pickle) ───────────────────
@app.route("/load", methods=["POST"])
def load_data():
    data = request.get_data()
    # VULNERABLE: pickle of untrusted data → arbitrary code execution
    obj = pickle.loads(data)
    return {"loaded": str(obj)}


# ── 8. Unsafe YAML loading (insecure-yaml-load) ─────────────────────
@app.route("/config", methods=["POST"])
def load_config():
    raw = request.get_data(as_text=True)
    # VULNERABLE: yaml.load without SafeLoader can execute Python
    config = yaml.load(raw)
    return {"config": str(config)}


# ── 9. eval() usage (eval-use) ──────────────────────────────────────
@app.route("/calc")
def calc():
    expr = request.args.get("expr", "0")
    # VULNERABLE: arbitrary expression evaluation
    result = eval(expr)
    return {"result": result}


# ── 10. Hardcoded bind to 0.0.0.0 (B104) ───────────────────────────
if __name__ == "__main__":
    # VULNERABLE: debug=True in production + bind to all interfaces
    app.run(host="0.0.0.0", port=5000, debug=True)
