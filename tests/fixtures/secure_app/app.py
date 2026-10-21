"""
tests/fixtures/secure_app/app.py
================================
Secure Flask application — the counterpart to vulnerable_app.

PURPOSE: This file demonstrates CORRECT security practices.  The SAST
         scanners should produce ZERO findings for this file (verifies
         that the scanners do not generate false positives).

Secure practices demonstrated:
    1. Secrets from environment variables (not hardcoded)
    2. Parameterized SQL queries
    3. Strong hashing (SHA-256 with salt via hashlib)
    4. subprocess with argument lists (no shell=True)
    5. Debug disabled
    6. No exec/eval
    7. JSON instead of pickle
    8. yaml.safe_load instead of yaml.load
    9. Bind to 127.0.0.1 (not 0.0.0.0)
"""

import hashlib
import json
import os
import secrets
import sqlite3
import subprocess

import yaml
from flask import Flask, jsonify, request

# ── 1. Secrets from environment variables ────────────────────────────
app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("FLASK_SECRET_KEY", secrets.token_hex(32))


# ── 2. Parameterized SQL queries ─────────────────────────────────────
@app.route("/user")
def get_user():
    username = request.args.get("username", "")
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()
    # SECURE: parameterized query prevents SQL injection
    cursor.execute("SELECT * FROM users WHERE username = ?", (username,))
    results = cursor.fetchall()
    conn.close()
    return jsonify(results)


# ── 3. Strong hashing (SHA-256 with salt) ────────────────────────────
@app.route("/hash")
def hash_password():
    password = request.args.get("password", "")
    salt = secrets.token_hex(16)
    # SECURE: SHA-256 with a random salt
    hashed = hashlib.sha256((salt + password).encode()).hexdigest()
    return jsonify({"hash": hashed, "salt": salt})


# ── 4. subprocess with argument list ─────────────────────────────────
@app.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    # SECURE: argument list, no shell=True, no string interpolation
    # Additional: validate input is an IP-like string
    if not _is_safe_host(host):
        return jsonify({"error": "Invalid host"}), 400
    result = subprocess.run(
        ["ping", "-c", "1", host],
        capture_output=True,
        text=True,
        timeout=10,
    )
    return jsonify({"output": result.stdout})


# ── 5. No exec/eval — safe alternative ──────────────────────────────
@app.route("/calc")
def calc():
    # SECURE: whitelist of allowed operations instead of eval()
    allowed_ops = {"+", "-", "*", "/"}
    a = request.args.get("a", type=float, default=0)
    b = request.args.get("b", type=float, default=0)
    op = request.args.get("op", "+")
    if op not in allowed_ops:
        return jsonify({"error": "Invalid operation"}), 400
    if op == "+":
        result = a + b
    elif op == "-":
        result = a - b
    elif op == "*":
        result = a * b
    elif op == "/" and b != 0:
        result = a / b
    else:
        return jsonify({"error": "Division by zero"}), 400
    return jsonify({"result": result})


# ── 6. JSON instead of pickle ───────────────────────────────────────
@app.route("/load", methods=["POST"])
def load_data():
    # SECURE: JSON deserialization is safe (no code execution)
    try:
        data = json.loads(request.get_data(as_text=True))
    except json.JSONDecodeError:
        return jsonify({"error": "Invalid JSON"}), 400
    return jsonify({"loaded": data})


# ── 7. yaml.safe_load ───────────────────────────────────────────────
@app.route("/config", methods=["POST"])
def load_config():
    raw = request.get_data(as_text=True)
    # SECURE: safe_load does not execute Python constructors
    try:
        config = yaml.safe_load(raw)
    except yaml.YAMLError:
        return jsonify({"error": "Invalid YAML"}), 400
    return jsonify({"config": config})


# ──────────────────────────────────────────────────────────────────────
# Helpers
# ──────────────────────────────────────────────────────────────────────

def _is_safe_host(host: str) -> bool:
    """Basic validation that host looks like an IP or hostname."""
    import re
    return bool(re.match(r"^[a-zA-Z0-9.\-]+$", host)) and len(host) < 256


# ── 8. Secure startup ──────────────────────────────────────────────
if __name__ == "__main__":
    # SECURE: debug=False, bind to localhost only
    app.run(host="127.0.0.1", port=5000, debug=False)
