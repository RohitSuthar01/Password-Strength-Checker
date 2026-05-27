"""
Password Strength Checker — Python Flask Backend
All logic: regex checks, scoring, entropy calculation
"""

import re
import math
import json
from flask import Flask, request, Response

app = Flask(__name__)

def analyse_password(pw: str) -> dict:
    checks = {
        "len8":   len(pw) >= 8,
        "upper":  bool(re.search(r"[A-Z]", pw)),
        "lower":  bool(re.search(r"[a-z]", pw)),
        "digit":  bool(re.search(r"[0-9]", pw)),
        "symbol": bool(re.search(r"[^A-Za-z0-9]", pw)),
        "len12":  len(pw) >= 12,
    }

    score = 0
    if checks["len8"]:   score += 20
    if checks["upper"]:  score += 15
    if checks["lower"]:  score += 15
    if checks["digit"]:  score += 15
    if checks["symbol"]: score += 20
    if checks["len12"]:  score += 15

    pool = 0
    if checks["lower"]:  pool += 26
    if checks["upper"]:  pool += 26
    if checks["digit"]:  pool += 10
    if checks["symbol"]: pool += 32
    entropy = round(len(pw) * math.log2(pool)) if pool and pw else 0

    if not pw:       level = -1
    elif score <= 30: level = 0
    elif score <= 50: level = 1
    elif score <= 80: level = 2
    else:             level = 3

    labels = ["Weak", "Fair", "Strong", "Very Strong"]
    colors = ["#f43f5e", "#fb923c", "#34d399", "#a78bfa"]

    tips = []
    if not checks["len8"]:   tips.append("use at least 8 characters")
    if not checks["upper"]:  tips.append("add an uppercase letter")
    if not checks["lower"]:  tips.append("add a lowercase letter")
    if not checks["digit"]:  tips.append("include a number")
    if not checks["symbol"]: tips.append("add a special character")
    if not checks["len12"]:  tips.append("try 12+ characters for max strength")

    if level == -1: feedback = "Enter a password to analyse its strength."
    elif level == 0: feedback = "Too weak. Try to " + (tips[0] if tips else "") + "."
    elif level == 1: feedback = "Fair. Improve by: " + ", ".join(tips[:2]) + "."
    elif level == 2: feedback = "Strong!" + (" Tip: " + tips[0] + "." if tips else "")
    else:            feedback = "Excellent! All criteria met — highly secure password."

    return {
        "checks":   checks,
        "score":    score,
        "level":    level,
        "entropy":  entropy,
        "label":    labels[level] if level >= 0 else "—",
        "color":    colors[level] if level >= 0 else "#6b7280",
        "feedback": feedback,
        "tips":     tips,
    }

@app.route("/api/check", methods=["POST", "OPTIONS"])
def check():
    # Manual CORS headers
    headers = {
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Headers": "Content-Type",
        "Access-Control-Allow-Methods": "POST, OPTIONS",
        "Content-Type": "application/json",
    }
    if request.method == "OPTIONS":
        return Response("", status=200, headers=headers)

    data = request.get_json(silent=True) or {}
    pw   = data.get("password", "")
    result = analyse_password(pw)
    return Response(json.dumps(result), status=200, headers=headers)

if __name__ == "__main__":
    app.run(port=5050, debug=False)
