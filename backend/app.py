import hmac
import os
from pathlib import Path
from flask import Flask, jsonify, request
from flask_cors import CORS


def _load_dotenv():
    """Load key=value pairs from backend/.env if present without overriding env vars."""
    env_path = Path(__file__).resolve().parent / ".env"
    if not env_path.is_file():
        return
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key:
            os.environ.setdefault(key, value)


_load_dotenv()

USE_REAL_AWS = os.getenv("USE_REAL_AWS", "false").strip().lower() in ("1", "true", "yes")

if USE_REAL_AWS:
    from aws_services import (
        get_guardduty_findings,
        get_cloudwatch_logs,
        get_cloudtrail_events,
        send_sns_alert,
        get_security_hub_findings,
    )
else:
    from dummy_aws_services import (
        get_guardduty_findings,
        get_cloudwatch_logs,
        get_cloudtrail_events,
        send_sns_alert,
        get_security_hub_findings,
    )

app = Flask(__name__)

default_origins = (
    "http://localhost:5173,"
    "http://127.0.0.1:5173,"
    "https://cybersecurity-aws.vercel.app"
)
allowed_origins = [
    origin.strip()
    for origin in os.getenv("CORS_ORIGINS", default_origins).split(",")
    if origin.strip()
]
CORS(app, origins=allowed_origins)

SNS_TOPIC_ARN = os.getenv("SNS_TOPIC_ARN", "").strip()
API_KEY = os.getenv("API_KEY", "").strip()
MAX_LOG_MINUTES = 43200  # 30 days


@app.before_request
def check_api_key():
    if not API_KEY or request.method == "OPTIONS":
        return None
    if request.path in ("/", "/api/health"):
        return None
    if not request.path.startswith("/api/"):
        return None

    provided = request.headers.get("X-API-Key", "").strip()
    if not provided:
        auth_header = request.headers.get("Authorization", "")
        if auth_header.lower().startswith("bearer "):
            provided = auth_header[7:].strip()

    if not provided or not hmac.compare_digest(provided, API_KEY):
        return jsonify({"error": "Unauthorized"}), 401
    return None


@app.route("/", methods=["GET"])
def index():
    return jsonify({
        "service": "AWS Security Monitor API",
        "status": "ok",
        "mode": "aws" if USE_REAL_AWS else "mock",
        "endpoints": [
            "/api/health",
            "/api/guardduty",
            "/api/cloudtrail",
            "/api/logs",
            "/api/securityhub",
            "/api/alert",
        ],
    })


@app.route("/api/health", methods=["GET"])
def health():
    return jsonify({
        "status": "ok",
        "mode": "aws" if USE_REAL_AWS else "mock",
        "auth_enabled": bool(API_KEY),
    })


@app.route("/api/guardduty", methods=["GET"])
def guardduty():
    try:
        findings = get_guardduty_findings()
        return jsonify({"findings": findings, "count": len(findings)})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/cloudtrail", methods=["GET"])
def cloudtrail():
    try:
        events = get_cloudtrail_events()
        return jsonify({"events": events})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/logs", methods=["GET"])
def logs():
    log_group = request.args.get("group", "/aws/cloudtrail").strip() or "/aws/cloudtrail"
    raw_minutes = request.args.get("minutes", "30")
    try:
        minutes = int(raw_minutes)
        if minutes <= 0 or minutes > MAX_LOG_MINUTES:
            raise ValueError("minutes out of range")
    except ValueError:
        return jsonify({
            "error": f"'minutes' must be an integer between 1 and {MAX_LOG_MINUTES}"
        }), 400

    try:
        data = get_cloudwatch_logs(log_group, minutes)
        return jsonify({"logs": data, "group": log_group, "minutes": minutes})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/securityhub", methods=["GET"])
def security_hub():
    try:
        findings = get_security_hub_findings()
        return jsonify({"findings": findings, "count": len(findings)})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/api/alert", methods=["POST"])
def alert():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Request body must be valid JSON"}), 400

    # AWS SNS subjects must be single-line and <= 100 characters
    raw_subject = str(data.get("subject") or "Security Alert")
    subject = " ".join(raw_subject.splitlines()).strip()[:100] or "Security Alert"

    message = str(data.get("message") or "").strip()
    if not message:
        return jsonify({"error": "'message' is required"}), 400

    if USE_REAL_AWS and not SNS_TOPIC_ARN:
        return jsonify({"error": "SNS_TOPIC_ARN is not configured on the server"}), 500

    try:
        msg_id = send_sns_alert(SNS_TOPIC_ARN, subject, message)
        return jsonify({"message_id": msg_id, "status": "sent"})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.errorhandler(404)
def not_found(_error):
    return jsonify({
        "error": "Endpoint not found",
        "hint": "Available routes start with /api/ (e.g., /api/health). For the dashboard UI, open the frontend dev server (http://localhost:5173).",
    }), 404


if __name__ == "__main__":
    debug_mode = os.getenv("FLASK_DEBUG", "false").strip().lower() in ("1", "true", "yes")
    try:
        port = int(os.getenv("PORT", "5000"))
    except ValueError:
        port = 5000
    app.run(debug=debug_mode, port=port)
