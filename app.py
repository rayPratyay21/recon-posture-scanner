"""Lightweight Flask API serving the posture dashboard and scan endpoints."""

from __future__ import annotations

import argparse
from collections import defaultdict, deque
import hmac
import json
import logging
import os
from pathlib import Path
import threading
import time
from typing import Any

from dotenv import load_dotenv
from flask import Flask, Response, jsonify, request, send_from_directory

load_dotenv()

from scanner import AuthorizationRequiredError, InvalidTargetError, TIMEOUT_SECONDS
from scanner.assistant import (
    AssistantBusyError,
    AssistantConfigError,
    MAX_MESSAGE_LENGTH,
    chat_with_assistant,
)
from scanner.db import delete_scan, get_scan, init_db, list_scans
from scanner.runner import render_markdown_report, run_scan

BASE_DIR = Path(__file__).resolve().parent
WEB_DIR = BASE_DIR / "web"

_RATE_LIMIT_MAX_REQUESTS = 10
_RATE_LIMIT_WINDOW_SECONDS = 60.0
_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}


def _parse_scan_timeout(raw_value: str | None) -> float:
    if not raw_value:
        return TIMEOUT_SECONDS
    try:
        parsed = float(raw_value)
        if parsed > 0:
            return parsed
        logging.warning(
            "Ignoring non-positive POSTURE_SCAN_TIMEOUT=%r; using default %ss.",
            raw_value,
            TIMEOUT_SECONDS,
        )
    except ValueError:
        logging.warning(
            "Invalid POSTURE_SCAN_TIMEOUT=%r; using default %ss.",
            raw_value,
            TIMEOUT_SECONDS,
        )
    return TIMEOUT_SECONDS


_API_KEY: str | None = os.environ.get("POSTURE_API_KEY") or None


def _api_key_ok(configured_key: str | None = None) -> bool:
    """Return True if no API key is configured, or if X-API-Key matches it."""
    expected = _API_KEY if configured_key is None else configured_key
    if not expected:
        return True
    provided = request.headers.get("X-API-Key") or ""
    return hmac.compare_digest(provided.encode("utf-8"), expected.encode("utf-8"))


def _warn_if_exposed_without_auth(host: str, api_key: str | None) -> None:
    """Log a warning when binding beyond loopback with no POSTURE_API_KEY set."""
    normalized_host = host.strip("[]").lower()
    if normalized_host not in _LOOPBACK_HOSTS and not api_key:
        logging.warning(
            "Binding to non-loopback host '%s' with POSTURE_API_KEY unset: "
            "the dashboard and API will be reachable with no authentication.",
            host,
        )


def create_app(db_path: str | None = None) -> Flask:
    """Create and configure the Flask dashboard and API application."""
    app = Flask(__name__, static_folder=str(WEB_DIR), static_url_path="")
    resolved_db = db_path or os.environ.get("POSTURE_DB_PATH") or None
    api_key = os.environ.get("POSTURE_API_KEY") or None
    scan_timeout = _parse_scan_timeout(os.environ.get("POSTURE_SCAN_TIMEOUT"))
    rate_buckets: defaultdict[str, deque[float]] = defaultdict(deque)
    rate_lock = threading.Lock()
    init_db(resolved_db)

    def _check_rate_limit() -> tuple[Response, int] | None:
        client_ip = request.remote_addr or "unknown"
        now = time.monotonic()
        with rate_lock:
            timestamps = rate_buckets[client_ip]
            cutoff = now - _RATE_LIMIT_WINDOW_SECONDS
            while timestamps and timestamps[0] <= cutoff:
                timestamps.popleft()
            if len(timestamps) >= _RATE_LIMIT_MAX_REQUESTS:
                return (
                    jsonify(
                        {
                            "error": "Rate limit exceeded. Maximum 10 requests per 60 seconds."
                        }
                    ),
                    429,
                )
            timestamps.append(now)
        return None

    @app.get("/")
    def serve_index() -> Response:
        return send_from_directory(WEB_DIR, "index.html")

    @app.get("/api/health")
    def health() -> Response:
        return jsonify({"status": "ok"})

    @app.post("/api/scan")
    def trigger_scan() -> tuple[Response, int] | Response:
        if not _api_key_ok(api_key or ""):
            return jsonify({"error": "Unauthorized. Valid X-API-Key header required."}), 401

        rate_limited = _check_rate_limit()
        if rate_limited is not None:
            return rate_limited

        payload: dict[str, Any] = request.get_json(silent=True) or {}
        target = str(payload.get("target") or "").strip()
        authorized = payload.get("authorized") is True
        skip_cve = payload.get("skip_cve") is True
        skip_takeover_check = payload.get("skip_takeover_check") is True
        skip_email_auth = payload.get("skip_email_auth") is True
        skip_caa = payload.get("skip_caa") is True
        skip_hsts_preload = payload.get("skip_hsts_preload") is True
        skip_breach_check = payload.get("skip_breach_check") is True
        origin_discovery = payload.get("origin_discovery") is True
        skip_advisor = payload.get("skip_advisor") is True
        advisor_minimal = payload.get("advisor_minimal") is True

        if not authorized:
            return (
                jsonify(
                    {
                        "error": (
                            "Explicit authorization confirmation is required. "
                            "Check the authorization confirmation box before scanning."
                        )
                    }
                ),
                400,
            )

        if not target:
            return jsonify({"error": "Target domain or URL is required."}), 400

        try:
            result = run_scan(
                raw_target=target,
                authorized=True,
                save_to_db=True,
                db_path=resolved_db,
                timeout=scan_timeout,
                skip_cve=skip_cve,
                skip_takeover_check=skip_takeover_check,
                skip_email_auth=skip_email_auth,
                skip_caa=skip_caa,
                skip_hsts_preload=skip_hsts_preload,
                skip_breach_check=skip_breach_check,
                origin_discovery=origin_discovery,
                skip_advisor=skip_advisor,
                advisor_minimal=advisor_minimal,
            )
            return jsonify(result), 200
        except (AuthorizationRequiredError, InvalidTargetError) as exc:
            return jsonify({"error": str(exc)}), 400
        except Exception:  # noqa: BLE001
            app.logger.exception("Scan failed for target %r", target)
            return (
                jsonify(
                    {
                        "error": "Scan failed due to an internal error. Check server logs for details."
                    }
                ),
                500,
            )

    @app.get("/api/scans")
    def get_scan_history() -> Response:
        try:
            limit = max(1, min(200, int(request.args.get("limit", 50))))
        except ValueError:
            limit = 50
        return jsonify({"scans": list_scans(limit=limit, db_path=resolved_db)})

    @app.get("/api/scans/<int:scan_id>")
    def get_scan_detail(scan_id: int) -> tuple[Response, int] | Response:
        record = get_scan(scan_id, db_path=resolved_db)
        if record is None:
            return jsonify({"error": f"Scan #{scan_id} not found."}), 404
        return jsonify(record)

    @app.get("/api/scans/<int:scan_id>/export")
    def export_scan(scan_id: int) -> tuple[Response, int] | Response:
        record = get_scan(scan_id, db_path=resolved_db)
        if record is None:
            return jsonify({"error": f"Scan #{scan_id} not found."}), 404

        fmt = (request.args.get("format") or "json").lower()
        safe_host = record["hostname"].replace(":", "_")
        if fmt in {"md", "markdown"}:
            md_body = render_markdown_report(record)
            return Response(
                md_body,
                mimetype="text/markdown; charset=utf-8",
                headers={"Content-Disposition": f'attachment; filename="{safe_host}-posture-{scan_id}.md"'},
            )

        json_body = json.dumps(record, indent=2) + "\n"
        return Response(
            json_body,
            mimetype="application/json; charset=utf-8",
            headers={"Content-Disposition": f'attachment; filename="{safe_host}-posture-{scan_id}.json"'},
        )

    @app.delete("/api/scans/<int:scan_id>")
    def remove_scan(scan_id: int) -> tuple[Response, int] | Response:
        if not _api_key_ok(api_key or ""):
            return jsonify({"error": "Unauthorized. Valid X-API-Key header required."}), 401
        deleted = delete_scan(scan_id, db_path=resolved_db)
        if not deleted:
            return jsonify({"error": f"Scan #{scan_id} not found."}), 404
        return jsonify({"deleted": True, "scan_id": scan_id})

    @app.post("/api/assistant/chat")
    def assistant_chat() -> tuple[Response, int] | Response:
        if not _api_key_ok(api_key or ""):
            return jsonify({"error": "Unauthorized. Valid X-API-Key header required."}), 401

        rate_limited = _check_rate_limit()
        if rate_limited is not None:
            return rate_limited

        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify({"error": "JSON object payload is required."}), 400

        raw_message = payload.get("message")
        if not isinstance(raw_message, str):
            return jsonify({"error": "Message must be a non-empty string."}), 400

        message = raw_message.strip()
        if not message:
            return jsonify({"error": "Message cannot be empty."}), 400

        if len(raw_message) > MAX_MESSAGE_LENGTH:
            return (
                jsonify(
                    {
                        "error": f"Message exceeds maximum length of {MAX_MESSAGE_LENGTH} characters."
                    }
                ),
                400,
            )

        scan_id = payload.get("scan_id")
        if scan_id is not None and (
            isinstance(scan_id, bool) or not isinstance(scan_id, int) or scan_id <= 0
        ):
            return jsonify({"error": "scan_id must be a positive integer or null."}), 400

        history = payload.get("history")
        if history is None:
            history = []
        elif not isinstance(history, list):
            return jsonify({"error": "history must be a list."}), 400

        scan_record = None
        if scan_id is not None:
            scan_record = get_scan(scan_id, db_path=resolved_db)
            if scan_record is None:
                return jsonify({"error": f"Scan #{scan_id} not found."}), 404

        try:
            reply_payload = chat_with_assistant(
                message,
                scan_result=scan_record,
                history=history,
            )
            return jsonify(reply_payload), 200
        except AssistantConfigError:
            return jsonify({"error": "Assistant not configured."}), 503
        except AssistantBusyError:
            return jsonify({"error": "Assistant is busy, try again."}), 503
        except Exception:  # noqa: BLE001
            app.logger.exception("Assistant chat failed")
            return jsonify({"error": "Assistant is busy, try again."}), 503

    return app


app = create_app()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Run the Security Posture Dashboard web server.")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=int(os.environ.get("PORT", "5000")), help="Bind port (default: 5000)")
    args = parser.parse_args()
    _warn_if_exposed_without_auth(args.host, os.environ.get("POSTURE_API_KEY") or None)
    app.run(host=args.host, port=args.port, debug=False, threaded=True)
