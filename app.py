"""Lightweight Flask API serving the posture dashboard and scan endpoints."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
from typing import Any

from flask import Flask, Response, jsonify, request, send_from_directory

from scanner import AuthorizationRequiredError, InvalidTargetError
from scanner.db import delete_scan, get_scan, init_db, list_scans
from scanner.runner import render_markdown_report, run_scan

BASE_DIR = Path(__file__).resolve().parent
WEB_DIR = BASE_DIR / "web"


def create_app(db_path: str | None = None) -> Flask:
    """Create and configure the Flask dashboard and API application."""
    app = Flask(__name__, static_folder=str(WEB_DIR), static_url_path="")
    resolved_db = db_path or os.environ.get("POSTURE_DB_PATH") or None
    init_db(resolved_db)

    @app.get("/")
    def serve_index() -> Response:
        return send_from_directory(WEB_DIR, "index.html")

    @app.get("/api/health")
    def health() -> Response:
        return jsonify({"status": "ok"})

    @app.post("/api/scan")
    def trigger_scan() -> tuple[Response, int] | Response:
        payload: dict[str, Any] = request.get_json(silent=True) or {}
        target = str(payload.get("target") or "").strip()
        authorized = payload.get("authorized") is True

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
            )
            return jsonify(result), 200
        except (AuthorizationRequiredError, InvalidTargetError) as exc:
            return jsonify({"error": str(exc)}), 400
        except Exception as exc:  # noqa: BLE001
            return jsonify({"error": f"Scan failed: {exc}"}), 500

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
        deleted = delete_scan(scan_id, db_path=resolved_db)
        if not deleted:
            return jsonify({"error": f"Scan #{scan_id} not found."}), 404
        return jsonify({"deleted": True, "scan_id": scan_id})

    return app


app = create_app()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Run the Security Posture Dashboard web server.")
    parser.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=int(os.environ.get("PORT", "5000")), help="Bind port (default: 5000)")
    args = parser.parse_args()
    app.run(host=args.host, port=args.port, debug=False, threaded=True)
