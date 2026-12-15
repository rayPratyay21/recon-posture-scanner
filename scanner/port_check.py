"""Bounded TCP connect check on common service ports with passive banner capture."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
import socket
from typing import Any

from scanner import MAX_WORKERS, PORT_TIMEOUT_SECONDS
from scanner.scorer import SENSITIVE_PORTS

COMMON_PORTS: dict[int, str] = {
    21: "FTP",
    22: "SSH",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
}

_BANNER_GREETING_PORTS = {21, 22, 25, 110, 143, 3306}


def _sanitize_banner(raw: bytes) -> str:
    text = raw.decode("utf-8", errors="replace")
    cleaned = "".join(ch if (32 <= ord(ch) < 127) else " " for ch in text)
    return " ".join(cleaned.split())[:160]


def _probe_single_port(hostname: str, port: int, timeout: float) -> dict[str, Any] | None:
    service = COMMON_PORTS[port]
    try:
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            banner = ""
            if port in _BANNER_GREETING_PORTS:
                sock.settimeout(min(1.0, timeout))
                try:
                    data = sock.recv(256)
                    if data:
                        banner = _sanitize_banner(data)
                except OSError:
                    banner = ""
            return {
                "port": port,
                "service": service,
                "state": "open",
                "banner": banner,
                "is_sensitive": port in SENSITIVE_PORTS,
            }
    except OSError:
        return None


def check_common_ports(hostname: str, timeout: float = PORT_TIMEOUT_SECONDS) -> dict[str, Any]:
    """Check the 14 bounded common service ports concurrently (max 10 workers)."""
    open_ports: list[dict[str, Any]] = []
    errors: list[str] = []

    try:
        socket.getaddrinfo(hostname, None)
    except OSError as exc:
        return {
            "checked_ports": sorted(COMMON_PORTS.keys()),
            "open_ports": [],
            "errors": [f"Host resolution failed: {exc}"],
        }

    with ThreadPoolExecutor(max_workers=min(MAX_WORKERS, len(COMMON_PORTS))) as pool:
        futures = {pool.submit(_probe_single_port, hostname, port, timeout): port for port in COMMON_PORTS}
        for future in as_completed(futures):
            try:
                res = future.result()
                if res is not None:
                    open_ports.append(res)
            except Exception as exc:  # noqa: BLE001
                errors.append(f"Port {futures[future]}: {exc}")

    open_ports.sort(key=lambda item: item["port"])
    return {
        "checked_ports": sorted(COMMON_PORTS.keys()),
        "open_ports": open_ports,
        "errors": errors,
    }
