#!/usr/bin/env python3
"""
aegis_metrics.py - AEGIS NIDS Prometheus Metrics Endpoint (Phase 13, UX-08)

Exposes AEGIS metrics in Prometheus text format on HTTP port 9100.
Reads from logs/aegis_core.ndjson and logs/blocked_ips.json to compute
real-time counters.

Metrics exposed:
  aegis_total_connections
  aegis_total_matches
  aegis_total_forwarded
  aegis_blocked_ips_count
  aegis_analyze_errors_total
  aegis_ruleset_version
  aegis_defcon_level
  aegis_session_count
  aegis_block_events_total
  aegis_match_events_total
  aegis_forward_events_total

Usage:
  python aegis_metrics.py                # Start HTTP server on 127.0.0.1:9100
  python aegis_metrics.py --port 9101   # Custom port (loopback only)
  python aegis_metrics.py --print       # Print metrics to stdout and exit

Bind posture (T1-NET-019): loopback only. The documented contract is
127.0.0.1:9100 (docs/runtime/COMPONENT_MATRIX.md, Operator Manual) and this
module refuses any non-loopback --host instead of silently exposing the
endpoint to the LAN.
"""

import argparse
import http.server
import json
import socketserver
import ssl
import sys
import time
from pathlib import Path
from collections import Counter

# ============================================================
# Configuration
# ============================================================

AEGIS_ROOT = Path(__file__).parent.parent
LOG_FILE = AEGIS_ROOT / "logs" / "aegis_core.ndjson"
BLOCKED_IPS_FILE = AEGIS_ROOT / "logs" / "blocked_ips.json"
METRICS_PORT = 9100


def read_metrics_from_logs() -> dict:
    """Parse logs/aegis_core.ndjson to compute metrics."""
    metrics = {
        "aegis_block_events_total": 0,
        "aegis_match_events_total": 0,
        "aegis_forward_events_total": 0,
        "aegis_session_count": 0,
        "aegis_analyze_errors_total": 0,
        "aegis_ruleset_version": 0,
        "aegis_last_event_ts_ms": 0,
    }

    if not LOG_FILE.exists():
        return metrics

    session_ids = set()
    ruleset_version = 0

    try:
        with open(LOG_FILE, 'r', encoding='utf-8') as f:
            for line in f:
                try:
                    event = json.loads(line.strip())
                except json.JSONDecodeError:
                    continue

                event_type = event.get("event", "")
                if event_type == "BLOCK":
                    metrics["aegis_block_events_total"] += 1
                elif event_type == "MATCH":
                    metrics["aegis_match_events_total"] += 1
                elif event_type == "FORWARD":
                    metrics["aegis_forward_events_total"] += 1

                sid = event.get("session_id")
                if sid:
                    session_ids.add(sid)

                rv = event.get("ruleset_version")
                if rv and rv > ruleset_version:
                    ruleset_version = rv

                ts = event.get("ts_ms", 0)
                if ts > metrics["aegis_last_event_ts_ms"]:
                    metrics["aegis_last_event_ts_ms"] = ts

        metrics["aegis_session_count"] = len(session_ids)
        metrics["aegis_ruleset_version"] = ruleset_version
    except OSError:
        pass

    return metrics


def read_blocked_ips_count() -> int:
    """Read logs/blocked_ips.json to get blocked IP count."""
    if not BLOCKED_IPS_FILE.exists():
        return 0
    try:
        data = json.loads(BLOCKED_IPS_FILE.read_text())
        return len(data) if isinstance(data, list) else 0
    except (json.JSONDecodeError, OSError):
        return 0


def generate_prometheus_metrics() -> str:
    """Generate Prometheus text format metrics."""
    m = read_metrics_from_logs()
    blocked_count = read_blocked_ips_count()

    lines = []
    # Header comments
    lines.append("# HELP aegis_block_events_total Total BLOCK events detected")
    lines.append("# TYPE aegis_block_events_total counter")
    lines.append(f"aegis_block_events_total {m['aegis_block_events_total']}")

    lines.append("")
    lines.append("# HELP aegis_match_events_total Total MATCH events detected")
    lines.append("# TYPE aegis_match_events_total counter")
    lines.append(f"aegis_match_events_total {m['aegis_match_events_total']}")

    lines.append("")
    lines.append("# HELP aegis_forward_events_total Total FORWARD events")
    lines.append("# TYPE aegis_forward_events_total counter")
    lines.append(f"aegis_forward_events_total {m['aegis_forward_events_total']}")

    lines.append("")
    lines.append("# HELP aegis_blocked_ips_count Currently blocked IPs")
    lines.append("# TYPE aegis_blocked_ips_count gauge")
    lines.append(f"aegis_blocked_ips_count {blocked_count}")

    lines.append("")
    lines.append("# HELP aegis_session_count Unique sessions observed")
    lines.append("# TYPE aegis_session_count gauge")
    lines.append(f"aegis_session_count {m['aegis_session_count']}")

    lines.append("")
    lines.append("# HELP aegis_ruleset_version Current ruleset version")
    lines.append("# TYPE aegis_ruleset_version gauge")
    lines.append(f"aegis_ruleset_version {m['aegis_ruleset_version']}")

    lines.append("")
    lines.append("# HELP aegis_last_event_timestamp_ms Timestamp of last event")
    lines.append("# TYPE aegis_last_event_timestamp_ms gauge")
    lines.append(f"aegis_last_event_timestamp_ms {m['aegis_last_event_ts_ms']}")

    lines.append("")
    lines.append("# HELP aegis_up AEGIS NIDS is running (1=up, 0=down)")
    lines.append("# TYPE aegis_up gauge")
    is_up = 1 if m['aegis_last_event_ts_ms'] > 0 else 0
    lines.append(f"aegis_up {is_up}")

    return "\n".join(lines) + "\n"


class MetricsHandler(http.server.BaseHTTPRequestHandler):
    """HTTP handler for /metrics endpoint."""

    # HARDEN-METRICS-001: per-request socket timeout — a slowloris client that
    # dribbles bytes must not pin the single-threaded accept loop.
    timeout = 10
    # HARDEN-METRICS-001: no server fingerprint in responses
    server_version = "AEGIS"
    sys_version = ""

    def do_GET(self):
        if self.path == "/metrics":
            # CONSOLE-MTLS-001: when the listener is mTLS-wrapped, the probe
            # that reached this handler already presented a client certificate
            # signed by the operator CA (ssl.CERT_REQUIRED at accept time).
            metrics = generate_prometheus_metrics()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; version=0.0.4")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Length", str(len(metrics)))
            self.end_headers()
            self.wfile.write(metrics.encode("utf-8"))
        elif self.path == "/":
            html = b"<html><body><h1>AEGIS NIDS Metrics</h1><p><a href='/metrics'>/metrics</a></p></body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Length", str(len(html)))
            self.end_headers()
            self.wfile.write(html)
        else:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()

    def log_message(self, format, *args):
        pass  # Suppress access log


def build_ssl_context(certfile: str, keyfile: str, client_ca: str | None):
    """CONSOLE-MTLS-001: build the server TLS context.

    certfile+keyfile always required. client_ca upgrades the listener from
    TLS (server auth only) to mTLS (client certificate REQUIRED, signed by
    the operator CA) — the no-auth posture ends there, honestly.
    Returns the context or raises a clear error for missing/invalid files.
    """
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(certfile=certfile, keyfile=keyfile)
    if client_ca is not None:
        ctx.load_verify_locations(cafile=client_ca)
        ctx.verify_mode = ssl.CERT_REQUIRED  # mTLS: no cert → handshake rejected
    return ctx


def main():
    parser = argparse.ArgumentParser(description="AEGIS NIDS Prometheus Metrics Endpoint")
    parser.add_argument("--port", type=int, default=METRICS_PORT, help="HTTP port (default: 9100)")
    parser.add_argument("--host", default="127.0.0.1",
                        help="Bind address, loopback only (default: 127.0.0.1)")
    parser.add_argument("--print", action="store_true", help="Print metrics and exit")
    parser.add_argument("--tls-certfile", default=None,
                        help="Server certificate PEM — enables HTTPS (with --tls-keyfile)")
    parser.add_argument("--tls-keyfile", default=None,
                        help="Server private key PEM — enables HTTPS (with --tls-certfile)")
    parser.add_argument("--tls-client-ca", default=None,
                        help="Operator CA PEM — REQUIRES client certificates (mTLS)")
    args = parser.parse_args()

    ssl_ctx = None
    if (args.tls_certfile is None) != (args.tls_keyfile is None):
        parser.error("--tls-certfile and --tls-keyfile must be given together")
    if args.tls_client_ca is not None and args.tls_certfile is None:
        parser.error("--tls-client-ca requires --tls-certfile/--tls-keyfile (mTLS needs a server identity too)")
    if args.tls_certfile is not None:
        ssl_ctx = build_ssl_context(args.tls_certfile, args.tls_keyfile, args.tls_client_ca)

    if args.host not in ("127.0.0.1", "localhost", "::1"):
        parser.error("refusing non-loopback bind address (loopback only: 127.0.0.1, localhost, ::1)")

    if args.print:
        print(generate_prometheus_metrics())
        return 0

    print(f"[METRICS] Serving Prometheus metrics on "
          f"{'' if ssl_ctx else 'http://'}" + f"{args.host}:{args.port}/metrics"
          + (" (mTLS: client certificate required)" if args.tls_client_ca else
             (" (TLS)" if ssl_ctx else "")))

    with socketserver.TCPServer((args.host, args.port), MetricsHandler) as httpd:
        if ssl_ctx is not None:
            httpd.socket = ssl_ctx.wrap_socket(httpd.socket, server_side=True)
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            print("\n[METRICS] Shutting down...")
            httpd.shutdown()

    return 0


if __name__ == "__main__":
    sys.exit(main())
