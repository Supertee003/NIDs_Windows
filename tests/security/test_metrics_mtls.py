"""Tests for CONSOLE-MTLS-001 — mTLS posture of scripts/aegis_metrics.py."""
from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "scripts"))

import aegis_metrics  # noqa: E402


@pytest.fixture()
def scratch():
    """Equivalent to tmp_path, used because this host's Temp holds an
    inaccessible pytest-current junction that makes tmp_path teardown
    raise PermissionError (same workaround as tests/brain/test_hot_reload.py)."""
    name = tempfile.mkdtemp(prefix="aegis-mtls-")
    yield Path(name)
    shutil.rmtree(name, ignore_errors=True)


def test_build_ssl_context_requires_server_identity(scratch) -> None:
    with pytest.raises(Exception):
        aegis_metrics.build_ssl_context(
            str(scratch / "missing.pem"), str(scratch / "missing.key"), None)


def _openssl_available() -> bool:
    return shutil.which("openssl") is not None


def _make_certs(scratch: Path) -> dict[str, Path]:
    """Generate a tiny self-signed CA + server cert with openssl."""
    ca_key = scratch / "ca.key"
    ca_pem = scratch / "ca.pem"
    srv_key = scratch / "srv.key"
    srv_csr = scratch / "srv.csr"
    srv_pem = scratch / "srv.pem"
    common = ["-batch", "-nodes"]
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-keyout",
                    str(ca_key), "-out", str(ca_pem), "-subj", "/CN=AEGIS-Lab-CA",
                    *common], check=True, capture_output=True)
    subprocess.run(["openssl", "req", "-newkey", "rsa:2048", "-keyout",
                    str(srv_key), "-out", str(srv_csr), "-subj", "/CN=127.0.0.1",
                    *common], check=True, capture_output=True)
    subprocess.run(["openssl", "x509", "-req", "-in", str(srv_csr), "-CA",
                    str(ca_pem), "-CAkey", str(ca_key), "-CAcreateserial",
                    "-out", str(srv_pem), "-days", "1"], check=True,
                   capture_output=True)
    return {"ca": ca_pem, "srv": srv_pem, "key": srv_key}


@pytest.mark.skipif(not _openssl_available(),
                    reason="host-state precondition: openssl binary not on PATH")
def test_mtls_context_requires_client_certificate(scratch) -> None:
    import ssl

    certs = _make_certs(scratch)
    # mTLS context: verify_mode must be CERT_REQUIRED
    ctx = aegis_metrics.build_ssl_context(
        str(certs["srv"]), str(certs["key"]), str(certs["ca"]))
    assert ctx.verify_mode == ssl.CERT_REQUIRED

    # Plain TLS context (no CA): server auth only, client cert optional
    ctx2 = aegis_metrics.build_ssl_context(str(certs["srv"]), str(certs["key"]), None)
    assert ctx2.verify_mode != ssl.CERT_REQUIRED


def test_metrics_print_mode_unchanged() -> None:
    """--print stays byte-compatible (no TLS args needed)."""
    r = subprocess.run([sys.executable, str(REPO / "scripts" / "aegis_metrics.py"),
                        "--print"], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0
    assert "aegis_up" in r.stdout


def test_handler_hardening_posture() -> None:
    """HARDEN-METRICS-001: timeout, no fingerprint, strict paths."""
    assert aegis_metrics.MetricsHandler.timeout == 10
    assert aegis_metrics.MetricsHandler.sys_version == ""
    assert "AEGIS" == aegis_metrics.MetricsHandler.server_version
    # /metrics with a query string is NOT the same path — strict 404 keeps
    # cache-buster/query tricks from changing handler behavior
    import inspect

    src = inspect.getsource(aegis_metrics.MetricsHandler.do_GET)
    assert 'self.path == "/metrics"' in src
    assert "send_response(404)" in src
