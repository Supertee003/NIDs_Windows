"""Shared fixtures for the live integration proofs.

The two E6 modules both need the sensor pinned to the loopback adapter. Binding
per module meant two bind/restore cycles in one run, and a single slow supervisor
rebind left the second module testing a host whose sensor was not pushing. One
session-scoped binding is bound and restored once, and the fixture refuses to
hand over until a probe frame from this process actually reaches the pipeline.
"""
from __future__ import annotations

import pytest

from loopback_attribution import loopback_binding


@pytest.fixture(scope="session")
def loopback_sensor():
    with loopback_binding():
        yield
