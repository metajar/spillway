# SPDX-License-Identifier: Apache-2.0
"""Pytest fixtures providing isolated VPP instances for Spillway tests."""

from __future__ import annotations

import pytest

from vpp_harness import VPPInstance


@pytest.fixture(scope="session", params=["tm", "tss"], ids=["tuple-merge-on", "tuple-merge-off"])
def _vpp_dual_mode(request):
    """Session-scoped VPP instances for both TupleMerge (default) and plain TSS."""
    stanza = "tuple-merge on" if request.param == "tm" else "tuple-merge off"
    inst = VPPInstance(fastacl_stanza=stanza)
    inst.start()
    yield inst
    inst.stop()


@pytest.fixture()
def vpp(_vpp_dual_mode: VPPInstance):
    """Function-scoped view over both TupleMerge and plain TSS VPP instances."""
    _vpp_dual_mode.reset_fastacl()
    yield _vpp_dual_mode
    # Fail the test (not just the session) if VPP logged a sanitizer report
    # while it ran. No-op in normal (non-sanitizer) runs.
    _vpp_dual_mode.check_sanitizer_reports()


@pytest.fixture(scope="session")
def _vpp_tm_session():
    """Single session-scoped VPP instance with default settings (TupleMerge on)."""
    inst = VPPInstance()
    inst.start()
    yield inst
    inst.stop()


@pytest.fixture()
def vpp_default(_vpp_tm_session: VPPInstance):
    """Function-scoped VPP instance with default fastacl config (TupleMerge on)."""
    _vpp_tm_session.reset_fastacl()
    yield _vpp_tm_session
    _vpp_tm_session.check_sanitizer_reports()
