"""Tests for the get_patch_status tool (SPEC §1.3).

Covers the status_filter default (pending, excluding not_evaluable), the
severity filter, the two honest not_evaluable cases (deallocated VM, no
assessment data) with pendingUpdateCount null, and the source field — both
against the orchestration directly and through an in-memory FastMCP client.
"""

import asyncio

import pytest
from fastmcp import Client
from fastmcp.exceptions import ToolError

import server
from patching import run_get_patch_status
from providers.mock import MockProvider

# Expected mock verdicts under severity="all":
#   vm-web-prod-01   current        (assessment: zero pending counts)
#   vm-web-prod-02   pending        (security=5, other=3; critical=0)
#   vm-batch-dev-01  not_evaluable  (no assessment row)
#   vm-legacy-01     not_evaluable  (deallocated)
TOTAL_PENDING = 1
TOTAL_CURRENT = 1
TOTAL_NOT_EVALUABLE = 2
TOTAL_ALL = TOTAL_PENDING + TOTAL_CURRENT + TOTAL_NOT_EVALUABLE


def _run(**kwargs):
    return asyncio.run(run_get_patch_status(MockProvider(), **kwargs))


# --- status_filter behavior ---------------------------------------------------


def test_default_returns_only_pending():
    rows = _run()
    assert len(rows) == TOTAL_PENDING
    assert {r["status"] for r in rows} == {"pending"}
    assert rows[0]["name"] == "vm-web-prod-02"
    assert rows[0]["pendingUpdateCount"] == 8  # security=5 + other=3
    assert rows[0]["classifications"] == ["other", "security"]
    assert all(r["evidence"] for r in rows)


def test_default_excludes_not_evaluable():
    # "Which VMs have pending updates?" must not include unknowns (SPEC §1.3).
    rows = _run()
    assert all(r["status"] != "not_evaluable" for r in rows)


def test_status_filter_current():
    rows = _run(status_filter="current")
    assert [r["name"] for r in rows] == ["vm-web-prod-01"]
    assert rows[0]["pendingUpdateCount"] == 0
    assert rows[0]["classifications"] == []


def test_status_filter_not_evaluable():
    rows = _run(status_filter="not_evaluable")
    assert {r["name"] for r in rows} == {"vm-batch-dev-01", "vm-legacy-01"}
    # not_evaluable rows still explain themselves.
    assert all(r["evidence"] for r in rows)


def test_status_filter_all_returns_every_vm():
    rows = _run(status_filter="all")
    assert len(rows) == TOTAL_ALL
    assert {r["status"] for r in rows} == {"pending", "current", "not_evaluable"}


def test_statuses_partition_all():
    assert len(_run(status_filter="pending")) + len(
        _run(status_filter="current")
    ) + len(_run(status_filter="not_evaluable")) == len(_run(status_filter="all"))


# --- honesty: pendingUpdateCount is null when not_evaluable --------------------


def test_not_evaluable_pending_count_is_none_not_zero():
    rows = _run(status_filter="not_evaluable")
    assert rows  # both unknown VMs
    for r in rows:
        assert r["pendingUpdateCount"] is None  # unknown != 0
        assert r["classifications"] == []


def test_deallocated_vm_is_not_evaluable_with_power_state_evidence():
    rows = _run(status_filter="not_evaluable", scope="vm-legacy-01")
    assert len(rows) == 1
    row = rows[0]
    assert row["status"] == "not_evaluable"
    assert row["pendingUpdateCount"] is None
    assert "PowerState/deallocated" in row["evidence"]
    assert "cannot assess" in row["evidence"]


def test_never_assessed_vm_is_not_evaluable_with_arg_evidence():
    rows = _run(status_filter="not_evaluable", scope="vm-batch-dev-01")
    assert len(rows) == 1
    assert "patchassessmentresources" in rows[0]["evidence"]


# --- severity filter -----------------------------------------------------------


def test_severity_security_narrows_count_and_classifications():
    rows = _run(severity="security")
    assert [r["name"] for r in rows] == ["vm-web-prod-02"]
    assert rows[0]["pendingUpdateCount"] == 5  # critical(0) + security(5)
    assert rows[0]["classifications"] == ["security"]


def test_severity_critical_flips_pending_vm_to_current():
    # vm-web-prod-02 has zero critical updates, so under severity="critical"
    # nothing is pending...
    assert _run(severity="critical") == []
    # ...and the VM is honestly "current *for that severity*", with evidence
    # noting the updates that fall outside it.
    rows = _run(severity="critical", status_filter="current")
    by_name = {r["name"]: r for r in rows}
    assert set(by_name) == {"vm-web-prod-01", "vm-web-prod-02"}
    assert "outside severity 'critical'" in by_name["vm-web-prod-02"]["evidence"]


def test_severity_does_not_affect_not_evaluable():
    for severity in ("critical", "security", "all"):
        rows = _run(severity=severity, status_filter="not_evaluable")
        assert len(rows) == TOTAL_NOT_EVALUABLE


# --- source + row shape ---------------------------------------------------------


def test_every_row_is_arg_sourced():
    rows = _run(status_filter="all")
    assert len(rows) == TOTAL_ALL
    assert {r["source"] for r in rows} == {"arg"}


def test_os_type_populated_for_every_status():
    # From the assessment when present, from the VM's ARG row otherwise.
    rows = _run(status_filter="all")
    os_by_name = {r["name"]: r["osType"] for r in rows}
    assert os_by_name == {
        "vm-web-prod-01": "Linux",
        "vm-web-prod-02": "Windows",
        "vm-batch-dev-01": "Linux",  # no assessment: falls back to the VM row
        "vm-legacy-01": "Windows",  # deallocated: falls back to the VM row
    }


def test_only_vms_are_reported():
    rows = _run(status_filter="all")
    # 3 storage accounts exist in the fixture but patching is VM-only.
    assert len(rows) == TOTAL_ALL
    assert all(r["vmId"].lower().count("/virtualmachines/") == 1 for r in rows)


# --- scope filtering ------------------------------------------------------------


def test_scope_filters_to_resource_group():
    rows = _run(scope="rg-prod", status_filter="all")
    assert {r["name"] for r in rows} == {"vm-web-prod-01", "vm-web-prod-02"}
    assert all(r["resourceGroup"] == "rg-prod" for r in rows)


# --- invalid args raise ToolError ------------------------------------------------


def test_invalid_severity_raises_toolerror():
    with pytest.raises(ToolError, match="Invalid severity"):
        _run(severity="urgent")


def test_invalid_status_filter_raises_toolerror():
    with pytest.raises(ToolError, match="Invalid status_filter"):
        _run(status_filter="patched")


# --- in-memory FastMCP client ------------------------------------------------


def test_tool_registered():
    async def _list():
        async with Client(server.mcp) as client:
            return [t.name for t in await client.list_tools()]

    assert "get_patch_status" in asyncio.run(_list())


def test_client_default_call_returns_pending():
    async def _call():
        async with Client(server.mcp) as client:
            return await client.call_tool("get_patch_status", {})

    rows = asyncio.run(_call()).data
    assert len(rows) == TOTAL_PENDING
    assert {r.status for r in rows} == {"pending"}
    assert all(r.source == "arg" for r in rows)


def test_client_not_evaluable_has_null_pending_count():
    async def _call():
        async with Client(server.mcp) as client:
            return await client.call_tool(
                "get_patch_status", {"status_filter": "not_evaluable"}
            )

    rows = asyncio.run(_call()).data
    assert len(rows) == TOTAL_NOT_EVALUABLE
    for r in rows:
        assert r.status == "not_evaluable"
        assert r.pendingUpdateCount is None  # serialized as JSON null, never 0


def test_client_severity_filter():
    async def _call():
        async with Client(server.mcp) as client:
            return await client.call_tool("get_patch_status", {"severity": "security"})

    rows = asyncio.run(_call()).data
    assert [r.pendingUpdateCount for r in rows] == [5]
