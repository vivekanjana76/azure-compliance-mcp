"""Tests for the find_orphaned_rbac tool (SPEC §1.4).

Covers the status_filter default (orphaned, excluding not_evaluable), the
principal_type filter, the source field, and — critically — that unresolvable
principal existence yields not_evaluable and NEVER orphaned, both per-principal
and when directory resolution is unavailable entirely. Runs against the
orchestration directly and through an in-memory FastMCP client.
"""

import asyncio

import pytest
from fastmcp import Client
from fastmcp.exceptions import ToolError

import server
from providers.base import PrincipalResolution
from providers.mock import MockProvider
from rbac import run_find_orphaned_rbac

# Expected mock verdicts (see providers/mock.py RBAC fixture):
#   Reader  rg-prod  User             active         (alice exists)
#   Contributor rg-prod ServicePrincipal orphaned     (SP deleted)
#   Owner   subscription Group        orphaned        (group deleted)
#   Reader  rg-dev   User             not_evaluable   (unresolvable)
TOTAL_ORPHANED = 2
TOTAL_ACTIVE = 1
TOTAL_NOT_EVALUABLE = 1
TOTAL_ALL = TOTAL_ORPHANED + TOTAL_ACTIVE + TOTAL_NOT_EVALUABLE


def _run(**kwargs):
    return asyncio.run(run_find_orphaned_rbac(MockProvider(), **kwargs))


# --- status_filter behavior ---------------------------------------------------


def test_default_returns_only_orphaned():
    rows = _run()
    assert len(rows) == TOTAL_ORPHANED
    assert {r["status"] for r in rows} == {"orphaned"}
    assert {r["principalType"] for r in rows} == {"ServicePrincipal", "Group"}
    assert all(r["evidence"] for r in rows)


def test_default_excludes_not_evaluable():
    # The actionable "what's orphaned?" call must not include unknowns.
    rows = _run()
    assert all(r["status"] != "not_evaluable" for r in rows)


def test_status_filter_active():
    rows = _run(status_filter="active")
    assert len(rows) == TOTAL_ACTIVE
    assert rows[0]["principalType"] == "User"
    assert "found in the directory" in rows[0]["evidence"]


def test_status_filter_not_evaluable():
    rows = _run(status_filter="not_evaluable")
    assert len(rows) == TOTAL_NOT_EVALUABLE
    assert "could not resolve principal existence" in rows[0]["evidence"]


def test_status_filter_all_returns_every_assignment():
    rows = _run(status_filter="all")
    assert len(rows) == TOTAL_ALL
    assert {r["status"] for r in rows} == {"orphaned", "active", "not_evaluable"}


def test_statuses_partition_all():
    assert len(_run(status_filter="orphaned")) + len(
        _run(status_filter="active")
    ) + len(_run(status_filter="not_evaluable")) == len(_run(status_filter="all"))


# --- the crux: unresolvable is never orphaned ----------------------------------


def test_unresolvable_principal_is_not_evaluable_never_orphaned():
    rows = _run(status_filter="all")
    unresolved = [r for r in rows if "could not resolve" in r["evidence"]]
    assert len(unresolved) == TOTAL_NOT_EVALUABLE
    for r in unresolved:
        assert r["status"] == "not_evaluable"
        assert r["status"] != "orphaned"
        # Evidence names the exact reason resolution was unavailable.
        assert "Directory.Read.All" in r["evidence"]


class _NoGraphProvider(MockProvider):
    """Mock whose directory resolution is entirely unavailable (no permission)."""

    async def resolve_principal_existence(self, principal_ids):
        return PrincipalResolution(
            unresolved_reason=(
                "Microsoft Graph returned HTTP 403 for directoryObjects/getByIds "
                "— directory-read permission (e.g. Directory.Read.All) unavailable"
            )
        )


def test_resolution_unavailable_yields_zero_orphans():
    # When Graph is unavailable, EVERY assignment must be not_evaluable —
    # the default call reports no orphans rather than guessing (SPEC §1.4).
    provider = _NoGraphProvider()
    orphaned = asyncio.run(run_find_orphaned_rbac(provider))
    assert orphaned == []
    rows = asyncio.run(run_find_orphaned_rbac(provider, status_filter="all"))
    assert len(rows) == TOTAL_ALL
    assert {r["status"] for r in rows} == {"not_evaluable"}
    assert all("HTTP 403" in r["evidence"] for r in rows)


# --- source + evidence record both steps ----------------------------------------


def test_every_row_is_graph_sourced():
    rows = _run(status_filter="all")
    assert {r["source"] for r in rows} == {"graph"}


def test_evidence_records_both_steps():
    # SPEC §1.4: evidence names the ARG assignment step and the resolution step.
    for r in _run(status_filter="all"):
        assert "authorizationresources" in r["evidence"]
        assert "directory" in r["evidence"] or "Graph" in r["evidence"]


# --- principal_type filter -------------------------------------------------------


def test_principal_type_service_principal():
    rows = _run(principal_type="servicePrincipal", status_filter="all")
    assert len(rows) == 1
    assert rows[0]["principalType"] == "ServicePrincipal"  # ARG capitalization
    assert rows[0]["status"] == "orphaned"


def test_principal_type_group():
    rows = _run(principal_type="group", status_filter="all")
    assert [r["status"] for r in rows] == ["orphaned"]
    assert rows[0]["roleDefinitionName"] == "Owner"


def test_principal_type_user_has_no_orphans():
    # Both User assignments are active / not_evaluable, so the default
    # (orphaned-only) call returns nothing for users.
    assert _run(principal_type="user") == []
    rows = _run(principal_type="user", status_filter="all")
    assert {r["status"] for r in rows} == {"active", "not_evaluable"}


# --- scope filtering --------------------------------------------------------------


def test_scope_filters_to_resource_group():
    rows = _run(scope="rg-prod", status_filter="all")
    assert len(rows) == 2
    assert all("rg-prod" in r["roleAssignmentId"] for r in rows)


def test_subscription_scope_assignment_included():
    # The orphaned Owner assignment sits at subscription scope, not in an RG.
    rows = _run(status_filter="all")
    owner = next(r for r in rows if r["roleDefinitionName"] == "Owner")
    assert owner["scope"].startswith("/subscriptions/")
    assert "/resourceGroups/" not in owner["scope"]


# --- invalid args raise ToolError --------------------------------------------------


def test_invalid_principal_type_raises_toolerror():
    with pytest.raises(ToolError, match="Invalid principal_type"):
        _run(principal_type="managedIdentity")


def test_invalid_status_filter_raises_toolerror():
    with pytest.raises(ToolError, match="Invalid status_filter"):
        _run(status_filter="deleted")


# --- in-memory FastMCP client -------------------------------------------------------


def test_tool_registered():
    async def _list():
        async with Client(server.mcp) as client:
            return [t.name for t in await client.list_tools()]

    assert "find_orphaned_rbac" in asyncio.run(_list())


def test_client_default_call_returns_orphaned():
    async def _call():
        async with Client(server.mcp) as client:
            return await client.call_tool("find_orphaned_rbac", {})

    rows = asyncio.run(_call()).data
    assert len(rows) == TOTAL_ORPHANED
    assert {r.status for r in rows} == {"orphaned"}
    assert all(r.source == "graph" for r in rows)


def test_client_not_evaluable_reachable_via_filter():
    async def _call():
        async with Client(server.mcp) as client:
            return await client.call_tool(
                "find_orphaned_rbac", {"status_filter": "not_evaluable"}
            )

    rows = asyncio.run(_call()).data
    assert len(rows) == TOTAL_NOT_EVALUABLE
    assert rows[0].status == "not_evaluable"
    assert "could not resolve" in rows[0].evidence


def test_client_principal_type_filter():
    async def _call():
        async with Client(server.mcp) as client:
            return await client.call_tool(
                "find_orphaned_rbac", {"principal_type": "group"}
            )

    rows = asyncio.run(_call()).data
    assert [r.principalType for r in rows] == ["Group"]
