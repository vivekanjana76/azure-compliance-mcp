"""azure-compliance-mcp — FastMCP server entrypoint.

Exposes read-only Azure compliance / infra-health tools. Tools depend only on
the Provider protocol (SPEC §2); the default provider is the offline mock, so
the server runs with zero Azure setup.

Run (local, stdio):   uv run server.py
Run (live tenant):    uv run server.py --mode live
Run (remote, HTTP):   uv run server.py --transport http
Inspect:              uv run fastmcp dev inspector server.py
"""

from __future__ import annotations

import argparse
from typing import Literal

from fastmcp import FastMCP

from compliance import ComplianceResult, run_check_compliance
from patching import run_get_patch_status
from providers import get_provider
from providers.base import PatchStatusResult, QueryResultRow, RbacResult
from query import run_query_resources
from rbac import run_find_orphaned_rbac

mcp = FastMCP("azure-compliance-mcp")

# Default to the offline mock provider (SPEC §2). `--mode` rebinds this in
# __main__ before the server starts; tools read it dynamically at call time.
_provider = get_provider("mock")

# Do NOT print() to stdout in stdio mode — logging must go to stderr only
# (see CLAUDE.md).


@mcp.tool
async def check_compliance(
    control: Literal[
        "guest_config_extension",
        "tls_min_1_2",
        "required_tags",
        "disk_encryption",
        "public_network_access",
    ]
    | None = None,
    status_filter: Literal["pass", "fail", "not_evaluable", "all"] = "fail",
    scope: str | None = None,
    resource_type: str | None = None,
) -> list[ComplianceResult]:
    """Evaluate named security/governance controls and report where each verdict came from.

    Honest about provenance: every finding carries a `source`
    (`arg` | `azure_policy` | `defender`), and controls whose signal is not in
    the available data report `not_evaluable` rather than guessing. Most controls
    read the Azure Resource Graph `resources` row directly (no policy assignment
    required); `guest_config_extension` reads guest-config compliance from the
    ARG `policyresources` table and is `not_evaluable` when no policy is assigned.
    `disk_encryption` is partial — it confirms encryption-at-host from ARG but
    cannot see disk-level/ADE encryption, so a missing host-encryption signal is
    `not_evaluable`, not `fail`.

    Args:
        control: Optional. Omit this parameter entirely (or send JSON null)
            to check every applicable control — there is no sentinel string
            for "all controls". When provided, it must be exactly one of:
            guest_config_extension, tls_min_1_2, required_tags
            (env/owner/costCenter), disk_encryption, public_network_access.
        status_filter: Return only "fail" rows (default), only "pass" rows, only
            "not_evaluable" rows, or "all". The default ("fail") answers "what's
            actively non-compliant?" and excludes "not_evaluable".
        scope: Restrict to resources whose ARG resource ID contains this string
            (matches a subscription id, resource group, or resource name).
        resource_type: Restrict to a single ARG type, e.g.
            "microsoft.compute/virtualmachines".

    Returns:
        One row per (resource, applicable control), each with `status`, `source`,
        the observed `evidence`, and a copy-pasteable `remediation` hint.
    """
    return await run_check_compliance(
        _provider,
        control=control,
        status_filter=status_filter,
        scope=scope,
        resource_type=resource_type,
    )


@mcp.tool
async def query_resources(
    resource_type: str | None = None,
    location: str | None = None,
    tag_filters: dict[str, str] | None = None,
    name_contains: str | None = None,
    limit: int = 100,
) -> list[QueryResultRow]:
    """Look up resources with structured, read-only filters.

    All filters are combined with AND. Returns an ARG-shaped projection.

    Args:
        resource_type: ARG type to match exactly, e.g.
            "microsoft.storage/storageaccounts".
        location: Azure region to match exactly, e.g. "eastus".
        tag_filters: Tags that must all be present with the given values.
        name_contains: Case-insensitive substring the resource name must contain.
        limit: Maximum number of rows to return (default 100; must be >= 1).

    Returns:
        Rows of: id, name, type, location, resourceGroup, tags, subscriptionId.
    """
    return await run_query_resources(
        _provider,
        resource_type=resource_type,
        location=location,
        tag_filters=tag_filters,
        name_contains=name_contains,
        limit=limit,
    )


@mcp.tool
async def get_patch_status(
    scope: str | None = None,
    severity: Literal["critical", "security", "all"] = "all",
    status_filter: Literal["pending", "current", "not_evaluable", "all"] = "pending",
) -> list[PatchStatusResult]:
    """Report per-VM patch/update posture from Azure Resource Graph patch assessments.

    Honest about provenance: every finding carries `source="arg"` — verdicts
    come from the ARG `patchassessmentresources` table (Azure Update Manager
    assessment data), never inferred from resource properties alone. A VM whose
    posture cannot be trusted is `not_evaluable` — a deallocated/stopped VM
    (Azure cannot assess a stopped VM) or a VM with no assessment data — with
    `pendingUpdateCount` null (unknown, not zero), never a fake "current".

    Args:
        scope: Restrict to VMs whose ARG resource ID contains this string
            (matches a subscription id, resource group, or resource name).
        severity: Which update classifications count: "critical" (critical
            only), "security" (critical + security), or "all" (default).
        status_filter: Return only "pending" VMs (default), only "current",
            only "not_evaluable", or "all". The default answers "which VMs have
            pending updates?" and excludes "not_evaluable".

    Returns:
        One row per VM, each with `status` ("pending" | "current" |
        "not_evaluable"), `source`, `pendingUpdateCount` (null when
        not_evaluable), the pending `classifications`, and honest `evidence`.
    """
    return await run_get_patch_status(
        _provider,
        scope=scope,
        severity=severity,
        status_filter=status_filter,
    )


@mcp.tool
async def find_orphaned_rbac(
    scope: str | None = None,
    principal_type: Literal["user", "group", "servicePrincipal", "all"] = "all",
    status_filter: Literal["orphaned", "active", "not_evaluable", "all"] = "orphaned",
) -> list[RbacResult]:
    """Find role assignments whose principal no longer exists in the directory.

    Two-step and honest about it: assignments come from the ARG
    `authorizationresources` table, but ARG stores only the principal's GUID —
    whether that principal still exists is resolved separately against Entra ID
    via Microsoft Graph. `orphaned` is a *positive* finding (the directory
    definitively reported the principal gone). If existence cannot be resolved
    (no Graph directory-read permission, directory unreachable), the finding is
    `not_evaluable` with evidence naming the exact reason — never `orphaned` on
    a guess, since a false orphan invites deleting a live principal's access.
    Every finding carries `source="graph"` (the verdict-deciding signal).

    Args:
        scope: Restrict to assignments whose ARG id contains this string
            (matches a subscription id, resource group, resource name, or
            assignment GUID).
        principal_type: Restrict to one principal type ("user", "group",
            "servicePrincipal") or "all" (default).
        status_filter: Return only "orphaned" rows (default), only "active",
            only "not_evaluable", or "all". The default answers "which
            assignments point at principals that no longer exist?" and
            excludes "not_evaluable".

    Returns:
        One row per role assignment, each with `status` ("orphaned" | "active"
        | "not_evaluable"), `source`, and `evidence` recording both steps (the
        ARG assignment and how existence was — or was not — determined).
    """
    return await run_find_orphaned_rbac(
        _provider,
        scope=scope,
        principal_type=principal_type,
        status_filter=status_filter,
    )


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="azure-compliance-mcp",
        description="MCP server for Azure compliance & infra-health queries.",
    )
    parser.add_argument(
        "--mode",
        choices=["mock", "live"],
        default="mock",
        help="data provider: 'mock' (default, offline) or 'live' (Azure Resource Graph).",
    )
    parser.add_argument(
        "--transport",
        choices=["stdio", "http"],
        default="stdio",
        help="transport: 'stdio' (default, local) or 'http' (Streamable HTTP).",
    )
    parser.add_argument("--host", default="127.0.0.1", help="HTTP host (http only).")
    parser.add_argument("--port", type=int, default=8000, help="HTTP port (http only).")
    return parser.parse_args()


if __name__ == "__main__":
    args = _parse_args()
    # Rebind the module-level provider the tools read at call time.
    _provider = get_provider(args.mode)
    if args.transport == "http":
        mcp.run(transport="http", host=args.host, port=args.port)
    else:
        mcp.run()
