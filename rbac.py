"""The ``find_orphaned_rbac`` orchestration (SPEC §1.4).

Verdicts are pure and shared across providers: a provider supplies ARG
``authorizationresources``-shaped role assignments
(``Provider.list_role_assignments``) and a directory-resolution outcome
(``Provider.resolve_principal_existence``), and these functions join them — so
the *same* mapping serves mock and live modes.

Honesty model (SPEC §1.4 — the crux): ``orphaned`` is a *positive* finding.
Only a principal the directory definitively reported gone yields ``orphaned``;
an id whose existence could not be resolved (no Graph permission, directory
unreachable) is ``not_evaluable`` with evidence naming the exact reason —
never an orphan on a guess, because a false "orphaned" invites deleting a live
principal's access.

Every finding carries ``source="graph"`` (the signal that decides, or would
decide, the verdict — per the §1.1 rule), and ``evidence`` records both steps:
the ARG assignment and how existence was (or was not) determined.
"""

from __future__ import annotations

from typing import Literal, get_args

from fastmcp.exceptions import ToolError

from providers.base import PrincipalResolution, Provider, RbacResult, RoleAssignmentRow

PrincipalType = Literal["user", "group", "servicePrincipal", "all"]
PRINCIPAL_TYPES: tuple[str, ...] = get_args(PrincipalType)

RbacStatusFilter = Literal["orphaned", "active", "not_evaluable", "all"]
RBAC_STATUS_FILTERS: tuple[str, ...] = get_args(RbacStatusFilter)

# The directory is what decides (or would decide) every verdict (SPEC §1.4).
SOURCE_GRAPH = "graph"


def _in_scope(assignment: RoleAssignmentRow, scope: str | None) -> bool:
    """Scope matches as a case-insensitive substring of the assignment's ARG id.

    The assignment id embeds its scope (``{scope}/providers/Microsoft.
    Authorization/roleAssignments/{guid}``), so one substring test covers the
    subscription id, resource group, resource name, and assignment GUID —
    the same semantics as the other tools.
    """
    return scope is None or scope.lower() in assignment["roleAssignmentId"].lower()


def _evaluate(
    assignment: RoleAssignmentRow, resolution: PrincipalResolution
) -> tuple[str, str]:
    """Return ``(status, evidence)`` for one assignment.

    An id in ``resolution.missing`` was *positively* confirmed gone (orphaned);
    an id in ``resolution.existing`` is present (active); an id in neither set
    could not be resolved (not_evaluable) — never treated as orphaned.
    """
    pid = assignment["principalId"].lower()
    ptype = assignment["principalType"] or "unknown type"
    if pid in resolution.existing:
        return (
            "active",
            "Assignment read from ARG authorizationresources; principal "
            f"{pid} ({ptype}) was found in the directory via Microsoft Graph.",
        )
    if pid in resolution.missing:
        return (
            "orphaned",
            "Assignment read from ARG authorizationresources; principal "
            f"{pid} ({ptype}) was not found in the directory (Microsoft Graph "
            "directoryObjects lookup returned no object for this id).",
        )
    reason = (
        resolution.unresolved_reason
        or "the directory lookup did not return a result for this principal"
    )
    return (
        "not_evaluable",
        "Assignment read from ARG authorizationresources; could not resolve "
        f"principal existence — {reason}.",
    )


async def run_find_orphaned_rbac(
    provider: Provider,
    *,
    scope: str | None = None,
    principal_type: str = "all",
    status_filter: str = "orphaned",
) -> list[RbacResult]:
    """Join role assignments with directory resolution and report verdicts.

    Depends only on the ``Provider`` protocol, never on a concrete mode. Raises
    ``ToolError`` for an unknown ``principal_type`` or ``status_filter``.

    The default call (``status_filter="orphaned"``) answers "which assignments
    point at principals that no longer exist?" and therefore *excludes*
    ``not_evaluable`` rows; those are reachable via
    ``status_filter="not_evaluable"`` (or ``"all"``).
    """
    if principal_type not in PRINCIPAL_TYPES:
        raise ToolError(
            f"Invalid principal_type {principal_type!r}. "
            f"Valid values: {', '.join(PRINCIPAL_TYPES)}."
        )
    if status_filter not in RBAC_STATUS_FILTERS:
        raise ToolError(
            f"Invalid status_filter {status_filter!r}. "
            f"Valid values: {', '.join(RBAC_STATUS_FILTERS)}."
        )

    assignments = [
        a
        for a in await provider.list_role_assignments()
        if _in_scope(a, scope)
        and (
            principal_type == "all"
            or a["principalType"].lower() == principal_type.lower()
        )
    ]
    if not assignments:
        return []

    # Resolve each distinct principal once, however many assignments it holds.
    principal_ids = sorted({a["principalId"] for a in assignments if a["principalId"]})
    resolution = await provider.resolve_principal_existence(principal_ids)

    results: list[RbacResult] = []
    for assignment in assignments:
        status, evidence = _evaluate(assignment, resolution)
        if status_filter != "all" and status != status_filter:
            continue
        results.append(
            RbacResult(
                roleAssignmentId=assignment["roleAssignmentId"],
                roleDefinitionName=assignment["roleDefinitionName"],
                principalId=assignment["principalId"],
                principalType=assignment["principalType"],
                scope=assignment["scope"],
                status=status,
                source=SOURCE_GRAPH,
                evidence=evidence,
            )
        )
    return results
