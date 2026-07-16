"""Provider protocol and shared data shapes for the data layer (SPEC §2).

Tools depend only on the ``Provider`` protocol defined here, never on a concrete
mode (mock | live), so the same tool code serves both.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol, TypedDict, runtime_checkable


class ResourceRow(TypedDict):
    """An Azure-Resource-Graph-shaped resource row.

    Mirrors the columns a ``resources`` ARG query returns, plus the configuration
    needed to evaluate the compliance controls in ``compliance.py``.
    """

    id: str
    name: str
    # ARG returns lowercased types, e.g. "microsoft.compute/virtualmachines".
    type: str
    resourceGroup: str
    subscriptionId: str
    location: str
    tags: dict[str, str]
    properties: dict[str, Any]


class ComplianceResult(TypedDict):
    """One control evaluation against one resource (a ``check_compliance`` row).

    ``status`` is ``"pass" | "fail" | "not_evaluable"`` — the last meaning the
    signal needed to judge the control is not exposed by the data source, so no
    verdict is guessed (SPEC §1.1). ``source`` records which read-only data source
    produced the verdict: ``"arg" | "azure_policy" | "defender"``.
    """

    resourceId: str
    name: str
    type: str
    resourceGroup: str
    subscriptionId: str
    control: str
    status: str  # "pass" | "fail" | "not_evaluable"
    source: str  # "arg" | "azure_policy" | "defender"
    evidence: str
    remediation: str


class PolicyStateRow(TypedDict):
    """A policy-compliance state from the ARG ``policyresources`` table.

    Mirrors the fields a ``policyresources`` query projects for a policy state
    record (Azure Policy, including guest-configuration assignment results).
    Used to evaluate controls that are *not* determinable from a ``resources``
    row alone (e.g. ``guest_config_extension``; SPEC §1.1).
    """

    # The resource the assignment targets (ARG lowercases policystate IDs).
    resourceId: str
    policyAssignmentName: str
    policyDefinitionName: str
    complianceState: str  # e.g. "Compliant" | "NonCompliant"


class PatchAssessmentRow(TypedDict):
    """A per-VM patch-assessment summary from the ARG ``patchassessmentresources`` table.

    Mirrors the projection of a ``microsoft.compute/virtualmachines/
    patchassessmentresults`` record (Azure Update Manager assessment data).
    A VM with no row here has no assessment — which ``get_patch_status``
    reports as ``not_evaluable``, never as ``current`` (SPEC §1.3).
    """

    # The VM the assessment belongs to (lowercased, like policystate IDs).
    vmId: str
    osType: str  # e.g. "Windows" | "Linux"
    lastModifiedDateTime: str  # ISO-8601 timestamp of the assessment
    # ARG shape: {"critical": n, "security": n, "other": n, ...}.
    availablePatchCountByClassification: dict[str, int]


class PatchStatusResult(TypedDict):
    """One VM's patch verdict (a ``get_patch_status`` row; SPEC §1.3).

    ``status`` is ``"pending" | "current" | "not_evaluable"`` — the last meaning
    no trustworthy assessment exists (deallocated VM, or no assessment data), so
    nothing is guessed. ``pendingUpdateCount`` is ``None`` for ``not_evaluable``
    (unknown ≠ zero). ``source`` is always ``"arg"`` today (kept for consistency
    with ``check_compliance``).
    """

    vmId: str
    name: str
    resourceGroup: str
    subscriptionId: str
    osType: str
    status: str  # "pending" | "current" | "not_evaluable"
    source: str  # "arg"
    pendingUpdateCount: int | None
    classifications: list[str]
    evidence: str


class RoleAssignmentRow(TypedDict):
    """A role assignment from the ARG ``authorizationresources`` table.

    Mirrors the projection of a ``microsoft.authorization/roleassignments``
    record (role name joined from ``roledefinitions``). ARG stores only the
    principal's GUID — it cannot say whether that principal still exists; that
    is resolved separately (SPEC §1.4).
    """

    roleAssignmentId: str
    roleDefinitionName: str
    principalId: str
    # ARG capitalizes these: "User" | "Group" | "ServicePrincipal".
    principalType: str
    scope: str


@dataclass(frozen=True)
class PrincipalResolution:
    """Outcome of resolving principal existence against the directory (SPEC §1.4).

    ``existing`` holds (lowercased) ids positively confirmed present;
    ``missing`` holds ids positively confirmed gone — only a definitive
    directory not-found lands here, because ``missing`` is what turns an
    assignment into an ``orphaned`` verdict. A requested id in *neither* set
    could not be resolved (``unresolved_reason`` says why), which
    ``find_orphaned_rbac`` reports as ``not_evaluable`` — never as orphaned.
    """

    existing: frozenset[str] = frozenset()
    missing: frozenset[str] = frozenset()
    unresolved_reason: str = ""


class RbacResult(TypedDict):
    """One role-assignment verdict (a ``find_orphaned_rbac`` row; SPEC §1.4).

    ``status`` is ``"orphaned" | "active" | "not_evaluable"`` — ``orphaned``
    only when the directory positively confirmed the principal is gone.
    ``source`` is ``"graph"``: the directory is the signal that decides (or
    would decide) the verdict; ``evidence`` records both steps (the ARG
    assignment and how existence was — or was not — determined).
    """

    roleAssignmentId: str
    roleDefinitionName: str
    principalId: str
    principalType: str
    scope: str
    status: str  # "orphaned" | "active" | "not_evaluable"
    source: str  # "graph"
    evidence: str


class QueryResultRow(TypedDict):
    """ARG-shaped projection returned by ``query_resources`` (SPEC §1.2)."""

    id: str
    name: str
    type: str
    location: str
    resourceGroup: str
    tags: dict[str, str]
    subscriptionId: str


@dataclass(frozen=True)
class ResourceFilter:
    """Structured, read-only filter for ``query_resources`` (SPEC §1.2).

    All set fields combine with AND. ``limit`` of ``None`` means no cap. The mock
    provider applies this in Python; the live provider pushes it into KQL. The
    two are equivalent (see the opt-in contract test).
    """

    resource_type: str | None = None
    location: str | None = None
    tag_filters: dict[str, str] | None = None
    name_contains: str | None = None
    limit: int | None = None


@runtime_checkable
class Provider(Protocol):
    """Read-only data source backing the tools (SPEC §2)."""

    async def list_resources(
        self, resource_filter: ResourceFilter | None = None
    ) -> list[ResourceRow]:
        """Return ARG-shaped rows, optionally filtered.

        ``resource_filter=None`` returns everything in scope (used by tools that
        do their own filtering, e.g. check_compliance).
        """
        ...

    async def list_guest_config_states(self) -> list[PolicyStateRow]:
        """Return guest-configuration policy states from ``policyresources``.

        Backs the ``guest_config_extension`` control, whose posture is not in the
        ``resources`` row. An empty list means no guest-config policy data exists
        (e.g. nothing assigned), which the control reports as ``not_evaluable``
        rather than ``pass`` (SPEC §1.1).
        """
        ...

    async def list_patch_assessments(self) -> list[PatchAssessmentRow]:
        """Return per-VM patch-assessment summaries from ``patchassessmentresources``.

        Backs ``get_patch_status``. A VM absent from this list has no assessment
        data (Update Manager never ran / not onboarded), which the tool reports
        as ``not_evaluable`` rather than ``current`` (SPEC §1.3).
        """
        ...

    async def list_role_assignments(self) -> list[RoleAssignmentRow]:
        """Return role assignments from the ARG ``authorizationresources`` table.

        Backs ``find_orphaned_rbac`` step 1 (SPEC §1.4). Assignment rows alone
        can never prove an orphan — existence is resolved separately via
        ``resolve_principal_existence``.
        """
        ...

    async def resolve_principal_existence(
        self, principal_ids: list[str]
    ) -> PrincipalResolution:
        """Resolve which principals still exist in the directory (SPEC §1.4 step 2).

        Ids in neither ``existing`` nor ``missing`` could not be resolved and
        must surface as ``not_evaluable`` — a resolution failure (no Graph
        permission, directory unreachable) is never treated as an orphan.
        """
        ...
