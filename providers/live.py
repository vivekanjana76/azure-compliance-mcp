"""Live Azure Resource Graph provider (SPEC §2).

Implements ``list_resources`` against Azure Resource Graph (ARG) via
``azure-mgmt-resourcegraph``, authenticating with ``DefaultAzureCredential``
(``azure-identity``). Queries are strictly read-only.

When a ``ResourceFilter`` is supplied, the filter is pushed *into* the KQL query
(``where`` clauses + ``take``) rather than fetched-then-filtered, so large
tenants stay cheap. ARG has no bind-parameter mechanism, so every user-supplied
value is encoded as an escaped KQL string literal via ``_kql_str`` — never
concatenated raw — which prevents query injection. (ARG is a read-only query API
regardless, so there is no mutation surface.)

The Azure SDK clients are synchronous, so calls run in a worker thread. Heavy
imports (azure.*, httpx) are deferred to first use so importing this module —
and constructing ``LiveProvider`` — stays cheap and credential-free.

For ``find_orphaned_rbac`` (SPEC §1.4) the provider also resolves principal
existence against Microsoft Graph (``directoryObjects/getByIds``) using the
same ``DefaultAzureCredential`` — read-only, and any resolution failure yields
unresolved ids (→ ``not_evaluable``), never a guessed orphan.
"""

from __future__ import annotations

import asyncio
from typing import Any

from providers.base import (
    PatchAssessmentRow,
    PolicyStateRow,
    PrincipalResolution,
    ResourceFilter,
    ResourceRow,
    RoleAssignmentRow,
)

_PROJECT = (
    "| project id, name, type, location, resourceGroup, "
    "subscriptionId, tags, properties"
)

_PAGE_SIZE = 1000

# Guest-configuration policies are categorized "Guest Configuration" in Azure
# Policy; their compliance shows up in the `policyresources` policystates table.
_GUEST_CONFIG_CATEGORY = "Guest Configuration"

# The per-VM assessment *summary* type in `patchassessmentresources`; the same
# table also holds per-update `.../softwarepatches` child rows, which the type
# filter excludes.
_PATCH_ASSESSMENT_TYPE = "microsoft.compute/virtualmachines/patchassessmentresults"

# Role assignments and role definitions both live in `authorizationresources`.
_ROLE_ASSIGNMENT_TYPE = "microsoft.authorization/roleassignments"
_ROLE_DEFINITION_TYPE = "microsoft.authorization/roledefinitions"

# Microsoft Graph endpoints for principal-existence resolution (SPEC §1.4
# step 2). getByIds returns only the objects that exist: an id omitted from a
# *successful* response is positively gone. One POST, max 1000 ids per call.
_GRAPH_SCOPE = "https://graph.microsoft.com/.default"
_GRAPH_GET_BY_IDS_URL = "https://graph.microsoft.com/v1.0/directoryObjects/getByIds"
_GRAPH_GET_BY_IDS_MAX = 1000


def _kql_str(value: str) -> str:
    """Encode an arbitrary string as a safe, double-quoted KQL string literal.

    Backslashes and quotes are escaped, so the value can only ever be read as a
    literal — it cannot break out into query syntax.
    """
    escaped = (
        value.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\n", "\\n")
        .replace("\r", "\\r")
        .replace("\t", "\\t")
    )
    return f'"{escaped}"'


def _build_query(resource_filter: ResourceFilter | None) -> str:
    """Build the read-only ARG KQL query, pushing the filter down."""
    lines = ["resources"]
    if resource_filter is not None:
        rf = resource_filter
        if rf.resource_type is not None:
            lines.append(f"| where type =~ {_kql_str(rf.resource_type)}")
        if rf.location is not None:
            lines.append(f"| where location =~ {_kql_str(rf.location)}")
        if rf.name_contains is not None:
            lines.append(f"| where name contains {_kql_str(rf.name_contains)}")
        if rf.tag_filters:
            for key, value in rf.tag_filters.items():
                lines.append(f"| where tags[{_kql_str(key)}] == {_kql_str(value)}")
    lines.append(_PROJECT)
    if resource_filter is not None and resource_filter.limit is not None:
        # Deterministic order so `take` truncation matches the mock provider.
        lines.append("| order by tolower(id) asc")
        lines.append(f"| take {int(resource_filter.limit)}")
    return "\n".join(lines)


def _build_guest_config_query() -> str:
    """Build the read-only ARG ``policyresources`` query for guest-config states.

    Takes no user input, but the one literal (the policy category) is still
    encoded via ``_kql_str`` to keep the same escaping discipline as the
    ``resources`` query — there is no way for a value to become query syntax.
    The query projects flat columns so ``_to_policy_state_row`` reads top-level
    keys rather than nested ``properties``.
    """
    return "\n".join(
        [
            "policyresources",
            '| where type =~ "microsoft.policyinsights/policystates"',
            f"| where properties.policyDefinitionCategory =~ {_kql_str(_GUEST_CONFIG_CATEGORY)}",
            "| project resourceId = tolower(tostring(properties.resourceId)),"
            " policyAssignmentName = tostring(properties.policyAssignmentName),"
            " policyDefinitionName = tostring(properties.policyDefinitionName),"
            " complianceState = tostring(properties.complianceState)",
        ]
    )


def _build_patch_assessment_query() -> str:
    """Build the read-only ARG ``patchassessmentresources`` query (SPEC §1.3).

    Takes no user input, but the one literal (the assessment type) is still
    encoded via ``_kql_str`` — the same escaping discipline as every other
    query, so no value can become query syntax. The `where` keeps only the
    per-VM assessment summaries (dropping per-update ``softwarepatches`` child
    rows), and the assessment id (``.../<vm>/patchAssessmentResults/latest``)
    is trimmed to the owning VM's id.
    """
    return "\n".join(
        [
            "patchassessmentresources",
            f"| where type =~ {_kql_str(_PATCH_ASSESSMENT_TYPE)}",
            '| project vmId = tostring(split(tolower(id), "/patchassessmentresults/")[0]),'
            " osType = tostring(properties.osType),"
            " lastModifiedDateTime = tostring(properties.lastModifiedDateTime),"
            " availablePatchCountByClassification ="
            " properties.availablePatchCountByClassification",
        ]
    )


def _to_patch_assessment_row(item: dict[str, Any]) -> PatchAssessmentRow:
    """Normalize one projected ``patchassessmentresources`` record.

    Classification counts arrive as a dynamic ARG bag; only numeric entries are
    kept (as ints), so a malformed record can never masquerade as a count.
    """
    raw_counts = item.get("availablePatchCountByClassification") or {}
    counts: dict[str, int] = {}
    if isinstance(raw_counts, dict):
        for key, value in raw_counts.items():
            if isinstance(value, (int, float)) and not isinstance(value, bool):
                counts[str(key)] = int(value)
    return PatchAssessmentRow(
        vmId=(item.get("vmId") or "").lower(),
        osType=item.get("osType") or "",
        lastModifiedDateTime=item.get("lastModifiedDateTime") or "",
        availablePatchCountByClassification=counts,
    )


def _build_role_assignments_query() -> str:
    """Build the read-only ARG ``authorizationresources`` query (SPEC §1.4 step 1).

    Takes no user input, but both type literals are still encoded via
    ``_kql_str`` (same escaping discipline). Role assignments carry only a
    ``roleDefinitionId``, so the human-readable role name is left-joined from
    the ``roledefinitions`` rows in the same table, keyed on the definition's
    trailing GUID (built-in definitions repeat per subscription, hence the
    ``take_any`` dedupe). A missing name leaves ``roleDefinitionName`` empty —
    it never affects the verdict.
    """
    return "\n".join(
        [
            "authorizationresources",
            f"| where type =~ {_kql_str(_ROLE_ASSIGNMENT_TYPE)}",
            "| extend roleDefGuid ="
            ' tolower(extract(@"([^/]+)$", 1, tostring(properties.roleDefinitionId)))',
            "| join kind=leftouter (",
            "    authorizationresources",
            f"    | where type =~ {_kql_str(_ROLE_DEFINITION_TYPE)}",
            '    | extend roleDefGuid = tolower(extract(@"([^/]+)$", 1, id))',
            "    | summarize roleDefinitionName ="
            " take_any(tostring(properties.roleName)) by roleDefGuid",
            ") on roleDefGuid",
            "| project roleAssignmentId = id,"
            " roleDefinitionName,"
            " principalId = tostring(properties.principalId),"
            " principalType = tostring(properties.principalType),"
            " scope = tostring(properties.scope)",
        ]
    )


def _to_role_assignment_row(item: dict[str, Any]) -> RoleAssignmentRow:
    """Normalize one projected ``authorizationresources`` record."""
    return RoleAssignmentRow(
        roleAssignmentId=item.get("roleAssignmentId", "") or "",
        roleDefinitionName=item.get("roleDefinitionName", "") or "",
        principalId=item.get("principalId", "") or "",
        principalType=item.get("principalType", "") or "",
        scope=item.get("scope", "") or "",
    )


def _to_policy_state_row(item: dict[str, Any]) -> PolicyStateRow:
    """Normalize one projected ``policyresources`` record into a ``PolicyStateRow``."""
    return PolicyStateRow(
        resourceId=item.get("resourceId", "") or "",
        policyAssignmentName=item.get("policyAssignmentName", "") or "",
        policyDefinitionName=item.get("policyDefinitionName", "") or "",
        complianceState=item.get("complianceState", "") or "",
    )


def _to_resource_row(item: dict[str, Any]) -> ResourceRow:
    """Normalize one ARG object-array record into a ``ResourceRow``."""
    return ResourceRow(
        id=item.get("id", ""),
        name=item.get("name", ""),
        type=(item.get("type") or "").lower(),
        resourceGroup=item.get("resourceGroup", "") or "",
        subscriptionId=item.get("subscriptionId", "") or "",
        location=item.get("location", "") or "",
        tags=item.get("tags") or {},
        properties=item.get("properties") or {},
    )


class LiveProvider:
    """``Provider`` backed by Azure Resource Graph (+ Microsoft Graph for §1.4)."""

    def __init__(self) -> None:
        self._client: Any | None = None
        self._credential: Any | None = None

    def _ensure_credential(self) -> Any:
        if self._credential is None:
            from azure.identity import DefaultAzureCredential

            self._credential = DefaultAzureCredential()
        return self._credential

    def _ensure_client(self) -> Any:
        if self._client is None:
            from azure.mgmt.resourcegraph import ResourceGraphClient

            self._client = ResourceGraphClient(self._ensure_credential())
        return self._client

    def _get_graph_token(self) -> str:
        """Acquire a Microsoft Graph token from the same DefaultAzureCredential."""
        return self._ensure_credential().get_token(_GRAPH_SCOPE).token

    async def list_resources(
        self, resource_filter: ResourceFilter | None = None
    ) -> list[ResourceRow]:
        query = _build_query(resource_filter)
        items = await asyncio.to_thread(self._run_query_sync, query)
        return [_to_resource_row(item) for item in items]

    async def list_guest_config_states(self) -> list[PolicyStateRow]:
        query = _build_guest_config_query()
        items = await asyncio.to_thread(self._run_query_sync, query)
        return [_to_policy_state_row(item) for item in items]

    async def list_patch_assessments(self) -> list[PatchAssessmentRow]:
        query = _build_patch_assessment_query()
        items = await asyncio.to_thread(self._run_query_sync, query)
        return [_to_patch_assessment_row(item) for item in items]

    async def list_role_assignments(self) -> list[RoleAssignmentRow]:
        query = _build_role_assignments_query()
        items = await asyncio.to_thread(self._run_query_sync, query)
        return [_to_role_assignment_row(item) for item in items]

    async def resolve_principal_existence(
        self, principal_ids: list[str]
    ) -> PrincipalResolution:
        """Resolve principal existence via Microsoft Graph getByIds (SPEC §1.4).

        Uses the shared ``DefaultAzureCredential`` for a Graph token and calls
        ``directoryObjects/getByIds`` directly over HTTPS (read-only; no extra
        Graph SDK dependency). Any failure — token acquisition, a 401/403
        (missing directory-read permission such as Directory.Read.All), or an
        unreachable endpoint — returns *every* requested id as unresolved with
        the exact reason, including ids from chunks that had already succeeded:
        a partial directory view must never classify a principal as missing.
        """
        requested = sorted({pid.lower() for pid in principal_ids if pid})
        if not requested:
            return PrincipalResolution()

        try:
            token = await asyncio.to_thread(self._get_graph_token)
        except Exception as exc:
            return PrincipalResolution(
                unresolved_reason=(
                    "could not acquire a Microsoft Graph token via "
                    f"DefaultAzureCredential ({type(exc).__name__}: {exc})"
                )
            )

        import httpx

        found: set[str] = set()
        try:
            async with httpx.AsyncClient(timeout=30.0) as client:
                for start in range(0, len(requested), _GRAPH_GET_BY_IDS_MAX):
                    chunk = requested[start : start + _GRAPH_GET_BY_IDS_MAX]
                    response = await client.post(
                        _GRAPH_GET_BY_IDS_URL,
                        json={"ids": chunk},
                        headers={"Authorization": f"Bearer {token}"},
                    )
                    if response.status_code in (401, 403):
                        return PrincipalResolution(
                            unresolved_reason=(
                                f"Microsoft Graph returned HTTP {response.status_code} "
                                "for directoryObjects/getByIds — directory-read "
                                "permission (e.g. Directory.Read.All) unavailable"
                            )
                        )
                    response.raise_for_status()
                    found.update(
                        str(obj.get("id", "")).lower()
                        for obj in response.json().get("value", [])
                    )
        except httpx.HTTPError as exc:
            return PrincipalResolution(
                unresolved_reason=(
                    "Microsoft Graph directoryObjects/getByIds failed "
                    f"({type(exc).__name__}: {exc})"
                )
            )

        # Every chunk succeeded: ids Graph did not return are positively gone.
        return PrincipalResolution(
            existing=frozenset(found & set(requested)),
            missing=frozenset(set(requested) - found),
        )

    def _run_query_sync(self, query: str) -> list[dict[str, Any]]:
        """Run one read-only ARG query, paging through every result.

        Works for any ARG table (``resources``, ``policyresources``, …); the
        query string decides the table.
        """
        from azure.mgmt.resourcegraph.models import (
            QueryRequest,
            QueryRequestOptions,
            ResultFormat,
        )

        client = self._ensure_client()
        items: list[dict[str, Any]] = []
        skip_token: str | None = None
        while True:
            options = QueryRequestOptions(
                result_format=ResultFormat.OBJECT_ARRAY,
                top=_PAGE_SIZE,
                skip_token=skip_token,
                # Query across all subscriptions the credential can reach.
                allow_partial_scopes=True,
            )
            request = QueryRequest(query=query, options=options)
            response = client.resources(request)
            items.extend(response.data or [])
            skip_token = getattr(response, "skip_token", None)
            if not skip_token:
                break
        return items
