"""The ``get_patch_status`` orchestration (SPEC §1.3).

Patch verdicts are pure and shared across providers: a provider supplies VM
rows (``Provider.list_resources``) and per-VM assessment summaries from the ARG
``patchassessmentresources`` table (``Provider.list_patch_assessments``), and
these functions join them — so the *same* mapping serves mock and live modes.

Honesty model (same as ``check_compliance``): every finding carries
``source="arg"`` and honest ``evidence``, and a VM whose posture cannot be
trusted is ``not_evaluable`` — never a fabricated ``current``:

- deallocated/stopped VM: Azure Update Manager cannot assess a stopped VM
  (power state read from the VM's own ARG row,
  ``properties.extended.instanceView.powerState``);
- no assessment row: Update Manager never assessed the VM.

For ``not_evaluable`` rows ``pendingUpdateCount`` is ``None`` — unknown ≠ zero.
"""

from __future__ import annotations

from typing import Literal, get_args

from fastmcp.exceptions import ToolError

from compliance import SOURCE_ARG, VM_TYPE
from providers.base import PatchAssessmentRow, PatchStatusResult, Provider, ResourceRow

Severity = Literal["critical", "security", "all"]
SEVERITIES: tuple[str, ...] = get_args(Severity)

PatchStatusFilter = Literal["pending", "current", "not_evaluable", "all"]
PATCH_STATUS_FILTERS: tuple[str, ...] = get_args(PatchStatusFilter)

# Which assessment classifications count toward each severity; None = all of
# them. "security" includes "critical" (a critical update is a security update).
_SEVERITY_CLASSIFICATIONS: dict[str, tuple[str, ...] | None] = {
    "critical": ("critical",),
    "security": ("critical", "security"),
    "all": None,
}

# Power-state codes in which Update Manager cannot assess the VM.
_UNASSESSABLE_POWER_CODES = {"powerstate/deallocated", "powerstate/stopped"}


def _power_state(row: ResourceRow) -> str:
    """The VM's power-state code from its ARG row ("" when not exposed)."""
    extended = row["properties"].get("extended") or {}
    instance_view = extended.get("instanceView") or {}
    power_state = instance_view.get("powerState") or {}
    return power_state.get("code") or ""


def _in_scope(row: ResourceRow, scope: str | None) -> bool:
    """Scope matches as a case-insensitive substring of the ARG resource ID.

    Same semantics as ``check_compliance`` (SPEC §1.1): the ID embeds the
    subscription id, resource group, and resource name.
    """
    return scope is None or scope.lower() in row["id"].lower()


def _evaluate(
    vm: ResourceRow, assessment: PatchAssessmentRow | None, severity: str
) -> tuple[str, int | None, list[str], str]:
    """Return ``(status, pendingUpdateCount, classifications, evidence)`` for one VM.

    ``assessment=None`` means the VM has no row in ``patchassessmentresources``.
    A deallocated/stopped VM is ``not_evaluable`` even if a stale assessment row
    exists — Azure cannot re-assess it, so the posture cannot be trusted.
    """
    power = _power_state(vm)
    if power.lower() in _UNASSESSABLE_POWER_CODES:
        return (
            "not_evaluable",
            None,
            [],
            f"VM power state is {power}; Azure Update Manager cannot assess a "
            "stopped/deallocated VM, so patch posture is unknown "
            "(not reported as 'current').",
        )
    if assessment is None:
        return (
            "not_evaluable",
            None,
            [],
            "No patch assessment found for this VM in the ARG "
            "patchassessmentresources table (Update Manager assessment never "
            "ran, or periodic assessment is not configured), so patch posture "
            "is unknown (not reported as 'current').",
        )

    counts = assessment["availablePatchCountByClassification"]
    wanted = _SEVERITY_CLASSIFICATIONS[severity]
    relevant = {
        cls: n for cls, n in counts.items() if n and (wanted is None or cls in wanted)
    }
    total = sum(relevant.values())
    assessed_at = assessment["lastModifiedDateTime"]
    if total:
        summary = ", ".join(f"{cls}={n}" for cls, n in sorted(relevant.items()))
        return (
            "pending",
            total,
            sorted(relevant),
            f"ARG patch assessment (lastModified {assessed_at}) reports {total} "
            f"pending update(s) for severity '{severity}': {summary}.",
        )
    outside = sum(n for n in counts.values() if n)
    note = (
        f" ({outside} pending update(s) fall outside severity '{severity}'.)"
        if outside
        else ""
    )
    return (
        "current",
        0,
        [],
        f"ARG patch assessment (lastModified {assessed_at}) reports 0 pending "
        f"updates for severity '{severity}'." + note,
    )


def _os_type(vm: ResourceRow, assessment: PatchAssessmentRow | None) -> str:
    """OS type from the assessment when present, else from the VM's ARG row."""
    if assessment is not None and assessment["osType"]:
        return assessment["osType"]
    storage_profile = vm["properties"].get("storageProfile") or {}
    os_disk = storage_profile.get("osDisk") or {}
    return os_disk.get("osType") or ""


async def run_get_patch_status(
    provider: Provider,
    *,
    scope: str | None = None,
    severity: str = "all",
    status_filter: str = "pending",
) -> list[PatchStatusResult]:
    """Join VMs with their patch assessments and report verdicts (SPEC §1.3).

    Depends only on the ``Provider`` protocol, never on a concrete mode. Raises
    ``ToolError`` for an unknown ``severity`` or ``status_filter``.

    The default call (``status_filter="pending"``) answers "which VMs have
    pending updates?" and therefore *excludes* ``not_evaluable`` rows; those are
    reachable via ``status_filter="not_evaluable"`` (or ``"all"``).
    """
    if severity not in SEVERITIES:
        raise ToolError(
            f"Invalid severity {severity!r}. Valid values: {', '.join(SEVERITIES)}."
        )
    if status_filter not in PATCH_STATUS_FILTERS:
        raise ToolError(
            f"Invalid status_filter {status_filter!r}. "
            f"Valid values: {', '.join(PATCH_STATUS_FILTERS)}."
        )

    rows = await provider.list_resources()
    vms = [
        row
        for row in rows
        if row["type"].lower() == VM_TYPE and _in_scope(row, scope)
    ]
    assessments = {
        a["vmId"].lower(): a for a in await provider.list_patch_assessments()
    }

    results: list[PatchStatusResult] = []
    for vm in vms:
        assessment = assessments.get(vm["id"].lower())
        status, pending_count, classifications, evidence = _evaluate(
            vm, assessment, severity
        )
        if status_filter != "all" and status != status_filter:
            continue
        results.append(
            PatchStatusResult(
                vmId=vm["id"],
                name=vm["name"],
                resourceGroup=vm["resourceGroup"],
                subscriptionId=vm["subscriptionId"],
                osType=_os_type(vm, assessment),
                status=status,
                source=SOURCE_ARG,
                pendingUpdateCount=pending_count,
                classifications=classifications,
                evidence=evidence,
            )
        )
    return results
