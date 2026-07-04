"""Seeded, synthetic, ARG-shaped data for offline use (SPEC §2).

The dataset is fixed and deterministic. ``properties`` are shaped like real Azure
Resource Graph rows (storage ``minimumTlsVersion`` / ``publicNetworkAccess``, VM
``securityProfile.encryptionAtHost``), so the *same* control-mapping logic in
``compliance.py`` runs for both mock and live (the cross-mode equivalence
discipline from #7).

Guest-configuration posture is *not* a ``resources`` field — extensions and
guest-config assignment results live elsewhere — so it is modeled separately as
``policyresources`` policy-state rows. VMs with no policy-state row surface as
``not_evaluable`` (never ``pass``), exactly as live mode behaves with no policy
assigned.

The fixture deliberately includes real gaps — an untagged VM, weak TLS, public
network access, host encryption off, and VMs with no guest-config policy data —
so every control returns a mix of pass / fail / not_evaluable.

Patch posture follows the same discipline (SPEC §1.3): assessment summaries are
modeled as separate ``patchassessmentresources``-shaped rows, and the fixture
covers all three verdicts — a current VM, a pending VM, a VM that was never
assessed, and a deallocated VM (both of the latter are not_evaluable).
"""

from __future__ import annotations

import copy

from providers.base import (
    PatchAssessmentRow,
    PolicyStateRow,
    ResourceFilter,
    ResourceRow,
)
from providers.filtering import apply_filter

SUBSCRIPTION_ID = "00000000-0000-0000-0000-000000000001"


def _vm_id(name: str, resource_group: str) -> str:
    return (
        f"/subscriptions/{SUBSCRIPTION_ID}/resourceGroups/{resource_group}"
        f"/providers/Microsoft.Compute/virtualMachines/{name}"
    )


def _vm(
    name: str,
    resource_group: str,
    location: str,
    tags: dict[str, str],
    encryption_at_host: bool,
    os_type: str = "Linux",
    power_state: str = "PowerState/running",
) -> ResourceRow:
    display = "VM " + power_state.split("/")[-1]
    return ResourceRow(
        id=_vm_id(name, resource_group),
        name=name,
        type="microsoft.compute/virtualmachines",
        resourceGroup=resource_group,
        subscriptionId=SUBSCRIPTION_ID,
        location=location,
        tags=tags,
        # ARG-faithful: encryption-at-host lives under securityProfile, the OS
        # under storageProfile.osDisk, and the power state under
        # extended.instanceView (the signal get_patch_status uses to report a
        # deallocated VM as not_evaluable).
        properties={
            "securityProfile": {"encryptionAtHost": encryption_at_host},
            "storageProfile": {"osDisk": {"osType": os_type}},
            "extended": {
                "instanceView": {
                    "powerState": {"code": power_state, "displayStatus": display}
                }
            },
        },
    )


def _storage(
    name: str,
    resource_group: str,
    location: str,
    tags: dict[str, str],
    min_tls_version: str,
    public_network_access: str,
) -> ResourceRow:
    return ResourceRow(
        id=(
            f"/subscriptions/{SUBSCRIPTION_ID}/resourceGroups/{resource_group}"
            f"/providers/Microsoft.Storage/storageAccounts/{name}"
        ),
        name=name,
        type="microsoft.storage/storageaccounts",
        resourceGroup=resource_group,
        subscriptionId=SUBSCRIPTION_ID,
        location=location,
        tags=tags,
        properties={
            "minimumTlsVersion": min_tls_version,
            "publicNetworkAccess": public_network_access,
        },
    )


# Seeded fixture. Comments note the intentional gaps each row exercises.
# Locations are deliberately spread across regions so query_resources location
# filtering is meaningful: eastus x3, westus x2, westeurope x2.
_MOCK_RESOURCES: list[ResourceRow] = [
    # Fully compliant prod VM (tags present, host encryption on; guest-config
    # Compliant via policyresources below). Patch-current: its assessment row
    # reports zero pending updates.
    _vm(
        "vm-web-prod-01",
        "rg-prod",
        "eastus",
        {"env": "prod", "owner": "alice", "costCenter": "CC-1001"},
        True,
        os_type="Linux",
    ),
    # Tagged, host encryption off (disk_encryption -> not_evaluable), and
    # guest-config NonCompliant via policyresources. Patch-pending: its
    # assessment row reports outstanding security/other updates.
    _vm(
        "vm-web-prod-02",
        "rg-prod",
        "eastus",
        {"env": "prod", "owner": "alice", "costCenter": "CC-1001"},
        False,
        os_type="Windows",
    ),
    # Partial tags (no owner/costCenter), host encryption on, NO guest-config
    # policy data (guest_config_extension -> not_evaluable) and NO patch
    # assessment row (get_patch_status -> not_evaluable: never assessed).
    _vm(
        "vm-batch-dev-01",
        "rg-dev",
        "westus",
        {"env": "dev"},
        True,
        os_type="Linux",
    ),
    # The untagged VM: zero tags, host encryption off, no guest-config policy
    # data — and DEALLOCATED, so get_patch_status reports not_evaluable (Azure
    # cannot assess a stopped VM), never a fake "current".
    _vm(
        "vm-legacy-01",
        "rg-shared",
        "westeurope",
        {},
        False,
        os_type="Windows",
        power_state="PowerState/deallocated",
    ),
    # Fully compliant storage account (all storage controls pass).
    _storage(
        "stprodassets01",
        "rg-prod",
        "eastus",
        {"env": "prod", "owner": "bob", "costCenter": "CC-2002"},
        "TLS1_2",
        "Disabled",
    ),
    # Tagged, but weak TLS and public network access enabled.
    _storage(
        "stdevscratch01",
        "rg-dev",
        "westus",
        {"env": "dev", "owner": "carol", "costCenter": "CC-3003"},
        "TLS1_0",
        "Enabled",
    ),
    # Partial tags, weak TLS, public access enabled (fails every applicable control).
    _storage(
        "stsharedlogs01",
        "rg-shared",
        "westeurope",
        {"owner": "dave"},
        "TLS1_1",
        "Enabled",
    ),
]


def _policy_state(
    name: str, resource_group: str, compliance_state: str
) -> PolicyStateRow:
    # ARG lowercases the resourceId on policystate records.
    return PolicyStateRow(
        resourceId=_vm_id(name, resource_group).lower(),
        policyAssignmentName="guest-config-baseline",
        policyDefinitionName="[Preview]: Audit machines with guest configuration baseline",
        complianceState=compliance_state,
    )


# Guest-configuration policy states (the ARG `policyresources` analogue). Only
# VMs with a row here are evaluable; the other two VMs have no policy data, so
# guest_config_extension reports not_evaluable for them.
_MOCK_POLICY_STATES: list[PolicyStateRow] = [
    _policy_state("vm-web-prod-01", "rg-prod", "Compliant"),
    _policy_state("vm-web-prod-02", "rg-prod", "NonCompliant"),
]


def _patch_assessment(
    name: str,
    resource_group: str,
    os_type: str,
    counts: dict[str, int],
) -> PatchAssessmentRow:
    # ARG lowercases the id the vmId is derived from.
    return PatchAssessmentRow(
        vmId=_vm_id(name, resource_group).lower(),
        osType=os_type,
        lastModifiedDateTime="2026-06-28T04:00:00Z",
        availablePatchCountByClassification=counts,
    )


# Patch-assessment summaries (the ARG `patchassessmentresources` analogue,
# SPEC §1.3). Only VMs with a row here have been assessed: vm-batch-dev-01 has
# no row (never assessed) and vm-legacy-01 is deallocated — both surface as
# not_evaluable, never as "current". vm-web-prod-02 deliberately has zero
# critical updates so the severity filter changes its verdict.
_MOCK_PATCH_ASSESSMENTS: list[PatchAssessmentRow] = [
    _patch_assessment(
        "vm-web-prod-01",
        "rg-prod",
        "Linux",
        {"critical": 0, "security": 0, "other": 0},
    ),
    _patch_assessment(
        "vm-web-prod-02",
        "rg-prod",
        "Windows",
        {"critical": 0, "security": 5, "other": 3},
    ),
]


class MockProvider:
    """In-memory ``Provider`` backed by the seeded dataset above."""

    async def list_resources(
        self, resource_filter: ResourceFilter | None = None
    ) -> list[ResourceRow]:
        # Deep copy so callers cannot mutate the shared fixture.
        rows = copy.deepcopy(_MOCK_RESOURCES)
        if resource_filter is None:
            return rows
        return apply_filter(rows, resource_filter)

    async def list_guest_config_states(self) -> list[PolicyStateRow]:
        return copy.deepcopy(_MOCK_POLICY_STATES)

    async def list_patch_assessments(self) -> list[PatchAssessmentRow]:
        return copy.deepcopy(_MOCK_PATCH_ASSESSMENTS)
