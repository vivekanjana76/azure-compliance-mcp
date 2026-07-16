"""Unit tests for the mock provider and the provider factory (SPEC §2)."""

import asyncio

import pytest

from providers.base import Provider
from providers.factory import get_provider
from providers.live import LiveProvider
from providers.mock import MockProvider

EXPECTED_KEYS = {
    "id",
    "name",
    "type",
    "resourceGroup",
    "subscriptionId",
    "location",
    "tags",
    "properties",
}


def _resources():
    return asyncio.run(MockProvider().list_resources())


def test_factory_default_is_mock():
    provider = get_provider()
    assert isinstance(provider, MockProvider)
    assert isinstance(provider, Provider)  # structural check


def test_factory_unknown_mode_raises():
    with pytest.raises(ValueError, match="Unknown provider mode"):
        get_provider("bogus")


def test_factory_live_returns_live_provider():
    # Construction is offline and credential-free; list_resources (which hits
    # Azure) is exercised only by the opt-in manual live test.
    provider = get_provider("live")
    assert isinstance(provider, LiveProvider)
    assert isinstance(provider, Provider)  # structural check


def test_mock_rows_are_arg_shaped():
    rows = _resources()
    assert len(rows) == 7
    for row in rows:
        assert set(row) == EXPECTED_KEYS
        # ARG returns lowercased types.
        assert row["type"] == row["type"].lower()
        assert row["id"].startswith("/subscriptions/")


def test_mock_includes_untagged_vm():
    rows = _resources()
    untagged_vms = [
        r
        for r in rows
        if r["type"] == "microsoft.compute/virtualmachines" and not r["tags"]
    ]
    assert [r["name"] for r in untagged_vms] == ["vm-legacy-01"]


def test_mock_vm_properties_are_arg_faithful():
    # Encryption-at-host lives under securityProfile (real ARG shape), not as a
    # bare top-level bool, and there is no inline `extensions` list (extensions
    # are separate resources in ARG).
    rows = _resources()
    vms = [r for r in rows if r["type"] == "microsoft.compute/virtualmachines"]
    for vm in vms:
        assert "extensions" not in vm["properties"]
        assert isinstance(vm["properties"]["securityProfile"]["encryptionAtHost"], bool)


def test_mock_guest_config_states_shape_and_coverage():
    states = asyncio.run(MockProvider().list_guest_config_states())
    # Only the two prod VMs have policy data; the others are not_evaluable.
    by_state = {s["complianceState"] for s in states}
    assert by_state == {"Compliant", "NonCompliant"}
    for s in states:
        assert set(s) == {
            "resourceId",
            "policyAssignmentName",
            "policyDefinitionName",
            "complianceState",
        }
        # ARG lowercases policystate resource ids.
        assert s["resourceId"] == s["resourceId"].lower()
        assert "/virtualmachines/" in s["resourceId"]


def test_mock_guest_config_states_are_independent_copies():
    first = asyncio.run(MockProvider().list_guest_config_states())
    first[0]["complianceState"] = "mutated"
    second = asyncio.run(MockProvider().list_guest_config_states())
    assert second[0]["complianceState"] != "mutated"


def test_mock_patch_assessments_shape_and_coverage():
    assessments = asyncio.run(MockProvider().list_patch_assessments())
    # Only two VMs have assessment rows: one current, one pending. The other two
    # (never assessed / deallocated) are absent — get_patch_status reports them
    # as not_evaluable, never "current".
    assert {a["vmId"].rsplit("/", 1)[-1] for a in assessments} == {
        "vm-web-prod-01",
        "vm-web-prod-02",
    }
    for a in assessments:
        assert set(a) == {
            "vmId",
            "osType",
            "lastModifiedDateTime",
            "availablePatchCountByClassification",
        }
        # ARG-derived vmIds are lowercased (like policystate resource ids).
        assert a["vmId"] == a["vmId"].lower()
        counts = a["availablePatchCountByClassification"]
        assert counts and all(isinstance(n, int) for n in counts.values())


def test_mock_vm_power_state_is_arg_faithful():
    # Power state lives under extended.instanceView (real ARG shape); exactly
    # one VM is deallocated (the get_patch_status not_evaluable case).
    vms = [r for r in _resources() if r["type"] == "microsoft.compute/virtualmachines"]
    codes = {
        vm["name"]: vm["properties"]["extended"]["instanceView"]["powerState"]["code"]
        for vm in vms
    }
    assert codes["vm-legacy-01"] == "PowerState/deallocated"
    assert all(
        code == "PowerState/running"
        for name, code in codes.items()
        if name != "vm-legacy-01"
    )


def test_mock_patch_assessments_are_independent_copies():
    first = asyncio.run(MockProvider().list_patch_assessments())
    first[0]["availablePatchCountByClassification"]["critical"] = 99
    second = asyncio.run(MockProvider().list_patch_assessments())
    assert second[0]["availablePatchCountByClassification"].get("critical") != 99


ROLE_ASSIGNMENT_KEYS = {
    "roleAssignmentId",
    "roleDefinitionName",
    "principalId",
    "principalType",
    "scope",
}


def test_mock_role_assignments_shape_and_coverage():
    assignments = asyncio.run(MockProvider().list_role_assignments())
    assert len(assignments) == 4
    for a in assignments:
        assert set(a) == ROLE_ASSIGNMENT_KEYS
        # The assignment id embeds its scope (ARG shape).
        assert a["roleAssignmentId"].startswith(a["scope"])
        assert (
            "/providers/Microsoft.Authorization/roleAssignments/"
            in (a["roleAssignmentId"])
        )
    # ARG capitalizes principal types.
    assert {a["principalType"] for a in assignments} == {
        "User",
        "Group",
        "ServicePrincipal",
    }


def test_mock_principal_resolution_covers_all_three_outcomes():
    provider = MockProvider()
    assignments = asyncio.run(provider.list_role_assignments())
    ids = [a["principalId"] for a in assignments]
    resolution = asyncio.run(provider.resolve_principal_existence(ids))
    # One existing, two positively missing, one unresolved (in neither set).
    assert len(resolution.existing) == 1
    assert len(resolution.missing) == 2
    unresolved = {i.lower() for i in ids} - resolution.existing - resolution.missing
    assert len(unresolved) == 1
    assert resolution.unresolved_reason  # the reason is honest, not empty


def test_mock_principal_resolution_only_classifies_requested_ids():
    # getByIds semantics: "missing" means requested-and-not-found; an id we
    # never asked about must not appear anywhere.
    provider = MockProvider()
    resolution = asyncio.run(
        provider.resolve_principal_existence(["bbbbbbbb-0000-0000-0000-000000000002"])
    )
    assert resolution.missing == {"bbbbbbbb-0000-0000-0000-000000000002"}
    assert resolution.existing == frozenset()
    assert resolution.unresolved_reason == ""  # nothing unresolved this call


def test_mock_returns_independent_copies():
    # Mutating one call's result must not leak into the next.
    first = asyncio.run(MockProvider().list_resources())
    first[0]["tags"]["env"] = "mutated"
    second = asyncio.run(MockProvider().list_resources())
    assert second[0]["tags"].get("env") != "mutated"
