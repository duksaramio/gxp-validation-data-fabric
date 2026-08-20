"""Tests for Layer 1: pySHACL validation gates and FDA CSA conformance rules."""

import pytest
import rdflib
from rdflib import Graph, Namespace, Literal, RDF, XSD

from src.core.shacl_validator import SHACLValidator
from src.core.models import (
    GxPSystem,
    UserRequirement,
    FunctionalRequirement,
    RiskItem,
    TestCase,
    ChangeRequest,
    GxPCriticality,
    CSACategory,
    ValidationStatus,
    TestType,
    TestProtocolType,
    RiskSeverity,
)

GXP = Namespace("http://example.org/gxp#")


@pytest.fixture
def validator():
    return SHACLValidator()


def test_valid_gxp_package_passes_shacl(validator):
    """Verify that a compliant GxP data package passes all SHACL shapes."""
    sys = GxPSystem(
        id="SYS-SCADA-01",
        title="Bioreactor SCADA Control System",
        gxp_criticality=GxPCriticality.HIGH,
        status=ValidationStatus.APPROVED,
        gamp_category=4,
    )

    urs = UserRequirement(
        id="URS-BIO-01",
        title="Continuous pH Monitoring",
        system_id=sys.id,
        gxp_criticality=GxPCriticality.HIGH,
        csa_category=CSACategory.DIRECT_IMPACT,
        status=ValidationStatus.APPROVED,
    )

    risk = RiskItem(
        id="RISK-BIO-01",
        title="pH Sensor Drift",
        system_id=sys.id,
        failure_mode="Sensor calibration drift causes batch contamination",
        severity=RiskSeverity.CRITICAL,
        csa_category=CSACategory.DIRECT_IMPACT,
        associated_req_id=urs.id,
        mitigated_by_ids=["TC-OQ-01"],
    )

    # Scripted test case satisfying CSA High-Risk Gate
    tc = TestCase(
        id="TC-OQ-01",
        title="OQ Scripted Test: pH Calibration Verification",
        test_type=TestType.SCRIPTED,
        protocol_type=TestProtocolType.OQ,
        status=ValidationStatus.APPROVED,
        verifies_req_ids=[urs.id],
        verifies_risk_ids=[risk.id],
        mitigates_risk_ids=[risk.id],
    )

    report = validator.validate_entities([sys, urs, risk, tc])
    assert report.conforms is True, f"Expected conforms=True, got violations: {report.violations}"
    assert report.total_violations == 0


def test_csa_high_risk_unscripted_fails_gate(validator):
    """Under FDA CSA, High Criticality / Direct Impact requirements MUST have a Scripted test case."""
    sys = GxPSystem(
        id="SYS-01",
        title="SCADA",
        gxp_criticality=GxPCriticality.HIGH,
        status=ValidationStatus.APPROVED,
    )

    urs = UserRequirement(
        id="URS-HIGH-01",
        title="Critical Batch Release Authorization",
        system_id=sys.id,
        gxp_criticality=GxPCriticality.HIGH,
        csa_category=CSACategory.DIRECT_IMPACT,
        status=ValidationStatus.APPROVED,
    )

    # Only Unscripted test provided - violates CSA High-Risk gate
    tc = TestCase(
        id="TC-EXPL-01",
        title="Exploratory UI Walkthrough",
        test_type=TestType.UNSCRIPTED,
        protocol_type=TestProtocolType.OQ,
        status=ValidationStatus.APPROVED,
        verifies_req_ids=[urs.id],
    )

    report = validator.validate_entities([sys, urs, tc])
    assert report.conforms is False
    assert report.total_violations >= 1
    assert any("CSA Compliance Violation" in v.message for v in report.violations)


def test_unmitigated_critical_risk_fails(validator):
    """Critical risks without mitigating requirements or test controls must fail SHACL gate."""
    sys = GxPSystem(id="SYS-01", title="SCADA")
    urs = UserRequirement(
        id="URS-01",
        title="Temperature Monitoring",
        system_id=sys.id,
        gxp_criticality=GxPCriticality.MEDIUM,
        status=ValidationStatus.APPROVED,
    )
    tc = TestCase(
        id="TC-01",
        title="Temp test",
        test_type=TestType.SCRIPTED,
        verifies_req_ids=[urs.id],
    )

    # Critical risk with NO mitigator
    risk = RiskItem(
        id="RISK-CRIT-01",
        title="Thermal Runaway",
        system_id=sys.id,
        failure_mode="Heater runaway without safety interlock",
        severity=RiskSeverity.CRITICAL,
        mitigated_by_ids=[],
    )

    report = validator.validate_entities([sys, urs, tc, risk])
    assert report.conforms is False
    assert any("Risk Control Violation" in v.message for v in report.violations)


def test_approved_change_request_missing_signature_fails(validator):
    """Approved Change Requests lacking 21 CFR Part 11 electronic signature must fail."""
    cr = ChangeRequest(
        id="CR-2026-001",
        title="Firmware Patch for Sensor Controller",
        justification="Mandatory vendor security update",
        proposed_by="Lead Engineer",
        status=ValidationStatus.APPROVED,  # Approved but no signature or operatorId
        impacted_system_ids=["SYS-01"],
        signature=None,
        operator_id=None,
    )

    report = validator.validate_entities([cr])
    assert report.conforms is False
    assert any("21 CFR Part 11 Non-Compliance" in v.message for v in report.violations)
