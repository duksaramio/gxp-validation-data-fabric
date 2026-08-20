"""Tests for Layer 2: Kùzu embedded graph store, Cypher queries, blast-radius traversal, and RTM."""

import pytest
from src.core.graph_store import KuzuGraphStore
from src.core.models import (
    GxPSystem,
    UserRequirement,
    FunctionalRequirement,
    RiskItem,
    TestCase,
    ChangeRequest,
    SOPDocument,
    GxPCriticality,
    CSACategory,
    ValidationStatus,
    TestType,
    TestProtocolType,
    RiskSeverity,
)


@pytest.fixture
def graph_store():
    store = KuzuGraphStore(in_memory=True)
    yield store
    store.close()


def test_graph_ingestion_and_blast_radius(graph_store):
    """Test full hierarchy ingestion and blast radius computation."""
    # 1. System
    sys = GxPSystem(
        id="SYS-BIO-01",
        title="Bioreactor Controller",
        gxp_criticality=GxPCriticality.HIGH,
        status=ValidationStatus.APPROVED,
    )
    graph_store.ingest_system(sys)

    # 2. SOP
    sop = SOPDocument(
        id="SOP-VAL-401",
        title="Computerized System Validation Change Control",
        category="Change Control",
        content="All changes to High GxP systems require formal regression testing and risk assessment.",
    )
    graph_store.ingest_sop(sop)

    # 3. Requirements (URS -> FRS hierarchy)
    urs = UserRequirement(
        id="URS-BIO-101",
        title="Dissolved Oxygen Feedback Loop",
        system_id=sys.id,
        gxp_criticality=GxPCriticality.HIGH,
        csa_category=CSACategory.DIRECT_IMPACT,
        governed_by_sop_id=sop.id,
    )
    frs = FunctionalRequirement(
        id="FRS-BIO-201",
        title="PID Control Algorithm for O2 Sparger",
        system_id=sys.id,
        gxp_criticality=GxPCriticality.HIGH,
        csa_category=CSACategory.DIRECT_IMPACT,
        implements_id=urs.id,
    )
    graph_store.ingest_requirement(urs)
    graph_store.ingest_requirement(frs)

    # 4. Risk Item
    risk = RiskItem(
        id="RISK-BIO-01",
        title="Hypoxia in Cell Culture",
        system_id=sys.id,
        failure_mode="Sparger valve failure leads to low DO and batch death",
        severity=RiskSeverity.CRITICAL,
        associated_req_id=urs.id,
        mitigated_by_ids=["TC-OQ-101"],
    )
    graph_store.ingest_risk_item(risk)

    # 5. Test Case
    tc = TestCase(
        id="TC-OQ-101",
        title="OQ Test: DO Sparger PID Response",
        test_type=TestType.SCRIPTED,
        protocol_type=TestProtocolType.OQ,
        verifies_req_ids=[urs.id, frs.id],
        verifies_risk_ids=[risk.id],
        mitigates_risk_ids=[risk.id],
    )
    graph_store.ingest_test_case(tc)

    # 6. Change Request targeting URS-BIO-101
    cr = ChangeRequest(
        id="CR-2026-099",
        title="Upgrade DO Sparger Valve Driver",
        justification="Improve response time during peak cell respiration",
        proposed_by="Automation Lead",
        impacted_system_ids=[sys.id],
        impacted_req_ids=[urs.id],
    )
    graph_store.ingest_change_request(cr)

    # Execute Blast Radius Analysis
    blast = graph_store.get_blast_radius(cr.id)

    # Verify directly impacted requirements
    direct_ids = [r["id"] for r in blast["directly_impacted_requirements"]]
    assert "URS-BIO-101" in direct_ids

    # Verify downstream dependent requirements (FRS implements URS)
    child_ids = [c["id"] for c in blast["dependent_child_requirements"]]
    assert "FRS-BIO-201" in child_ids

    # Verify affected risks
    risk_ids = [rk["id"] for rk in blast["affected_risks"]]
    assert "RISK-BIO-01" in risk_ids

    # Verify test cases requiring re-execution
    test_ids = [t["id"] for t in blast["tests_requiring_re_execution"]]
    assert "TC-OQ-101" in test_ids

    # Verify governing SOPs
    sop_ids = [s["id"] for s in blast["governing_sops"]]
    assert "SOP-VAL-401" in sop_ids


def test_rtm_generation(graph_store):
    """Test Requirements Traceability Matrix query."""
    sys = GxPSystem(id="SYS-01", title="System 1")
    req = UserRequirement(id="URS-001", title="User Login", system_id=sys.id)
    tc = TestCase(id="TC-001", title="Verify Login", verifies_req_ids=[req.id])

    graph_store.ingest_system(sys)
    graph_store.ingest_requirement(req)
    graph_store.ingest_test_case(tc)

    rtm = graph_store.get_rtm(system_id=sys.id)
    assert len(rtm) >= 1
    assert rtm[0]["req_id"] == "URS-001"
    assert rtm[0]["test_id"] == "TC-001"


def test_orphaned_requirements_and_unmitigated_risks(graph_store):
    """Test detection of compliance gaps in the knowledge graph."""
    sys = GxPSystem(id="SYS-01", title="System 1")
    graph_store.ingest_system(sys)

    # Orphaned requirement (no test case)
    orphan_req = UserRequirement(id="URS-ORPHAN", title="Audit Trail Export", system_id=sys.id)
    graph_store.ingest_requirement(orphan_req)

    # Unmitigated critical risk
    unmit_risk = RiskItem(
        id="RISK-UNMIT",
        title="Data Loss",
        system_id=sys.id,
        failure_mode="Database corruption",
        severity=RiskSeverity.CRITICAL,
        mitigated_by_ids=[],
    )
    graph_store.ingest_risk_item(unmit_risk)

    orphans = graph_store.get_orphaned_requirements()
    orphan_ids = [o["id"] for o in orphans]
    assert "URS-ORPHAN" in orphan_ids

    unmitigated = graph_store.get_unmitigated_risks()
    unmit_ids = [u["id"] for u in unmitigated]
    assert "RISK-UNMIT" in unmit_ids
