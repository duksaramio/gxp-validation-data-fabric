"""Tests for Layer 3: Pydantic AI Change Impact Agent, Tools, and 21 CFR Part 11 Audit Lineage."""

import json
import pytest
from src.core.graph_store import InMemoryGraphStore, BaseGraphStore
from src.core.vector_store import QdrantVectorStore
from src.core.shacl_validator import SHACLValidator
from src.audit.audit_logger import AuditLogger, AuditActionType
from src.agents.tools import (
    AgentDependencies,
    traverse_change_blast_radius,
    validate_shacl_conformance,
    retrieve_regulatory_sops,
    generate_requirements_traceability_matrix,
    check_unmitigated_risks_and_orphans,
)
from src.agents.change_impact_agent import ChangeImpactAgent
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
def test_environment(tmp_path):
    """Fixture providing initialized graph, vector, validator, and audit logger instances."""
    audit_file = tmp_path / "test_audit.jsonl"
    graph_store = InMemoryGraphStore()
    vector_store = QdrantVectorStore(location=":memory:")
    shacl_validator = SHACLValidator()
    audit_logger = AuditLogger(log_path=audit_file)

    deps = AgentDependencies(
        graph_store=graph_store,
        vector_store=vector_store,
        shacl_validator=shacl_validator,
        audit_logger=audit_logger,
        operator_id="VAL-TEST-OPERATOR",
    )

    # Ingest baseline master data
    sys = GxPSystem(
        id="SYS-SCADA-01",
        title="Bioreactor SCADA Automation Platform",
        gxp_criticality=GxPCriticality.HIGH,
        status=ValidationStatus.APPROVED,
        gamp_category=4,
    )
    graph_store.ingest_system(sys)

    sop = SOPDocument(
        id="SOP-VAL-401",
        title="Computerized System Validation Change Control",
        category="Change Control",
        content="All modifications to High-GxP software components must undergo impact analysis, regression testing, and quality unit approval.",
        applicable_systems=[sys.id],
    )
    vector_store.add_sop(sop)
    graph_store.ingest_sop(sop)

    urs = UserRequirement(
        id="URS-BIO-101",
        title="pH and DO Telemetry Calculation",
        system_id=sys.id,
        gxp_criticality=GxPCriticality.HIGH,
        csa_category=CSACategory.DIRECT_IMPACT,
        governed_by_sop_id=sop.id,
    )
    frs = FunctionalRequirement(
        id="FRS-BIO-201",
        title="Real-time Sensor Drift Compensation",
        system_id=sys.id,
        gxp_criticality=GxPCriticality.HIGH,
        csa_category=CSACategory.DIRECT_IMPACT,
        implements_id=urs.id,
    )
    graph_store.ingest_requirement(urs)
    graph_store.ingest_requirement(frs)

    risk = RiskItem(
        id="RISK-BIO-01",
        title="Inaccurate Telemetry Calculation",
        system_id=sys.id,
        failure_mode="Sensor algorithm miscalculates pH resulting in batch loss",
        severity=RiskSeverity.CRITICAL,
        csa_category=CSACategory.DIRECT_IMPACT,
        associated_req_id=urs.id,
        mitigated_by_ids=["TC-OQ-101"],
    )
    graph_store.ingest_risk_item(risk)

    tc = TestCase(
        id="TC-OQ-101",
        title="OQ Test: Telemetry Calculation Accuracy",
        test_type=TestType.SCRIPTED,
        protocol_type=TestProtocolType.OQ,
        verifies_req_ids=[urs.id, frs.id],
        verifies_risk_ids=[risk.id],
        mitigates_risk_ids=[risk.id],
    )
    graph_store.ingest_test_case(tc)

    yield deps
    graph_store.close()


def test_vector_store_sop_retrieval(test_environment):
    """Test Qdrant semantic search and context formatting."""
    vector_store = test_environment.vector_store

    results = vector_store.search_sops("change control for high gxp software", limit=1)
    assert len(results) >= 1
    assert results[0]["sop_id"] == "SOP-VAL-401"
    assert "Change Control" in results[0]["category"]

    context_str = vector_store.get_relevant_sop_context("change control")
    assert "SOP-VAL-401" in context_str


def test_audit_logger_hash_chain_and_tamper_detection(tmp_path):
    """Test ALCOA+ cryptographic SHA-256 hash chaining and tamper-evident integrity check."""
    audit_file = tmp_path / "tamper_test.jsonl"
    logger = AuditLogger(log_path=audit_file)

    # 1. Log sequential events
    r1 = logger.log_event(
        action_type=AuditActionType.INGEST_MASTER_DATA,
        entity_id="SYS-01",
        operator_id="ADMIN-01",
        justification="Initial baseline load",
    )
    r2 = logger.log_event(
        action_type=AuditActionType.CHANGE_REQUEST_SUBMITTED,
        entity_id="CR-01",
        operator_id="ENG-02",
        justification="Sensor update",
    )
    r3 = logger.log_event(
        action_type=AuditActionType.CHANGE_REQUEST_APPROVED,
        entity_id="CR-01",
        operator_id="QA-LEAD-03",
        signature="SHA256:abcd1234ef5678",
        justification="Approved after review",
    )

    # 2. Verify valid chain
    integrity = logger.verify_integrity()
    assert integrity["valid"] is True
    assert integrity["total_records"] == 3

    # 3. Simulate unauthorized tampering with record 2 in the JSONL file
    with open(audit_file, "r") as f:
        lines = f.readlines()

    tampered_data = json.loads(lines[1])
    tampered_data["justification"] = "TAMPERED: Malicious unauthorized modification"
    lines[1] = json.dumps(tampered_data) + "\n"

    with open(audit_file, "w") as f:
        f.writelines(lines)

    # 4. Reload and verify tamper detection
    tampered_logger = AuditLogger(log_path=audit_file)
    tamper_result = tampered_logger.verify_integrity()
    assert tamper_result["valid"] is False
    assert "Tampered record" in tamper_result["error"] or "Hash chain broken" in tamper_result["error"]


def test_change_impact_agent_end_to_end(test_environment):
    """Test full agentic change impact assessment."""
    deps = test_environment

    cr = ChangeRequest(
        id="CR-2026-088",
        title="Upgrade pH and Dissolved Oxygen Telemetry Algorithm",
        justification="Optimize compensation for sensor lag in high-density cell fermentation",
        proposed_by="Senior Automation Engineer",
        status=ValidationStatus.PENDING_REVIEW,
        gxp_criticality=GxPCriticality.HIGH,
        impacted_system_ids=["SYS-SCADA-01"],
        impacted_req_ids=["URS-BIO-101"],
    )
    deps.graph_store.ingest_change_request(cr)

    agent_facade = ChangeImpactAgent()
    assessment = agent_facade.analyze_change(change_request=cr, deps=deps)

    # Verify structured assessment properties
    assert assessment.change_id == "CR-2026-088"
    assert assessment.csa_risk_assessment.overall_csa_category == "DirectImpact"
    assert assessment.csa_risk_assessment.product_quality_impact is True

    # Verify blast radius findings
    blast = assessment.blast_radius_summary
    assert len(blast["directly_impacted_requirements"]) >= 1
    assert len(blast["dependent_child_requirements"]) >= 1
    assert len(blast["tests_requiring_re_execution"]) >= 1

    # Verify re-qualification plan complies with CSA (Scripted tests required)
    assert len(assessment.requalification_plan) >= 1
    assert all(a.test_type in ("Scripted", "Automated") for a in assessment.requalification_plan)

    # Verify audit trail record was generated and cryptographically valid
    integrity = deps.audit_logger.verify_integrity()
    assert integrity["valid"] is True
    assert integrity["total_records"] >= 1
