"""Tests for Layer 2: Dual-mode graph store (InMemoryGraphStore via NetworkX and BoltGraphStore)."""

import pytest
from unittest.mock import MagicMock, patch
import rdflib
from rdflib import Graph, Namespace, Literal, URIRef, RDF, XSD

from src.core.graph_store import (
    BaseGraphStore,
    InMemoryGraphStore,
    BoltGraphStore,
    get_graph_store,
    KuzuGraphStore,
)
from src.core.models import (
    GxPSystem,
    UserRequirement,
    FunctionalRequirement,
    RiskItem,
    TestCase,
    ChangeRequest,
    SOPDocument,
    ImpactGraphResult,
    GxPCriticality,
    CSACategory,
    ValidationStatus,
    TestType,
    TestProtocolType,
    RiskSeverity,
)

GXP = Namespace("http://example.org/gxp#")


@pytest.fixture
def in_memory_store():
    store = InMemoryGraphStore()
    yield store
    store.close()


def test_graph_ingestion_and_blast_radius(in_memory_store):
    """Test full hierarchy ingestion and blast radius computation with InMemoryGraphStore."""
    # 1. System
    sys = GxPSystem(
        id="SYS-BIO-01",
        title="Bioreactor Controller",
        gxp_criticality=GxPCriticality.HIGH,
        status=ValidationStatus.APPROVED,
    )
    in_memory_store.ingest_system(sys)

    # 2. SOP
    sop = SOPDocument(
        id="SOP-VAL-401",
        title="Computerized System Validation Change Control",
        category="Change Control",
        content="All changes to High GxP systems require formal regression testing and risk assessment.",
    )
    in_memory_store.ingest_sop(sop)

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
    in_memory_store.ingest_requirement(urs)
    in_memory_store.ingest_requirement(frs)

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
    in_memory_store.ingest_risk_item(risk)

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
    in_memory_store.ingest_test_case(tc)

    # 6. Change Request targeting URS-BIO-101
    cr = ChangeRequest(
        id="CR-2026-099",
        title="Upgrade DO Sparger Valve Driver",
        justification="Improve response time during peak cell respiration",
        proposed_by="Automation Lead",
        impacted_system_ids=[sys.id],
        impacted_req_ids=[urs.id],
    )
    in_memory_store.ingest_change_request(cr)

    # Execute Blast Radius Analysis (Testing query_impact_blast_radius & ImpactGraphResult)
    impact_result: ImpactGraphResult = in_memory_store.query_impact_blast_radius(cr.id)
    assert isinstance(impact_result, ImpactGraphResult)
    assert impact_result.target_id == "CR-2026-099"

    # Verify directly impacted requirements (both object and dict access)
    direct_ids = [r["id"] for r in impact_result.directly_impacted_requirements]
    assert "URS-BIO-101" in direct_ids
    assert "URS-BIO-101" in [r["id"] for r in impact_result["directly_impacted_requirements"]]

    # Verify downstream dependent requirements (FRS implements URS)
    child_ids = [c["id"] for c in impact_result.dependent_child_requirements]
    assert "FRS-BIO-201" in child_ids

    # Verify affected risks
    risk_ids = [rk["id"] for rk in impact_result.affected_risks]
    assert "RISK-BIO-01" in risk_ids

    # Verify test cases requiring re-execution
    test_ids = [t["id"] for t in impact_result.tests_requiring_re_execution]
    assert "TC-OQ-101" in test_ids

    # Verify governing SOPs
    sop_ids = [s["id"] for s in impact_result.governing_sops]
    assert "SOP-VAL-401" in sop_ids

    # Test backwards-compatible get_blast_radius returning dict
    blast_dict = in_memory_store.get_blast_radius(cr.id)
    assert isinstance(blast_dict, dict)
    assert "directly_impacted_requirements" in blast_dict


def test_rtm_generation(in_memory_store):
    """Test Requirements Traceability Matrix query."""
    sys = GxPSystem(id="SYS-01", title="System 1")
    req = UserRequirement(id="URS-001", title="User Login", system_id=sys.id)
    tc = TestCase(id="TC-001", title="Verify Login", verifies_req_ids=[req.id])

    in_memory_store.ingest_system(sys)
    in_memory_store.ingest_requirement(req)
    in_memory_store.ingest_test_case(tc)

    rtm = in_memory_store.get_rtm(system_id=sys.id)
    assert len(rtm) >= 1
    assert rtm[0]["req_id"] == "URS-001"
    assert rtm[0]["test_id"] == "TC-001"


def test_orphaned_requirements_and_unmitigated_risks(in_memory_store):
    """Test detection of compliance gaps in the knowledge graph."""
    sys = GxPSystem(id="SYS-01", title="System 1")
    in_memory_store.ingest_system(sys)

    # Orphaned requirement (no test case)
    orphan_req = UserRequirement(id="URS-ORPHAN", title="Audit Trail Export", system_id=sys.id)
    in_memory_store.ingest_requirement(orphan_req)

    # Unmitigated critical risk
    unmit_risk = RiskItem(
        id="RISK-UNMIT",
        title="Data Loss",
        system_id=sys.id,
        failure_mode="Database corruption",
        severity=RiskSeverity.CRITICAL,
        mitigated_by_ids=[],
    )
    in_memory_store.ingest_risk_item(unmit_risk)

    orphans = in_memory_store.get_orphaned_requirements()
    orphan_ids = [o["id"] for o in orphans]
    assert "URS-ORPHAN" in orphan_ids

    unmitigated = in_memory_store.get_unmitigated_risks()
    unmit_ids = [u["id"] for u in unmitigated]
    assert "RISK-UNMIT" in unmit_ids


def test_rdf_graph_ingestion(in_memory_store):
    """Test direct RDFLib graph triple ingestion into InMemoryGraphStore."""
    g = Graph()
    g.bind("gxp", GXP)

    # Add triples for a system and requirement
    sys_uri = GXP["SYS-RDF-01"]
    req_uri = GXP["URS-RDF-01"]

    g.add((sys_uri, RDF.type, GXP.System))
    g.add((sys_uri, GXP.id, Literal("SYS-RDF-01", datatype=XSD.string)))
    g.add((sys_uri, GXP.title, Literal("RDF Test System", datatype=XSD.string)))

    g.add((req_uri, RDF.type, GXP.UserRequirement))
    g.add((req_uri, GXP.id, Literal("URS-RDF-01", datatype=XSD.string)))
    g.add((req_uri, GXP.title, Literal("RDF Test Requirement", datatype=XSD.string)))
    g.add((req_uri, GXP.belongsToSystem, sys_uri))

    in_memory_store.ingest_rdf_graph(g)

    assert in_memory_store.graph.has_node("SYS-RDF-01")
    assert in_memory_store.graph.has_node("URS-RDF-01")
    assert in_memory_store.graph.has_edge("URS-RDF-01", "SYS-RDF-01")


def test_graph_store_factory_and_legacy_alias():
    """Test get_graph_store factory method and KuzuGraphStore alias."""
    # Factory with in_memory=True
    store = get_graph_store(use_in_memory=True)
    assert isinstance(store, InMemoryGraphStore)
    assert isinstance(store, BaseGraphStore)

    # Legacy alias
    legacy = KuzuGraphStore(in_memory=True)
    assert isinstance(legacy, InMemoryGraphStore)
    legacy.close()


def test_bolt_graph_store_mock():
    """Test BoltGraphStore query dispatch with mocked neo4j driver."""
    with patch("neo4j.GraphDatabase.driver") as mock_driver_factory:
        mock_driver = MagicMock()
        mock_session = MagicMock()
        mock_result = MagicMock()

        mock_driver_factory.return_value = mock_driver
        mock_driver.session.return_value.__enter__.return_value = mock_session
        mock_session.run.return_value = mock_result
        mock_result.__iter__.return_value = [
            MagicMock(data=lambda: {"id": "SYS-01", "title": "System 1"})
        ]

        bolt_store = BoltGraphStore(uri="bolt://localhost:7687", auth=("neo4j", "pass"))
        rows = bolt_store.execute_query("MATCH (s:System) RETURN s.id AS id, s.title AS title")

        assert len(rows) == 1
        assert rows[0]["id"] == "SYS-01"
        bolt_store.close()
        mock_driver.close.assert_called_once()
