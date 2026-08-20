"""Production-grade dual-mode graph store for GxP validation data fabric.

Supports:
1. Primary / Production Engine: BoltGraphStore (connecting to Memgraph or Neo4j over Bolt).
2. In-Memory / Zero-Dependency Fallback: InMemoryGraphStore (NetworkX-powered local graph engine).
"""

from abc import ABC, abstractmethod
from pathlib import Path
from typing import List, Dict, Any, Optional, Union, Set
import networkx as nx
import rdflib
from rdflib import Namespace, RDF, XSD

from src.config import config
from src.core.models import (
    GxPSystem,
    Requirement,
    UserRequirement,
    FunctionalRequirement,
    DesignSpecification,
    RiskItem,
    TestCase,
    ChangeRequest,
    SOPDocument,
    BaseGxPEntity,
    ImpactGraphResult,
    GxPCriticality,
    CSACategory,
    ValidationStatus,
    TestType,
    TestProtocolType,
    RiskSeverity,
)

GXP = Namespace("http://example.org/gxp#")


class BaseGraphStore(ABC):
    """Abstract base class defining the unified interface for GxP graph storage."""

    @abstractmethod
    def init_schema(self) -> None:
        """Initialize schema, tables, constraints, or indexes."""
        pass

    @abstractmethod
    def close(self) -> None:
        """Close connection and release resources."""
        pass

    @abstractmethod
    def execute_query(self, query: str, params: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        """Execute a graph query and return results as list of dictionary rows."""
        pass

    @abstractmethod
    def ingest_system(self, sys: GxPSystem) -> None:
        """Ingest a GxP System node."""
        pass

    @abstractmethod
    def ingest_requirement(self, req: Requirement) -> None:
        """Ingest a Requirement node and relationships."""
        pass

    @abstractmethod
    def ingest_risk_item(self, risk: RiskItem) -> None:
        """Ingest a RiskItem node and relationships."""
        pass

    @abstractmethod
    def ingest_test_case(self, tc: TestCase) -> None:
        """Ingest a TestCase node and relationships."""
        pass

    @abstractmethod
    def ingest_change_request(self, cr: ChangeRequest) -> None:
        """Ingest a ChangeRequest node and relationships."""
        pass

    @abstractmethod
    def ingest_sop(self, sop: SOPDocument) -> None:
        """Ingest a SOP document node and relationships."""
        pass

    def ingest_entities(self, entities: List[BaseGxPEntity]) -> None:
        """Bulk ingest a heterogeneous list of Pydantic GxP entities."""
        for ent in entities:
            if isinstance(ent, GxPSystem):
                self.ingest_system(ent)
            elif isinstance(ent, Requirement):
                self.ingest_requirement(ent)
            elif isinstance(ent, RiskItem):
                self.ingest_risk_item(ent)
            elif isinstance(ent, TestCase):
                self.ingest_test_case(ent)
            elif isinstance(ent, ChangeRequest):
                self.ingest_change_request(ent)

    @abstractmethod
    def ingest_rdf_graph(self, graph: rdflib.Graph) -> None:
        """Ingest SHACL-validated triples or ontology entities from an RDFLib graph."""
        pass

    @abstractmethod
    def query_impact_blast_radius(self, component_id: str) -> ImpactGraphResult:
        """Compute the downstream and upstream impact blast-radius of an entity or Change Request."""
        pass

    def get_blast_radius(self, target_id: str) -> Dict[str, Any]:
        """Backwards-compatible wrapper returning dictionary of blast radius results."""
        return self.query_impact_blast_radius(target_id).model_dump()

    @abstractmethod
    def get_rtm(self, system_id: Optional[str] = None) -> List[Dict[str, Any]]:
        """Generate a complete Requirements Traceability Matrix (RTM)."""
        pass

    @abstractmethod
    def get_orphaned_requirements(self) -> List[Dict[str, Any]]:
        """Identify requirements without any linked verification test cases."""
        pass

    @abstractmethod
    def get_unmitigated_risks(self) -> List[Dict[str, Any]]:
        """Identify critical/major risks without mitigating controls."""
        pass


class InMemoryGraphStore(BaseGraphStore):
    """NetworkX-backed in-memory property graph for local testing and zero-dependency execution."""

    def __init__(self):
        self.graph = nx.MultiDiGraph()
        self.init_schema()

    def init_schema(self) -> None:
        """Schema is dynamic in NetworkX."""
        pass

    def close(self) -> None:
        """Clear graph resources."""
        self.graph.clear()

    def execute_query(self, query: str, params: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        """Execute query or dispatch based on standard GxP queries."""
        # For in-memory store, callers should prefer domain methods; this provides basic compatibility
        return []

    # --------------------------------------------------------------------------
    # Ingestion Methods
    # --------------------------------------------------------------------------

    def ingest_system(self, sys: GxPSystem) -> None:
        self.graph.add_node(
            sys.id,
            node_type="System",
            id=sys.id,
            title=sys.title,
            gxp_criticality=str(sys.gxp_criticality),
            status=str(sys.status),
            vendor=sys.vendor or "",
            gamp_category=sys.gamp_category or 4,
        )

    def ingest_requirement(self, req: Requirement) -> None:
        req_type = "Requirement"
        if isinstance(req, UserRequirement) or req.id.startswith("URS"):
            req_type = "UserRequirement"
        elif isinstance(req, FunctionalRequirement) or req.id.startswith("FRS"):
            req_type = "FunctionalRequirement"
        elif isinstance(req, DesignSpecification) or req.id.startswith("DS"):
            req_type = "DesignSpecification"

        self.graph.add_node(
            req.id,
            node_type="Requirement",
            id=req.id,
            title=req.title,
            req_type=req_type,
            gxp_criticality=str(req.gxp_criticality),
            csa_category=str(req.csa_category),
            status=str(req.status),
            system_id=req.system_id,
        )

        # Link to system
        if req.system_id:
            self.graph.add_edge(req.id, req.system_id, rel="BELONGS_TO")

        # Link implements (e.g. FRS -> URS)
        if req.implements_id:
            self.graph.add_edge(req.id, req.implements_id, rel="IMPLEMENTS")

        # Link SOP
        if req.governed_by_sop_id:
            self.graph.add_edge(req.id, req.governed_by_sop_id, rel="GOVERNED_BY")

    def ingest_risk_item(self, risk: RiskItem) -> None:
        self.graph.add_node(
            risk.id,
            node_type="RiskItem",
            id=risk.id,
            title=risk.title,
            failure_mode=risk.failure_mode,
            severity=str(risk.severity),
            csa_category=str(risk.csa_category),
            risk_score=risk.risk_score,
            system_id=risk.system_id,
        )

        if risk.associated_req_id:
            self.graph.add_edge(risk.associated_req_id, risk.id, rel="HAS_RISK")

        for mit_id in risk.mitigated_by_ids:
            self.graph.add_edge(mit_id, risk.id, rel="MITIGATES")

    def ingest_test_case(self, tc: TestCase) -> None:
        self.graph.add_node(
            tc.id,
            node_type="TestCase",
            id=tc.id,
            title=tc.title,
            test_type=str(tc.test_type),
            protocol_type=str(tc.protocol_type),
            status=str(tc.status),
            gxp_criticality=str(tc.gxp_criticality),
        )

        for rid in tc.verifies_req_ids:
            self.graph.add_edge(tc.id, rid, rel="VERIFIES")

        for rk_id in tc.verifies_risk_ids:
            self.graph.add_edge(tc.id, rk_id, rel="VERIFIES")

        for rk_id in tc.mitigates_risk_ids:
            self.graph.add_edge(tc.id, rk_id, rel="MITIGATES")

    def ingest_change_request(self, cr: ChangeRequest) -> None:
        self.graph.add_node(
            cr.id,
            node_type="ChangeRequest",
            id=cr.id,
            title=cr.title,
            justification=cr.justification,
            proposed_by=cr.proposed_by,
            status=str(cr.status),
            gxp_criticality=str(cr.gxp_criticality),
        )

        for sid in cr.impacted_system_ids:
            self.graph.add_edge(cr.id, sid, rel="IMPACTS")

        for rid in cr.impacted_req_ids:
            self.graph.add_edge(cr.id, rid, rel="IMPACTS")

        for tid in cr.impacted_test_ids:
            self.graph.add_edge(cr.id, tid, rel="IMPACTS")

    def ingest_sop(self, sop: SOPDocument) -> None:
        self.graph.add_node(
            sop.id,
            node_type="SOP",
            id=sop.id,
            title=sop.title,
            category=sop.category,
            version=sop.version,
        )

        for sys_id in sop.applicable_systems:
            self.graph.add_edge(sys_id, sop.id, rel="GOVERNED_BY")

    def ingest_rdf_graph(self, graph: rdflib.Graph) -> None:
        """Ingest entities and relationships from an RDF graph."""
        type_mapping = {
            GXP.System: "System",
            GXP.Requirement: "Requirement",
            GXP.UserRequirement: "Requirement",
            GXP.FunctionalRequirement: "Requirement",
            GXP.DesignSpecification: "Requirement",
            GXP.RiskItem: "RiskItem",
            GXP.TestCase: "TestCase",
            GXP.ScriptedTestCase: "TestCase",
            GXP.UnscriptedTestCase: "TestCase",
            GXP.ChangeRequest: "ChangeRequest",
            GXP.SOP: "SOP",
        }

        for s, p, o in graph.triples((None, RDF.type, None)):
            if o in type_mapping:
                node_id = str(s).split("#")[-1] if "#" in str(s) else str(s)
                ntype = type_mapping[o]

                title = str(graph.value(s, GXP.title) or "")
                crit = str(graph.value(s, GXP.gxpCriticality) or "High")
                status = str(graph.value(s, GXP.status) or "Approved")

                if not self.graph.has_node(node_id):
                    self.graph.add_node(
                        node_id,
                        node_type=ntype,
                        id=node_id,
                        title=title,
                        gxp_criticality=crit,
                        status=status,
                    )
                else:
                    self.graph.nodes[node_id].update({
                        "node_type": ntype,
                        "title": title or self.graph.nodes[node_id].get("title", ""),
                        "gxp_criticality": crit or self.graph.nodes[node_id].get("gxp_criticality", "High"),
                        "status": status or self.graph.nodes[node_id].get("status", "Approved"),
                    })

                if ntype == "Requirement":
                    csa = str(graph.value(s, GXP.csaCategory) or "DirectImpact")
                    req_type = "UserRequirement" if o == GXP.UserRequirement else ("FunctionalRequirement" if o == GXP.FunctionalRequirement else "Requirement")
                    self.graph.nodes[node_id].update({"csa_category": csa, "req_type": req_type})
                elif ntype == "RiskItem":
                    sev = str(graph.value(s, GXP.severity) or "Major")
                    score_val = graph.value(s, GXP.riskScore)
                    score = int(score_val) if score_val else 12
                    self.graph.nodes[node_id].update({"severity": sev, "risk_score": score})
                elif ntype == "TestCase":
                    ttype = str(graph.value(s, GXP.testType) or "Scripted")
                    proto = str(graph.value(s, GXP.protocolType) or "OQ")
                    self.graph.nodes[node_id].update({"test_type": ttype, "protocol_type": proto})
                elif ntype == "ChangeRequest":
                    just = str(graph.value(s, GXP.justification) or "")
                    self.graph.nodes[node_id].update({"justification": just})

        edge_predicates = [
            (GXP.belongsToSystem, "BELONGS_TO"),
            (GXP.implements, "IMPLEMENTS"),
            (GXP.hasRisk, "HAS_RISK"),
            (GXP.mitigates, "MITIGATES"),
            (GXP.verifies, "VERIFIES"),
            (GXP.impacts, "IMPACTS"),
            (GXP.governedBy, "GOVERNED_BY"),
        ]

        for pred, rel_name in edge_predicates:
            for s, p, o in graph.triples((None, pred, None)):
                src_id = str(s).split("#")[-1] if "#" in str(s) else str(s)
                dst_id = str(o).split("#")[-1] if "#" in str(o) else str(o)
                self.graph.add_edge(src_id, dst_id, rel=rel_name)

    # --------------------------------------------------------------------------
    # Specialized Traversals & Impact Analytics
    # --------------------------------------------------------------------------

    def query_impact_blast_radius(self, component_id: str) -> ImpactGraphResult:
        """Compute the downstream and upstream impact blast-radius using NetworkX traversals."""
        directly_impacted: List[Dict[str, Any]] = []
        req_ids: List[str] = []

        # 1. Directly impacted requirements
        if self.graph.has_node(component_id):
            node_data = self.graph.nodes[component_id]
            node_type = node_data.get("node_type")

            if node_type == "ChangeRequest":
                for _, target, edge_data in self.graph.out_edges(component_id, data=True):
                    if edge_data.get("rel") == "IMPACTS":
                        tgt_node = self.graph.nodes.get(target, {})
                        if tgt_node.get("node_type") == "Requirement":
                            directly_impacted.append({
                                "id": target,
                                "title": tgt_node.get("title", ""),
                                "criticality": tgt_node.get("gxp_criticality", "High"),
                                "csa_category": tgt_node.get("csa_category", "DirectImpact"),
                            })
                            req_ids.append(target)
            elif node_type == "Requirement":
                directly_impacted.append({
                    "id": component_id,
                    "title": node_data.get("title", ""),
                    "criticality": node_data.get("gxp_criticality", "High"),
                    "csa_category": node_data.get("csa_category", "DirectImpact"),
                })
                req_ids.append(component_id)
            elif node_type == "System":
                for src, _, edge_data in self.graph.in_edges(component_id, data=True):
                    if edge_data.get("rel") == "BELONGS_TO":
                        src_node = self.graph.nodes.get(src, {})
                        if src_node.get("node_type") == "Requirement":
                            directly_impacted.append({
                                "id": src,
                                "title": src_node.get("title", ""),
                                "criticality": src_node.get("gxp_criticality", "High"),
                                "csa_category": src_node.get("csa_category", "DirectImpact"),
                            })
                            req_ids.append(src)

        # 2. Downstream dependent requirements (IMPLEMENTS hierarchy up to 3 levels)
        dependent_child_requirements: List[Dict[str, Any]] = []
        visited_children: Set[str] = set()

        def find_implementing_children(parent_id: str, current_depth: int, max_depth: int = 3):
            if current_depth > max_depth:
                return
            for src, _, edge_data in self.graph.in_edges(parent_id, data=True):
                if edge_data.get("rel") == "IMPLEMENTS" and src not in visited_children:
                    visited_children.add(src)
                    child_node = self.graph.nodes.get(src, {})
                    dependent_child_requirements.append({
                        "id": src,
                        "title": child_node.get("title", ""),
                        "req_type": child_node.get("req_type", "Requirement"),
                    })
                    find_implementing_children(src, current_depth + 1, max_depth)

        for r_id in list(req_ids):
            find_implementing_children(r_id, 1, 3)

        all_relevant_reqs = list(set(req_ids + [c["id"] for c in dependent_child_requirements]))

        # 3. Affected Risks
        affected_risks: List[Dict[str, Any]] = []
        seen_risks: Set[str] = set()

        for r_id in all_relevant_reqs:
            for _, rk_id, edge_data in self.graph.out_edges(r_id, data=True):
                if edge_data.get("rel") == "HAS_RISK" and rk_id not in seen_risks:
                    seen_risks.add(rk_id)
                    rk_node = self.graph.nodes.get(rk_id, {})
                    affected_risks.append({
                        "id": rk_id,
                        "title": rk_node.get("title", ""),
                        "severity": rk_node.get("severity", "Major"),
                        "risk_score": rk_node.get("risk_score", 12),
                    })

        if self.graph.has_node(component_id):
            for _, rk_id, edge_data in self.graph.out_edges(component_id, data=True):
                if edge_data.get("rel") == "IMPACTS" and rk_id not in seen_risks:
                    rk_node = self.graph.nodes.get(rk_id, {})
                    if rk_node.get("node_type") == "RiskItem":
                        seen_risks.add(rk_id)
                        affected_risks.append({
                            "id": rk_id,
                            "title": rk_node.get("title", ""),
                            "severity": rk_node.get("severity", "Major"),
                            "risk_score": rk_node.get("risk_score", 12),
                        })

        # 4. Tests requiring re-execution
        tests_requiring_re_execution: List[Dict[str, Any]] = []
        seen_tests: Set[str] = set()

        for r_id in all_relevant_reqs:
            for tc_id, _, edge_data in self.graph.in_edges(r_id, data=True):
                if edge_data.get("rel") == "VERIFIES" and tc_id not in seen_tests:
                    seen_tests.add(tc_id)
                    tc_node = self.graph.nodes.get(tc_id, {})
                    tests_requiring_re_execution.append({
                        "id": tc_id,
                        "title": tc_node.get("title", ""),
                        "test_type": tc_node.get("test_type", "Scripted"),
                        "protocol_type": tc_node.get("protocol_type", "OQ"),
                        "verifying_req": r_id,
                    })

        for rk in affected_risks:
            rk_id = rk["id"]
            for tc_id, _, edge_data in self.graph.in_edges(rk_id, data=True):
                if edge_data.get("rel") in ("VERIFIES", "MITIGATES") and tc_id not in seen_tests:
                    tc_node = self.graph.nodes.get(tc_id, {})
                    if tc_node.get("node_type") == "TestCase":
                        seen_tests.add(tc_id)
                        tests_requiring_re_execution.append({
                            "id": tc_id,
                            "title": tc_node.get("title", ""),
                            "test_type": tc_node.get("test_type", "Scripted"),
                            "protocol_type": tc_node.get("protocol_type", "OQ"),
                            "verifying_req": rk_id,
                        })

        # 5. Governing SOPs
        governing_sops: List[Dict[str, Any]] = []
        seen_sops: Set[str] = set()

        for r_id in all_relevant_reqs:
            for _, sop_id, edge_data in self.graph.out_edges(r_id, data=True):
                if edge_data.get("rel") == "GOVERNED_BY" and sop_id not in seen_sops:
                    seen_sops.add(sop_id)
                    sop_node = self.graph.nodes.get(sop_id, {})
                    governing_sops.append({
                        "id": sop_id,
                        "title": sop_node.get("title", ""),
                        "category": sop_node.get("category", "Validation"),
                    })

        return ImpactGraphResult(
            target_id=component_id,
            directly_impacted_requirements=directly_impacted,
            dependent_child_requirements=dependent_child_requirements,
            affected_risks=affected_risks,
            tests_requiring_re_execution=tests_requiring_re_execution,
            governing_sops=governing_sops,
        )

    def get_rtm(self, system_id: Optional[str] = None) -> List[Dict[str, Any]]:
        """Generate a complete Requirements Traceability Matrix (RTM)."""
        rows: List[Dict[str, Any]] = []

        req_nodes = [
            (nid, data)
            for nid, data in self.graph.nodes(data=True)
            if data.get("node_type") == "Requirement"
        ]

        for req_id, req_data in req_nodes:
            sys_id = req_data.get("system_id")
            if not sys_id:
                for _, target, edge_data in self.graph.out_edges(req_id, data=True):
                    if edge_data.get("rel") == "BELONGS_TO":
                        sys_id = target
                        break

            if system_id and sys_id != system_id:
                continue

            test_cases: List[Dict[str, Any]] = []
            for src, _, edge_data in self.graph.in_edges(req_id, data=True):
                if edge_data.get("rel") == "VERIFIES":
                    tc_node = self.graph.nodes.get(src, {})
                    if tc_node.get("node_type") == "TestCase":
                        test_cases.append({
                            "test_id": src,
                            "test_title": tc_node.get("title", ""),
                            "test_type": tc_node.get("test_type", ""),
                            "test_status": tc_node.get("status", ""),
                        })

            risks: List[Dict[str, Any]] = []
            for _, target, edge_data in self.graph.out_edges(req_id, data=True):
                if edge_data.get("rel") == "HAS_RISK":
                    rk_node = self.graph.nodes.get(target, {})
                    risks.append({
                        "risk_id": target,
                        "risk_severity": rk_node.get("severity", ""),
                    })

            tc_list = test_cases if test_cases else [{"test_id": None, "test_title": None, "test_type": None, "test_status": None}]
            rk_list = risks if risks else [{"risk_id": None, "risk_severity": None}]

            for tc in tc_list:
                for rk in rk_list:
                    rows.append({
                        "system_id": sys_id,
                        "req_id": req_id,
                        "req_title": req_data.get("title", ""),
                        "criticality": req_data.get("gxp_criticality", ""),
                        "req_status": req_data.get("status", ""),
                        "risk_id": rk["risk_id"],
                        "risk_severity": rk["risk_severity"],
                        "test_id": tc["test_id"],
                        "test_title": tc["test_title"],
                        "test_type": tc["test_type"],
                        "test_status": tc["test_status"],
                    })

        return rows

    def get_orphaned_requirements(self) -> List[Dict[str, Any]]:
        """Identify requirements without any linked verification test cases."""
        orphans: List[Dict[str, Any]] = []
        for nid, data in self.graph.nodes(data=True):
            if data.get("node_type") == "Requirement":
                has_test = False
                for src, _, edge_data in self.graph.in_edges(nid, data=True):
                    if edge_data.get("rel") == "VERIFIES":
                        src_node = self.graph.nodes.get(src, {})
                        if src_node.get("node_type") == "TestCase":
                            has_test = True
                            break
                if not has_test:
                    orphans.append({
                        "id": nid,
                        "title": data.get("title", ""),
                        "criticality": data.get("gxp_criticality", "High"),
                        "csa_category": data.get("csa_category", "DirectImpact"),
                    })
        return orphans

    def get_unmitigated_risks(self) -> List[Dict[str, Any]]:
        """Identify critical/major risks without mitigating controls."""
        unmitigated: List[Dict[str, Any]] = []
        for nid, data in self.graph.nodes(data=True):
            if data.get("node_type") == "RiskItem":
                sev = data.get("severity")
                if sev in ("Critical", "Major"):
                    has_mitigator = False
                    for src, _, edge_data in self.graph.in_edges(nid, data=True):
                        if edge_data.get("rel") == "MITIGATES":
                            has_mitigator = True
                            break
                    if not has_mitigator:
                        unmitigated.append({
                            "id": nid,
                            "title": data.get("title", ""),
                            "severity": data.get("severity", ""),
                            "risk_score": data.get("risk_score", 0),
                        })
        return unmitigated


class BoltGraphStore(BaseGraphStore):
    """Neo4j and Memgraph graph store adapter using the official neo4j Bolt driver."""

    def __init__(
        self,
        uri: Optional[str] = None,
        auth: Optional[tuple] = None,
        database: Optional[str] = None,
    ):
        try:
            from neo4j import GraphDatabase
        except ImportError:
            raise ImportError(
                "The 'neo4j' package is required to use BoltGraphStore. "
                "Install it via `pip install neo4j` or `uv add neo4j`."
            )

        self.uri = uri or config.NEO4J_URI
        self.auth = auth or (config.NEO4J_USER, config.NEO4J_PASSWORD)
        self.database = database or config.NEO4J_DATABASE
        self.driver = GraphDatabase.driver(self.uri, auth=self.auth)
        self.init_schema()

    def close(self) -> None:
        """Close Neo4j driver connection."""
        if hasattr(self, "driver") and self.driver:
            self.driver.close()

    def init_schema(self) -> None:
        """Initialize indexes/constraints for high performance Cypher queries."""
        constraints = [
            "CREATE CONSTRAINT IF NOT EXISTS FOR (s:System) REQUIRE s.id IS UNIQUE",
            "CREATE CONSTRAINT IF NOT EXISTS FOR (r:Requirement) REQUIRE r.id IS UNIQUE",
            "CREATE CONSTRAINT IF NOT EXISTS FOR (rk:RiskItem) REQUIRE rk.id IS UNIQUE",
            "CREATE CONSTRAINT IF NOT EXISTS FOR (t:TestCase) REQUIRE t.id IS UNIQUE",
            "CREATE CONSTRAINT IF NOT EXISTS FOR (c:ChangeRequest) REQUIRE c.id IS UNIQUE",
            "CREATE CONSTRAINT IF NOT EXISTS FOR (sop:SOP) REQUIRE sop.id IS UNIQUE",
        ]
        for stmt in constraints:
            try:
                self.execute_query(stmt)
            except Exception:
                try:
                    label = stmt.split("(")[1].split(":")[1].split(")")[0]
                    self.execute_query(f"CREATE INDEX ON :{label}(id);")
                except Exception:
                    pass

    def execute_query(self, query: str, params: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        """Execute a Cypher query against the Bolt driver."""
        with self.driver.session(database=self.database) as session:
            result = session.run(query, params or {})
            return [record.data() for record in result]

    # --------------------------------------------------------------------------
    # Ingestion Methods
    # --------------------------------------------------------------------------

    def ingest_system(self, sys: GxPSystem) -> None:
        query = """
        MERGE (s:System {id: $id})
        SET s.title = $title,
            s.gxp_criticality = $crit,
            s.status = $status,
            s.vendor = $vendor,
            s.gamp_category = $gamp
        """
        self.execute_query(query, {
            "id": sys.id,
            "title": sys.title,
            "crit": str(sys.gxp_criticality),
            "status": str(sys.status),
            "vendor": sys.vendor or "",
            "gamp": sys.gamp_category or 4,
        })

    def ingest_requirement(self, req: Requirement) -> None:
        req_type = "Requirement"
        if isinstance(req, UserRequirement) or req.id.startswith("URS"):
            req_type = "UserRequirement"
        elif isinstance(req, FunctionalRequirement) or req.id.startswith("FRS"):
            req_type = "FunctionalRequirement"
        elif isinstance(req, DesignSpecification) or req.id.startswith("DS"):
            req_type = "DesignSpecification"

        query = """
        MERGE (r:Requirement {id: $id})
        SET r.title = $title,
            r.req_type = $req_type,
            r.gxp_criticality = $crit,
            r.csa_category = $csa,
            r.status = $status,
            r.system_id = $sys_id
        """
        self.execute_query(query, {
            "id": req.id,
            "title": req.title,
            "req_type": req_type,
            "crit": str(req.gxp_criticality),
            "csa": str(req.csa_category),
            "status": str(req.status),
            "sys_id": req.system_id,
        })

        if req.system_id:
            self.execute_query("""
            MATCH (r:Requirement {id: $r_id}), (s:System {id: $s_id})
            MERGE (r)-[:BELONGS_TO]->(s)
            """, {"r_id": req.id, "s_id": req.system_id})

        if req.implements_id:
            self.execute_query("""
            MATCH (child:Requirement {id: $child_id}), (parent:Requirement {id: $parent_id})
            MERGE (child)-[:IMPLEMENTS]->(parent)
            """, {"child_id": req.id, "parent_id": req.implements_id})

        if req.governed_by_sop_id:
            self.execute_query("""
            MATCH (r:Requirement {id: $r_id}), (sop:SOP {id: $sop_id})
            MERGE (r)-[:GOVERNED_BY]->(sop)
            """, {"r_id": req.id, "sop_id": req.governed_by_sop_id})

    def ingest_risk_item(self, risk: RiskItem) -> None:
        query = """
        MERGE (rk:RiskItem {id: $id})
        SET rk.title = $title,
            rk.failure_mode = $fm,
            rk.severity = $sev,
            rk.csa_category = $csa,
            rk.risk_score = $score,
            rk.system_id = $sys_id
        """
        self.execute_query(query, {
            "id": risk.id,
            "title": risk.title,
            "fm": risk.failure_mode,
            "sev": str(risk.severity),
            "csa": str(risk.csa_category),
            "score": risk.risk_score,
            "sys_id": risk.system_id,
        })

        if risk.associated_req_id:
            self.execute_query("""
            MATCH (r:Requirement {id: $r_id}), (rk:RiskItem {id: $rk_id})
            MERGE (r)-[:HAS_RISK]->(rk)
            """, {"r_id": risk.associated_req_id, "rk_id": risk.id})

        for mit_id in risk.mitigated_by_ids:
            if mit_id.startswith("TC") or mit_id.startswith("TEST"):
                self.execute_query("""
                MATCH (tc:TestCase {id: $tc_id}), (rk:RiskItem {id: $rk_id})
                MERGE (tc)-[:MITIGATES]->(rk)
                """, {"tc_id": mit_id, "rk_id": risk.id})
            else:
                self.execute_query("""
                MATCH (r:Requirement {id: $r_id}), (rk:RiskItem {id: $rk_id})
                MERGE (r)-[:MITIGATES]->(rk)
                """, {"r_id": mit_id, "rk_id": risk.id})

    def ingest_test_case(self, tc: TestCase) -> None:
        query = """
        MERGE (t:TestCase {id: $id})
        SET t.title = $title,
            t.test_type = $ttype,
            t.protocol_type = $proto,
            t.status = $status,
            t.gxp_criticality = $crit
        """
        self.execute_query(query, {
            "id": tc.id,
            "title": tc.title,
            "ttype": str(tc.test_type),
            "proto": str(tc.protocol_type),
            "status": str(tc.status),
            "crit": str(tc.gxp_criticality),
        })

        for rid in tc.verifies_req_ids:
            self.execute_query("""
            MATCH (t:TestCase {id: $t_id}), (r:Requirement {id: $r_id})
            MERGE (t)-[:VERIFIES]->(r)
            """, {"t_id": tc.id, "r_id": rid})

        for rk_id in tc.verifies_risk_ids:
            self.execute_query("""
            MATCH (t:TestCase {id: $t_id}), (rk:RiskItem {id: $rk_id})
            MERGE (t)-[:VERIFIES]->(rk)
            """, {"t_id": tc.id, "rk_id": rk_id})

        for rk_id in tc.mitigates_risk_ids:
            self.execute_query("""
            MATCH (t:TestCase {id: $t_id}), (rk:RiskItem {id: $rk_id})
            MERGE (t)-[:MITIGATES]->(rk)
            """, {"t_id": tc.id, "rk_id": rk_id})

    def ingest_change_request(self, cr: ChangeRequest) -> None:
        query = """
        MERGE (c:ChangeRequest {id: $id})
        SET c.title = $title,
            c.justification = $just,
            c.proposed_by = $prop,
            c.status = $status,
            c.gxp_criticality = $crit
        """
        self.execute_query(query, {
            "id": cr.id,
            "title": cr.title,
            "just": cr.justification,
            "prop": cr.proposed_by,
            "status": str(cr.status),
            "crit": str(cr.gxp_criticality),
        })

        for sid in cr.impacted_system_ids:
            self.execute_query("""
            MATCH (c:ChangeRequest {id: $c_id}), (s:System {id: $s_id})
            MERGE (c)-[:IMPACTS]->(s)
            """, {"c_id": cr.id, "s_id": sid})

        for rid in cr.impacted_req_ids:
            self.execute_query("""
            MATCH (c:ChangeRequest {id: $c_id}), (r:Requirement {id: $r_id})
            MERGE (c)-[:IMPACTS]->(r)
            """, {"c_id": cr.id, "r_id": rid})

        for tid in cr.impacted_test_ids:
            self.execute_query("""
            MATCH (c:ChangeRequest {id: $c_id}), (t:TestCase {id: $t_id})
            MERGE (c)-[:IMPACTS]->(t)
            """, {"c_id": cr.id, "t_id": tid})

    def ingest_sop(self, sop: SOPDocument) -> None:
        query = """
        MERGE (s:SOP {id: $id})
        SET s.title = $title,
            s.category = $cat,
            s.version = $ver
        """
        self.execute_query(query, {
            "id": sop.id,
            "title": sop.title,
            "cat": sop.category,
            "ver": sop.version,
        })

        for sys_id in sop.applicable_systems:
            self.execute_query("""
            MATCH (s:System {id: $s_id}), (sop:SOP {id: $sop_id})
            MERGE (s)-[:GOVERNED_BY]->(sop)
            """, {"s_id": sys_id, "sop_id": sop.id})

    def ingest_rdf_graph(self, graph: rdflib.Graph) -> None:
        """Parse RDF graph and ingest into Bolt store."""
        in_mem = InMemoryGraphStore()
        in_mem.ingest_rdf_graph(graph)

        for nid, data in in_mem.graph.nodes(data=True):
            ntype = data.get("node_type")
            if ntype == "System":
                self.execute_query(
                    "MERGE (s:System {id: $id}) SET s.title = $title, s.gxp_criticality = $crit, s.status = $status",
                    {"id": nid, "title": data.get("title", ""), "crit": data.get("gxp_criticality", "High"), "status": data.get("status", "Approved")},
                )
            elif ntype == "Requirement":
                self.execute_query(
                    "MERGE (r:Requirement {id: $id}) SET r.title = $title, r.req_type = $req_type, r.gxp_criticality = $crit, r.csa_category = $csa, r.status = $status",
                    {"id": nid, "title": data.get("title", ""), "req_type": data.get("req_type", "Requirement"), "crit": data.get("gxp_criticality", "High"), "csa": data.get("csa_category", "DirectImpact"), "status": data.get("status", "Approved")},
                )
            elif ntype == "RiskItem":
                self.execute_query(
                    "MERGE (rk:RiskItem {id: $id}) SET rk.title = $title, rk.severity = $sev, rk.risk_score = $score",
                    {"id": nid, "title": data.get("title", ""), "sev": data.get("severity", "Major"), "score": data.get("risk_score", 12)},
                )
            elif ntype == "TestCase":
                self.execute_query(
                    "MERGE (t:TestCase {id: $id}) SET t.title = $title, t.test_type = $ttype, t.protocol_type = $proto",
                    {"id": nid, "title": data.get("title", ""), "ttype": data.get("test_type", "Scripted"), "proto": data.get("protocol_type", "OQ")},
                )

        for u, v, data in in_mem.graph.edges(data=True):
            rel = data.get("rel")
            if rel:
                self.execute_query(f"MATCH (a {{id: $u}}), (b {{id: $v}}) MERGE (a)-[:{rel}]->(b)", {"u": u, "v": v})

    # --------------------------------------------------------------------------
    # Specialized Cypher Traversals & Impact Analytics
    # --------------------------------------------------------------------------

    def query_impact_blast_radius(self, component_id: str) -> ImpactGraphResult:
        """Compute the downstream and upstream impact blast-radius via Cypher queries."""
        direct_reqs = self.execute_query("""
        MATCH (c:ChangeRequest {id: $id})-[:IMPACTS]->(r:Requirement)
        RETURN r.id AS id, r.title AS title, r.gxp_criticality AS criticality, r.csa_category AS csa_category
        """, {"id": component_id})

        if not direct_reqs:
            direct_reqs = self.execute_query("""
            MATCH (r:Requirement {id: $id})
            RETURN r.id AS id, r.title AS title, r.gxp_criticality AS criticality, r.csa_category AS csa_category
            """, {"id": component_id})

        if not direct_reqs:
            direct_reqs = self.execute_query("""
            MATCH (r:Requirement)-[:BELONGS_TO]->(s:System {id: $id})
            RETURN r.id AS id, r.title AS title, r.gxp_criticality AS criticality, r.csa_category AS csa_category
            """, {"id": component_id})

        req_ids = [r["id"] for r in direct_reqs]
        if component_id not in req_ids and not component_id.startswith("CR") and not component_id.startswith("SYS"):
            req_ids.append(component_id)

        dependent_child_requirements: List[Dict[str, Any]] = []
        for r_id in req_ids:
            deps = self.execute_query("""
            MATCH (child:Requirement)-[:IMPLEMENTS*1..3]->(parent:Requirement {id: $p_id})
            RETURN child.id AS id, child.title AS title, child.req_type AS req_type
            """, {"p_id": r_id})
            dependent_child_requirements.extend(deps)

        affected_risks: List[Dict[str, Any]] = []
        for r_id in req_ids:
            risks = self.execute_query("""
            MATCH (r:Requirement {id: $r_id})-[:HAS_RISK]->(rk:RiskItem)
            RETURN rk.id AS id, rk.title AS title, rk.severity AS severity, rk.risk_score AS risk_score
            """, {"r_id": r_id})
            affected_risks.extend(risks)

        all_relevant_reqs = req_ids + [d["id"] for d in dependent_child_requirements]
        tests_requiring_re_execution: List[Dict[str, Any]] = []
        for r_id in set(all_relevant_reqs):
            tests = self.execute_query("""
            MATCH (t:TestCase)-[:VERIFIES]->(r:Requirement {id: $r_id})
            RETURN t.id AS id, t.title AS title, t.test_type AS test_type, t.protocol_type AS protocol_type, r.id AS verifying_req
            """, {"r_id": r_id})
            tests_requiring_re_execution.extend(tests)

        governing_sops: List[Dict[str, Any]] = []
        for r_id in set(all_relevant_reqs):
            sops = self.execute_query("""
            MATCH (r:Requirement {id: $r_id})-[:GOVERNED_BY]->(s:SOP)
            RETURN s.id AS id, s.title AS title, s.category AS category
            """, {"r_id": r_id})
            governing_sops.extend(sops)

        return ImpactGraphResult(
            target_id=component_id,
            directly_impacted_requirements=direct_reqs,
            dependent_child_requirements=dependent_child_requirements,
            affected_risks=affected_risks,
            tests_requiring_re_execution=tests_requiring_re_execution,
            governing_sops=governing_sops,
        )

    def get_rtm(self, system_id: Optional[str] = None) -> List[Dict[str, Any]]:
        """Generate a complete Requirements Traceability Matrix (RTM)."""
        if system_id:
            query = """
            MATCH (r:Requirement)-[:BELONGS_TO]->(s:System {id: $sys_id})
            OPTIONAL MATCH (t:TestCase)-[:VERIFIES]->(r)
            OPTIONAL MATCH (r)-[:HAS_RISK]->(rk:RiskItem)
            RETURN r.id AS req_id, r.title AS req_title, r.gxp_criticality AS criticality,
                   r.status AS req_status, rk.id AS risk_id, rk.severity AS risk_severity,
                   t.id AS test_id, t.title AS test_title, t.test_type AS test_type, t.status AS test_status
            """
            return self.execute_query(query, {"sys_id": system_id})
        else:
            query = """
            MATCH (r:Requirement)
            OPTIONAL MATCH (r)-[:BELONGS_TO]->(s:System)
            OPTIONAL MATCH (t:TestCase)-[:VERIFIES]->(r)
            OPTIONAL MATCH (r)-[:HAS_RISK]->(rk:RiskItem)
            RETURN s.id AS system_id, r.id AS req_id, r.title AS req_title, r.gxp_criticality AS criticality,
                   r.status AS req_status, rk.id AS risk_id, rk.severity AS risk_severity,
                   t.id AS test_id, t.title AS test_title, t.test_type AS test_type, t.status AS test_status
            """
            return self.execute_query(query)

    def get_orphaned_requirements(self) -> List[Dict[str, Any]]:
        """Identify requirements without any linked verification test cases."""
        query = """
        MATCH (r:Requirement)
        WHERE NOT EXISTS { MATCH (t:TestCase)-[:VERIFIES]->(r) }
        RETURN r.id AS id, r.title AS title, r.gxp_criticality AS criticality, r.csa_category AS csa_category
        """
        return self.execute_query(query)

    def get_unmitigated_risks(self) -> List[Dict[str, Any]]:
        """Identify critical/major risks without mitigating controls."""
        query = """
        MATCH (rk:RiskItem)
        WHERE (rk.severity = 'Critical' OR rk.severity = 'Major')
          AND NOT EXISTS { MATCH (t:TestCase)-[:MITIGATES]->(rk) }
          AND NOT EXISTS { MATCH (r:Requirement)-[:MITIGATES]->(rk) }
        RETURN rk.id AS id, rk.title AS title, rk.severity AS severity, rk.risk_score AS risk_score
        """
        return self.execute_query(query)


def get_graph_store(
    use_in_memory: Optional[bool] = None,
    uri: Optional[str] = None,
    auth: Optional[tuple] = None,
    database: Optional[str] = None,
) -> BaseGraphStore:
    """Factory method returning the configured graph store instance."""
    should_use_in_memory = (
        use_in_memory
        if use_in_memory is not None
        else (config.USE_IN_MEMORY_GRAPH or config.GRAPH_STORE_TYPE == "in_memory")
    )

    if should_use_in_memory:
        return InMemoryGraphStore()
    else:
        return BoltGraphStore(uri=uri, auth=auth, database=database)


class KuzuGraphStore(InMemoryGraphStore):
    """Backwards-compatibility alias for existing codebases migrating from Kùzu."""

    def __init__(self, db_path: Optional[Union[str, Path]] = None, in_memory: bool = True):
        super().__init__()
