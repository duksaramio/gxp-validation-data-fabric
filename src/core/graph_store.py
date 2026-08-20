"""Embedded Kùzu graph store for GxP validation data fabric, Cypher traversals, and blast-radius analysis."""

import os
import shutil
from pathlib import Path
from typing import List, Dict, Any, Optional, Union
import kuzu

from src.config import config
from src.core.models import (
    GxPSystem,
    Requirement,
    RiskItem,
    TestCase,
    ChangeRequest,
    SOPDocument,
    BaseGxPEntity,
)


class KuzuGraphStore:
    """Kùzu-backed embedded property graph for GxP traceability and impact traversal."""

    def __init__(self, db_path: Optional[Union[str, Path]] = None, in_memory: bool = False):
        self.in_memory = in_memory or db_path == ":memory:"
        self.temp_dir = None

        if self.in_memory:
            self.db = kuzu.Database()
            self.db_path = None
        else:
            p = Path(db_path or config.KUZU_DB_PATH)
            if p.is_dir():
                self.db_path = p / "gxp_fabric.kuzu"
            else:
                self.db_path = p
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            self.db = kuzu.Database(str(self.db_path))

        self.conn = kuzu.Connection(self.db)
        self.init_schema()

    def close(self):
        """Clean up connection and database references."""
        pass

    def init_schema(self):
        """Create node and relationship tables if they don't exist."""
        # Node Tables
        node_schemas = [
            """
            CREATE NODE TABLE IF NOT EXISTS System (
                id STRING,
                title STRING,
                gxp_criticality STRING,
                status STRING,
                vendor STRING,
                gamp_category INT64,
                PRIMARY KEY (id)
            )
            """,
            """
            CREATE NODE TABLE IF NOT EXISTS Requirement (
                id STRING,
                title STRING,
                req_type STRING,
                gxp_criticality STRING,
                csa_category STRING,
                status STRING,
                system_id STRING,
                PRIMARY KEY (id)
            )
            """,
            """
            CREATE NODE TABLE IF NOT EXISTS RiskItem (
                id STRING,
                title STRING,
                failure_mode STRING,
                severity STRING,
                csa_category STRING,
                risk_score INT64,
                system_id STRING,
                PRIMARY KEY (id)
            )
            """,
            """
            CREATE NODE TABLE IF NOT EXISTS TestCase (
                id STRING,
                title STRING,
                test_type STRING,
                protocol_type STRING,
                status STRING,
                gxp_criticality STRING,
                PRIMARY KEY (id)
            )
            """,
            """
            CREATE NODE TABLE IF NOT EXISTS ChangeRequest (
                id STRING,
                title STRING,
                justification STRING,
                proposed_by STRING,
                status STRING,
                gxp_criticality STRING,
                PRIMARY KEY (id)
            )
            """,
            """
            CREATE NODE TABLE IF NOT EXISTS SOP (
                id STRING,
                title STRING,
                category STRING,
                version STRING,
                PRIMARY KEY (id)
            )
            """,
        ]

        for stmt in node_schemas:
            try:
                self.conn.execute(stmt)
            except Exception as e:
                # Table might already exist
                pass

        # Relationship Tables
        rel_schemas = [
            "CREATE REL TABLE IF NOT EXISTS BELONGS_TO (FROM Requirement TO System)",
            "CREATE REL TABLE IF NOT EXISTS IMPLEMENTS (FROM Requirement TO Requirement)",
            "CREATE REL TABLE IF NOT EXISTS HAS_RISK (FROM Requirement TO RiskItem, FROM System TO RiskItem)",
            "CREATE REL TABLE IF NOT EXISTS MITIGATES (FROM Requirement TO RiskItem, FROM TestCase TO RiskItem)",
            "CREATE REL TABLE IF NOT EXISTS VERIFIES (FROM TestCase TO Requirement, FROM TestCase TO RiskItem)",
            "CREATE REL TABLE IF NOT EXISTS IMPACTS (FROM ChangeRequest TO System, FROM ChangeRequest TO Requirement, FROM ChangeRequest TO TestCase, FROM ChangeRequest TO RiskItem)",
            "CREATE REL TABLE IF NOT EXISTS GOVERNED_BY (FROM Requirement TO SOP, FROM System TO SOP, FROM ChangeRequest TO SOP)",
        ]

        for stmt in rel_schemas:
            try:
                self.conn.execute(stmt)
            except Exception as e:
                pass

    def execute_query(self, query: str, params: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        """Execute a Cypher query and return results as list of dictionary rows."""
        result = self.conn.execute(query, params or {})
        rows = []
        columns = result.get_column_names()
        while result.has_next():
            row_vals = result.get_next()
            row_dict = {}
            for col, val in zip(columns, row_vals):
                row_dict[col] = val
            rows.append(row_dict)
        return rows

    # --------------------------------------------------------------------------
    # Ingestion Methods
    # --------------------------------------------------------------------------

    def ingest_system(self, sys: GxPSystem):
        query = """
        MERGE (s:System {id: $id})
        ON CREATE SET s.title = $title, s.gxp_criticality = $crit, s.status = $status, s.vendor = $vendor, s.gamp_category = $gamp
        ON MATCH SET s.title = $title, s.gxp_criticality = $crit, s.status = $status, s.vendor = $vendor, s.gamp_category = $gamp
        """
        self.conn.execute(query, {
            "id": sys.id,
            "title": sys.title,
            "crit": str(sys.gxp_criticality),
            "status": str(sys.status),
            "vendor": sys.vendor or "",
            "gamp": sys.gamp_category or 4,
        })

    def ingest_requirement(self, req: Requirement):
        req_type = "Requirement"
        if req.id.startswith("URS"):
            req_type = "UserRequirement"
        elif req.id.startswith("FRS"):
            req_type = "FunctionalRequirement"
        elif req.id.startswith("DS"):
            req_type = "DesignSpecification"

        query = """
        MERGE (r:Requirement {id: $id})
        ON CREATE SET r.title = $title, r.req_type = $req_type, r.gxp_criticality = $crit, r.csa_category = $csa, r.status = $status, r.system_id = $sys_id
        ON MATCH SET r.title = $title, r.req_type = $req_type, r.gxp_criticality = $crit, r.csa_category = $csa, r.status = $status, r.system_id = $sys_id
        """
        self.conn.execute(query, {
            "id": req.id,
            "title": req.title,
            "req_type": req_type,
            "crit": str(req.gxp_criticality),
            "csa": str(req.csa_category),
            "status": str(req.status),
            "sys_id": req.system_id,
        })

        # Link to system
        self.conn.execute("""
        MATCH (r:Requirement {id: $r_id}), (s:System {id: $s_id})
        MERGE (r)-[:BELONGS_TO]->(s)
        """, {"r_id": req.id, "s_id": req.system_id})

        # Link implements (e.g. FRS -> URS)
        if req.implements_id:
            self.conn.execute("""
            MATCH (child:Requirement {id: $child_id}), (parent:Requirement {id: $parent_id})
            MERGE (child)-[:IMPLEMENTS]->(parent)
            """, {"child_id": req.id, "parent_id": req.implements_id})

        # Link SOP
        if req.governed_by_sop_id:
            self.conn.execute("""
            MATCH (r:Requirement {id: $r_id}), (sop:SOP {id: $sop_id})
            MERGE (r)-[:GOVERNED_BY]->(sop)
            """, {"r_id": req.id, "sop_id": req.governed_by_sop_id})

    def ingest_risk_item(self, risk: RiskItem):
        query = """
        MERGE (rk:RiskItem {id: $id})
        ON CREATE SET rk.title = $title, rk.failure_mode = $fm, rk.severity = $sev, rk.csa_category = $csa, rk.risk_score = $score, rk.system_id = $sys_id
        ON MATCH SET rk.title = $title, rk.failure_mode = $fm, rk.severity = $sev, rk.csa_category = $csa, rk.risk_score = $score, rk.system_id = $sys_id
        """
        self.conn.execute(query, {
            "id": risk.id,
            "title": risk.title,
            "fm": risk.failure_mode,
            "sev": str(risk.severity),
            "csa": str(risk.csa_category),
            "score": risk.risk_score,
            "sys_id": risk.system_id,
        })

        if risk.associated_req_id:
            self.conn.execute("""
            MATCH (r:Requirement {id: $r_id}), (rk:RiskItem {id: $rk_id})
            MERGE (r)-[:HAS_RISK]->(rk)
            """, {"r_id": risk.associated_req_id, "rk_id": risk.id})

        for mit_id in risk.mitigated_by_ids:
            if mit_id.startswith("TC") or mit_id.startswith("TEST"):
                self.conn.execute("""
                MATCH (tc:TestCase {id: $tc_id}), (rk:RiskItem {id: $rk_id})
                MERGE (tc)-[:MITIGATES]->(rk)
                """, {"tc_id": mit_id, "rk_id": risk.id})
            else:
                self.conn.execute("""
                MATCH (r:Requirement {id: $r_id}), (rk:RiskItem {id: $rk_id})
                MERGE (r)-[:MITIGATES]->(rk)
                """, {"r_id": mit_id, "rk_id": risk.id})

    def ingest_test_case(self, tc: TestCase):
        query = """
        MERGE (t:TestCase {id: $id})
        ON CREATE SET t.title = $title, t.test_type = $ttype, t.protocol_type = $proto, t.status = $status, t.gxp_criticality = $crit
        ON MATCH SET t.title = $title, t.test_type = $ttype, t.protocol_type = $proto, t.status = $status, t.gxp_criticality = $crit
        """
        self.conn.execute(query, {
            "id": tc.id,
            "title": tc.title,
            "ttype": str(tc.test_type),
            "proto": str(tc.protocol_type),
            "status": str(tc.status),
            "crit": str(tc.gxp_criticality),
        })

        for rid in tc.verifies_req_ids:
            self.conn.execute("""
            MATCH (t:TestCase {id: $t_id}), (r:Requirement {id: $r_id})
            MERGE (t)-[:VERIFIES]->(r)
            """, {"t_id": tc.id, "r_id": rid})

        for rk_id in tc.verifies_risk_ids:
            self.conn.execute("""
            MATCH (t:TestCase {id: $t_id}), (rk:RiskItem {id: $rk_id})
            MERGE (t)-[:VERIFIES]->(rk)
            """, {"t_id": tc.id, "rk_id": rk_id})

        for rk_id in tc.mitigates_risk_ids:
            self.conn.execute("""
            MATCH (t:TestCase {id: $t_id}), (rk:RiskItem {id: $rk_id})
            MERGE (t)-[:MITIGATES]->(rk)
            """, {"t_id": tc.id, "rk_id": rk_id})

    def ingest_change_request(self, cr: ChangeRequest):
        query = """
        MERGE (c:ChangeRequest {id: $id})
        ON CREATE SET c.title = $title, c.justification = $just, c.proposed_by = $prop, c.status = $status, c.gxp_criticality = $crit
        ON MATCH SET c.title = $title, c.justification = $just, c.proposed_by = $prop, c.status = $status, c.gxp_criticality = $crit
        """
        self.conn.execute(query, {
            "id": cr.id,
            "title": cr.title,
            "just": cr.justification,
            "prop": cr.proposed_by,
            "status": str(cr.status),
            "crit": str(cr.gxp_criticality),
        })

        for sid in cr.impacted_system_ids:
            self.conn.execute("""
            MATCH (c:ChangeRequest {id: $c_id}), (s:System {id: $s_id})
            MERGE (c)-[:IMPACTS]->(s)
            """, {"c_id": cr.id, "s_id": sid})

        for rid in cr.impacted_req_ids:
            self.conn.execute("""
            MATCH (c:ChangeRequest {id: $c_id}), (r:Requirement {id: $r_id})
            MERGE (c)-[:IMPACTS]->(r)
            """, {"c_id": cr.id, "r_id": rid})

        for tid in cr.impacted_test_ids:
            self.conn.execute("""
            MATCH (c:ChangeRequest {id: $c_id}), (t:TestCase {id: $t_id})
            MERGE (c)-[:IMPACTS]->(t)
            """, {"c_id": cr.id, "t_id": tid})

    def ingest_sop(self, sop: SOPDocument):
        query = """
        MERGE (s:SOP {id: $id})
        ON CREATE SET s.title = $title, s.category = $cat, s.version = $ver
        ON MATCH SET s.title = $title, s.category = $cat, s.version = $ver
        """
        self.conn.execute(query, {
            "id": sop.id,
            "title": sop.title,
            "cat": sop.category,
            "ver": sop.version,
        })

    def ingest_entities(self, entities: List[BaseGxPEntity]):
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

    # --------------------------------------------------------------------------
    # Specialized Cypher Traversals & Impact Analytics
    # --------------------------------------------------------------------------

    def get_blast_radius(self, target_id: str) -> Dict[str, Any]:
        """Compute the downstream and upstream impact blast-radius of an entity or Change Request."""
        result: Dict[str, Any] = {
            "target_id": target_id,
            "directly_impacted_requirements": [],
            "dependent_child_requirements": [],
            "affected_risks": [],
            "tests_requiring_re_execution": [],
            "governing_sops": [],
        }

        # 1. Directly impacted requirements
        direct_reqs = self.execute_query("""
        MATCH (c:ChangeRequest {id: $id})-[:IMPACTS]->(r:Requirement)
        RETURN r.id AS id, r.title AS title, r.gxp_criticality AS criticality, r.csa_category AS csa_category
        """, {"id": target_id})
        if not direct_reqs:
            # Maybe target_id is directly a Requirement ID
            direct_reqs = self.execute_query("""
            MATCH (r:Requirement {id: $id})
            RETURN r.id AS id, r.title AS title, r.gxp_criticality AS criticality, r.csa_category AS csa_category
            """, {"id": target_id})

        result["directly_impacted_requirements"] = direct_reqs

        req_ids = [r["id"] for r in direct_reqs]
        if target_id not in req_ids and not target_id.startswith("CR"):
            req_ids.append(target_id)

        # 2. Downstream dependent requirements (IMPLEMENTS hierarchy)
        for r_id in req_ids:
            deps = self.execute_query("""
            MATCH (child:Requirement)-[:IMPLEMENTS*1..3]->(parent:Requirement {id: $p_id})
            RETURN child.id AS id, child.title AS title, child.req_type AS req_type
            """, {"p_id": r_id})
            result["dependent_child_requirements"].extend(deps)

        # 3. Affected Risks
        for r_id in req_ids:
            risks = self.execute_query("""
            MATCH (r:Requirement {id: $r_id})-[:HAS_RISK]->(rk:RiskItem)
            RETURN rk.id AS id, rk.title AS title, rk.severity AS severity, rk.risk_score AS risk_score
            """, {"r_id": r_id})
            result["affected_risks"].extend(risks)

        # 4. Tests requiring re-execution (verifies impacted reqs or risks)
        all_relevant_reqs = req_ids + [d["id"] for d in result["dependent_child_requirements"]]
        for r_id in set(all_relevant_reqs):
            tests = self.execute_query("""
            MATCH (t:TestCase)-[:VERIFIES]->(r:Requirement {id: $r_id})
            RETURN t.id AS id, t.title AS title, t.test_type AS test_type, t.protocol_type AS protocol_type, r.id AS verifying_req
            """, {"r_id": r_id})
            result["tests_requiring_re_execution"].extend(tests)

        # 5. Governing SOPs
        for r_id in set(all_relevant_reqs):
            sops = self.execute_query("""
            MATCH (r:Requirement {id: $r_id})-[:GOVERNED_BY]->(s:SOP)
            RETURN s.id AS id, s.title AS title, s.category AS category
            """, {"r_id": r_id})
            result["governing_sops"].extend(sops)

        return result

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
