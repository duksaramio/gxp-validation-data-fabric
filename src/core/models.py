"""Pydantic domain models for GxP entities with RDF and Graph serialization."""

from datetime import datetime, timezone
from enum import Enum
from typing import List, Optional, Dict, Any, Union
from pydantic import BaseModel, Field, ConfigDict
import rdflib
from rdflib import Namespace, Literal, URIRef, RDF, RDFS, XSD

GXP = Namespace("http://example.org/gxp#")


class GxPCriticality(str, Enum):
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    NON_GXP = "Non-GxP"


class CSACategory(str, Enum):
    DIRECT_IMPACT = "DirectImpact"
    INDIRECT_IMPACT = "IndirectImpact"
    NO_IMPACT = "NoImpact"


class ValidationStatus(str, Enum):
    DRAFT = "Draft"
    PENDING_REVIEW = "Pending_Review"
    APPROVED = "Approved"
    IMPLEMENTED = "Implemented"
    VERIFIED = "Verified"
    DEPRECATED = "Deprecated"
    REJECTED = "Rejected"


class TestType(str, Enum):
    __test__ = False
    SCRIPTED = "Scripted"
    UNSCRIPTED = "Unscripted"
    AUTOMATED = "Automated"
    EXPLORATORY = "Exploratory"


class TestProtocolType(str, Enum):
    __test__ = False
    IQ = "IQ"  # Installation Qualification
    OQ = "OQ"  # Operational Qualification
    PQ = "PQ"  # Performance Qualification
    UNIT = "Unit"
    INTEGRATION = "Integration"


class TestResult(str, Enum):
    __test__ = False
    PASSED = "Passed"
    FAILED = "Failed"
    BLOCKED = "Blocked"
    NOT_RUN = "Not_Run"


class RiskSeverity(str, Enum):
    CRITICAL = "Critical"
    MAJOR = "Major"
    MINOR = "Minor"
    NEGLIGIBLE = "Negligible"


class BaseGxPEntity(BaseModel):
    """Base class for all GxP entities with RDF and graph export capabilities."""
    model_config = ConfigDict(use_enum_values=True, arbitrary_types_allowed=True)

    id: str = Field(..., description="Unique entity identifier, e.g. URS-001, SYS-01")
    title: str = Field(..., description="Short title or name of the entity")
    description: Optional[str] = Field(None, description="Detailed description")
    gxp_criticality: GxPCriticality = Field(default=GxPCriticality.HIGH)
    version: str = Field(default="1.0.0")
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    @property
    def uri(self) -> URIRef:
        return GXP[self.id]

    def to_rdf(self, graph: rdflib.Graph) -> URIRef:
        """Serialize entity to RDF graph. Subclasses should extend."""
        u = self.uri
        graph.add((u, RDF.type, GXP.ValidationEntity))
        graph.add((u, GXP.id, Literal(self.id, datatype=XSD.string)))
        graph.add((u, GXP.title, Literal(self.title, datatype=XSD.string)))
        if self.description:
            graph.add((u, GXP.description, Literal(self.description, datatype=XSD.string)))
        graph.add((u, GXP.gxpCriticality, Literal(str(self.gxp_criticality), datatype=XSD.string)))
        graph.add((u, GXP.version, Literal(self.version, datatype=XSD.string)))
        return u


class GxPSystem(BaseGxPEntity):
    """A validated computerized system, module, or platform."""
    status: ValidationStatus = Field(default=ValidationStatus.APPROVED)
    vendor: Optional[str] = None
    system_owner: Optional[str] = None
    gamp_category: Optional[int] = Field(default=4, description="GAMP 5 category (1, 3, 4, 5)")

    def to_rdf(self, graph: rdflib.Graph) -> URIRef:
        u = super().to_rdf(graph)
        graph.add((u, RDF.type, GXP.System))
        graph.add((u, GXP.status, Literal(str(self.status), datatype=XSD.string)))
        return u


class Requirement(BaseGxPEntity):
    """Validation requirement (URS, FRS, or DS)."""
    system_id: str = Field(..., description="Associated GxP system ID")
    csa_category: CSACategory = Field(default=CSACategory.DIRECT_IMPACT)
    status: ValidationStatus = Field(default=ValidationStatus.APPROVED)
    implements_id: Optional[str] = Field(None, description="Parent requirement ID implemented by this requirement")
    governed_by_sop_id: Optional[str] = Field(None, description="Governing SOP identifier")

    def to_rdf(self, graph: rdflib.Graph) -> URIRef:
        u = super().to_rdf(graph)
        graph.add((u, RDF.type, GXP.Requirement))
        graph.add((u, GXP.belongsToSystem, GXP[self.system_id]))
        graph.add((u, GXP.csaCategory, Literal(str(self.csa_category), datatype=XSD.string)))
        graph.add((u, GXP.status, Literal(str(self.status), datatype=XSD.string)))
        if self.implements_id:
            graph.add((u, GXP.implements, GXP[self.implements_id]))
        if self.governed_by_sop_id:
            graph.add((u, GXP.governedBy, GXP[self.governed_by_sop_id]))
        return u


class UserRequirement(Requirement):
    def to_rdf(self, graph: rdflib.Graph) -> URIRef:
        u = super().to_rdf(graph)
        graph.add((u, RDF.type, GXP.UserRequirement))
        return u


class FunctionalRequirement(Requirement):
    def to_rdf(self, graph: rdflib.Graph) -> URIRef:
        u = super().to_rdf(graph)
        graph.add((u, RDF.type, GXP.FunctionalRequirement))
        return u


class DesignSpecification(Requirement):
    def to_rdf(self, graph: rdflib.Graph) -> URIRef:
        u = super().to_rdf(graph)
        graph.add((u, RDF.type, GXP.DesignSpecification))
        return u


class RiskItem(BaseGxPEntity):
    """FMEA / CSA Risk Assessment entry."""
    system_id: str
    failure_mode: str
    severity: RiskSeverity = Field(default=RiskSeverity.MAJOR)
    probability: int = Field(default=3, ge=1, le=5)
    detectability: int = Field(default=3, ge=1, le=5)
    csa_category: CSACategory = Field(default=CSACategory.DIRECT_IMPACT)
    associated_req_id: Optional[str] = None
    mitigated_by_ids: List[str] = Field(default_factory=list, description="IDs of requirements or tests mitigating this risk")

    @property
    def risk_score(self) -> int:
        sev_map = {RiskSeverity.CRITICAL: 5, RiskSeverity.MAJOR: 4, RiskSeverity.MINOR: 2, RiskSeverity.NEGLIGIBLE: 1}
        return sev_map.get(self.severity, 3) * self.probability * self.detectability

    def to_rdf(self, graph: rdflib.Graph) -> URIRef:
        u = super().to_rdf(graph)
        graph.add((u, RDF.type, GXP.RiskItem))
        graph.add((u, GXP.belongsToSystem, GXP[self.system_id]))
        graph.add((u, GXP.severity, Literal(str(self.severity), datatype=XSD.string)))
        graph.add((u, GXP.csaCategory, Literal(str(self.csa_category), datatype=XSD.string)))
        graph.add((u, GXP.riskScore, Literal(self.risk_score, datatype=XSD.integer)))
        if self.associated_req_id:
            graph.add((GXP[self.associated_req_id], GXP.hasRisk, u))
        for mit_id in self.mitigated_by_ids:
            graph.add((GXP[mit_id], GXP.mitigates, u))
        return u


class TestCase(BaseGxPEntity):
    """Validation test case / protocol."""
    __test__ = False
    test_type: TestType = Field(default=TestType.SCRIPTED)
    protocol_type: TestProtocolType = Field(default=TestProtocolType.OQ)
    status: ValidationStatus = Field(default=ValidationStatus.APPROVED)
    verifies_req_ids: List[str] = Field(default_factory=list)
    verifies_risk_ids: List[str] = Field(default_factory=list)
    mitigates_risk_ids: List[str] = Field(default_factory=list)

    def to_rdf(self, graph: rdflib.Graph) -> URIRef:
        u = super().to_rdf(graph)
        graph.add((u, RDF.type, GXP.TestCase))
        if self.test_type == TestType.SCRIPTED:
            graph.add((u, RDF.type, GXP.ScriptedTestCase))
        elif self.test_type in (TestType.UNSCRIPTED, TestType.EXPLORATORY):
            graph.add((u, RDF.type, GXP.UnscriptedTestCase))

        graph.add((u, GXP.testType, Literal(str(self.test_type), datatype=XSD.string)))
        graph.add((u, GXP.status, Literal(str(self.status), datatype=XSD.string)))

        for req_id in self.verifies_req_ids:
            graph.add((u, GXP.verifies, GXP[req_id]))
        for rk_id in self.verifies_risk_ids:
            graph.add((u, GXP.verifies, GXP[rk_id]))
        for rk_id in self.mitigates_risk_ids:
            graph.add((u, GXP.mitigates, GXP[rk_id]))
        return u


class ExecutionRun(BaseModel):
    """Documented test execution evidence (ALCOA+)."""
    id: str
    test_case_id: str
    run_timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    operator_id: str
    result: TestResult = Field(default=TestResult.PASSED)
    evidence_summary: str
    signature: Optional[str] = None

    def to_rdf(self, graph: rdflib.Graph) -> URIRef:
        u = GXP[self.id]
        graph.add((u, RDF.type, GXP.ExecutionRun))
        graph.add((u, GXP.id, Literal(self.id, datatype=XSD.string)))
        graph.add((GXP[self.test_case_id], GXP.hasExecutionRun, u))
        graph.add((u, GXP.executionResult, Literal(str(self.result), datatype=XSD.string)))
        graph.add((u, GXP.operatorId, Literal(self.operator_id, datatype=XSD.string)))
        graph.add((u, GXP.timestamp, Literal(self.run_timestamp.isoformat(), datatype=XSD.dateTime)))
        if self.signature:
            graph.add((u, GXP.signature, Literal(self.signature, datatype=XSD.string)))
        return u


class ChangeRequest(BaseGxPEntity):
    """Formal GxP Change Control."""
    justification: str = Field(..., description="Regulatory and technical rationale")
    proposed_by: str
    status: ValidationStatus = Field(default=ValidationStatus.DRAFT)
    impacted_system_ids: List[str] = Field(default_factory=list)
    impacted_req_ids: List[str] = Field(default_factory=list)
    impacted_test_ids: List[str] = Field(default_factory=list)
    operator_id: Optional[str] = None
    signature: Optional[str] = None

    def to_rdf(self, graph: rdflib.Graph) -> URIRef:
        u = super().to_rdf(graph)
        graph.add((u, RDF.type, GXP.ChangeRequest))
        graph.add((u, GXP.justification, Literal(self.justification, datatype=XSD.string)))
        graph.add((u, GXP.status, Literal(str(self.status), datatype=XSD.string)))

        if self.operator_id:
            graph.add((u, GXP.operatorId, Literal(self.operator_id, datatype=XSD.string)))
        if self.signature:
            graph.add((u, GXP.signature, Literal(self.signature, datatype=XSD.string)))

        for sid in self.impacted_system_ids:
            graph.add((u, GXP.impacts, GXP[sid]))
        for rid in self.impacted_req_ids:
            graph.add((u, GXP.impacts, GXP[rid]))
        for tid in self.impacted_test_ids:
            graph.add((u, GXP.impacts, GXP[tid]))
        return u


class SOPDocument(BaseModel):
    """Standard Operating Procedure for vector storage & regulatory retrieval."""
    id: str
    title: str
    category: str = Field(default="Validation", description="e.g. Change Control, Data Integrity, CSV, CSA")
    version: str = "1.0.0"
    content: str
    effective_date: str = "2026-01-01"
    applicable_systems: List[str] = Field(default_factory=list)


class ValidationViolation(BaseModel):
    """Structured SHACL validation violation report."""
    focus_node: str
    result_path: Optional[str] = None
    severity: str
    message: str
    source_shape: Optional[str] = None


class ValidationReport(BaseModel):
    """Overall conformance report returned by SHACL validator."""
    conforms: bool
    total_violations: int
    violations: List[ValidationViolation] = Field(default_factory=list)
    validation_timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    details: Optional[str] = None


class ImpactGraphResult(BaseModel):
    """Structured result of a blast-radius / change impact graph traversal."""
    model_config = ConfigDict(arbitrary_types_allowed=True)

    target_id: str
    directly_impacted_requirements: List[Dict[str, Any]] = Field(default_factory=list)
    dependent_child_requirements: List[Dict[str, Any]] = Field(default_factory=list)
    affected_risks: List[Dict[str, Any]] = Field(default_factory=list)
    tests_requiring_re_execution: List[Dict[str, Any]] = Field(default_factory=list)
    governing_sops: List[Dict[str, Any]] = Field(default_factory=list)

    def __getitem__(self, item: str) -> Any:
        if hasattr(self, item):
            return getattr(self, item)
        raise KeyError(item)

    def __contains__(self, item: str) -> bool:
        return hasattr(self, item)

    def get(self, item: str, default: Any = None) -> Any:
        return getattr(self, item, default)

    def keys(self):
        return self.model_dump().keys()

    def values(self):
        return self.model_dump().values()

    def items(self):
        return self.model_dump().items()

