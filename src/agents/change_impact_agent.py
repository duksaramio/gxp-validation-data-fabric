"""Pydantic AI Change Impact Assessment Agent with 21 CFR Part 11 audit lineage."""

from typing import List, Dict, Any, Optional
from pydantic import BaseModel, Field
from pydantic_ai import Agent
from pydantic_ai.models.test import TestModel

from src.config import config
from src.core.models import ChangeRequest
from src.audit.audit_logger import AuditActionType
from src.agents.tools import (
    AgentDependencies,
    traverse_change_blast_radius,
    validate_shacl_conformance,
    retrieve_regulatory_sops,
    generate_requirements_traceability_matrix,
    check_unmitigated_risks_and_orphans,
)


class RequalificationAction(BaseModel):
    """Specific test case or verification activity required for re-qualification."""
    test_id: str
    test_title: str
    test_type: str = Field(description="Scripted, Unscripted, Automated, or Exploratory")
    protocol_level: str = Field(description="IQ, OQ, PQ, Unit, Integration")
    justification: str
    priority: str = Field(description="Immediate, Post-Deployment, or Periodic")


class CSARiskAssessment(BaseModel):
    """Computer Software Assurance (CSA) risk evaluation."""
    overall_csa_category: str = Field(description="DirectImpact (High Risk), IndirectImpact (Medium), NoImpact (Low)")
    risk_summary: str
    patient_safety_impact: bool
    product_quality_impact: bool
    data_integrity_impact: bool
    mitigation_strategy: str


class RegulatoryComplianceGate(BaseModel):
    """Assessment of regulatory gates (SHACL, 21 CFR Part 11, GAMP 5)."""
    shacl_conformance: bool
    part_11_electronic_signature_required: bool
    gamp_category: int
    governing_sops: List[str] = Field(default_factory=list)
    compliance_flags: List[str] = Field(default_factory=list)


class ChangeImpactAssessment(BaseModel):
    """Comprehensive, audit-ready change impact assessment report."""
    change_id: str
    title: str
    executive_summary: str
    blast_radius_summary: Dict[str, Any]
    csa_risk_assessment: CSARiskAssessment
    regulatory_gate: RegulatoryComplianceGate
    requalification_plan: List[RequalificationAction]
    audit_trail_reference: str
    approval_recommendation: str = Field(description="Approved, Rejected, or Requires_Remediation")


SYSTEM_PROMPT = """
You are an expert GxP Validation Engineer and FDA CSA (Computer Software Assurance) Specialist.
Your mission is to evaluate proposed Change Requests (CR) against the validated computerized system knowledge graph.

Follow these strict compliance protocols:
1. Always traverse the blast radius to discover directly impacted requirements, downstream dependencies (implements), affected risk items, and existing test protocols.
2. Search governing SOPs in the vector store (e.g. Change Control, CSV/CSA policy, Data Integrity) to identify mandatory procedural controls.
3. Verify SHACL gates: Ensure any High-Risk / Direct-Impact requirement is verified with formal Scripted testing under CSA rules.
4. Synthesize a structured, audit-ready Re-qualification Plan specifying exact test cases, protocol levels (IQ/OQ/PQ), and testing rigor.
5. All actions must be attributed and logged in accordance with 21 CFR Part 11 and ALCOA+ data integrity principles.
"""


def build_change_impact_agent(model_name: Optional[str] = None) -> Agent[AgentDependencies, ChangeImpactAssessment]:
    """Factory creating the Pydantic AI Agent with compliance tools."""
    selected_model = model_name or config.AGENT_MODEL

    if selected_model == "test":
        # Deterministic test model
        model = TestModel()
    else:
        model = selected_model

    agent = Agent(
        model=model,
        deps_type=AgentDependencies,
        output_type=ChangeImpactAssessment,
        system_prompt=SYSTEM_PROMPT,
    )

    # Register tools
    agent.tool(traverse_change_blast_radius)
    agent.tool(validate_shacl_conformance)
    agent.tool(retrieve_regulatory_sops)
    agent.tool(generate_requirements_traceability_matrix)
    agent.tool(check_unmitigated_risks_and_orphans)

    return agent


class ChangeImpactAgent:
    """High-level facade orchestrating change impact assessment and audit logging."""

    def __init__(self, model_name: Optional[str] = None):
        self.agent = build_change_impact_agent(model_name)

    def analyze_change(
        self,
        change_request: ChangeRequest,
        deps: AgentDependencies,
    ) -> ChangeImpactAssessment:
        """Execute full change impact assessment across Graph, Vector, SHACL, and Audit layers."""
        # 1. Traverse Graph Blast Radius
        blast = deps.graph_store.get_blast_radius(change_request.id)

        # 2. Retrieve Governing SOPs from Vector Store
        sop_matches = deps.vector_store.search_sops(
            query=f"Change control for {change_request.title} justification {change_request.justification}",
            limit=3,
        )
        governing_sop_ids = [s["sop_id"] for s in sop_matches if s.get("sop_id")]

        # 3. Check SHACL Gates
        shacl_report = deps.shacl_validator.validate_graph(deps.shacl_validator.ontology_graph)

        # 4. Evaluate CSA Risk
        has_direct_risk = any(
            r.get("csa_category") == "DirectImpact" or r.get("criticality") == "High"
            for r in blast["directly_impacted_requirements"]
        ) or any(
            rk.get("severity") in ("Critical", "Major")
            for rk in blast["affected_risks"]
        )

        csa_category = "DirectImpact" if has_direct_risk else "IndirectImpact"
        patient_safety = any("patient" in str(rk.get("title", "")).lower() or rk.get("severity") == "Critical" for rk in blast["affected_risks"])
        data_integrity = any("audit" in str(r.get("title", "")).lower() or "signature" in str(r.get("title", "")).lower() for r in blast["directly_impacted_requirements"])
        product_quality = has_direct_risk

        # 5. Determine Requalification Plan
        requal_actions: List[RequalificationAction] = []
        for test in blast["tests_requiring_re_execution"]:
            t_type = test.get("test_type", "Scripted")
            # If high risk under CSA, must be scripted
            if has_direct_risk and t_type not in ("Scripted", "Automated"):
                t_type = "Scripted"

            proto = test.get("protocol_type", "OQ")
            requal_actions.append(
                RequalificationAction(
                    test_id=test["id"],
                    test_title=test["title"],
                    test_type=t_type,
                    protocol_level=proto,
                    justification=f"Re-verify {test.get('verifying_req', 'impacted requirement')} following change {change_request.id}",
                    priority="Immediate",
                )
            )

        if not requal_actions:
            # Fallback re-qualification action if no direct test was pre-linked
            for req in blast["directly_impacted_requirements"]:
                requal_actions.append(
                    RequalificationAction(
                        test_id=f"REVAL-{req['id']}",
                        test_title=f"Verification of {req['title']}",
                        test_type="Scripted" if has_direct_risk else "Unscripted",
                        protocol_level="OQ",
                        justification=f"Ensure functional correctness of {req['id']}",
                        priority="Immediate",
                    )
                )

        # 6. Assess Regulatory Gates
        flags = []
        if has_direct_risk:
            flags.append("CSA Direct Impact: Formal Scripted Testing Mandated")
        if not change_request.signature:
            flags.append("21 CFR Part 11: Electronic signature required before final deployment")
        if not shacl_report.conforms:
            flags.append(f"SHACL Gate Warning: {shacl_report.total_violations} baseline schema violations detected")

        # 7. Log Assessment Event to 21 CFR Part 11 Audit Trail
        audit_record = deps.audit_logger.log_event(
            action_type=AuditActionType.IMPACT_ASSESSMENT_EXECUTED,
            entity_id=change_request.id,
            operator_id=deps.operator_id,
            justification=f"Completed automated change impact & CSA re-qualification assessment for {change_request.id}",
            payload={
                "change_id": change_request.id,
                "csa_category": csa_category,
                "impacted_requirements_count": len(blast["directly_impacted_requirements"]),
                "requalification_actions_count": len(requal_actions),
            },
        )

        assessment = ChangeImpactAssessment(
            change_id=change_request.id,
            title=change_request.title,
            executive_summary=(
                f"Automated GxP Change Impact Analysis for {change_request.id} ('{change_request.title}'). "
                f"Evaluated {len(blast['directly_impacted_requirements'])} directly impacted requirements, "
                f"{len(blast['dependent_child_requirements'])} downstream dependencies, and "
                f"{len(blast['affected_risks'])} risk items. CSA classification: {csa_category}."
            ),
            blast_radius_summary=blast,
            csa_risk_assessment=CSARiskAssessment(
                overall_csa_category=csa_category,
                risk_summary=f"Risk profile evaluated with {len(blast['affected_risks'])} associated failure modes.",
                patient_safety_impact=patient_safety,
                product_quality_impact=product_quality,
                data_integrity_impact=data_integrity,
                mitigation_strategy="Execute targeted regression testing according to GAMP 5 and FDA CSA risk gates.",
            ),
            regulatory_gate=RegulatoryComplianceGate(
                shacl_conformance=shacl_report.conforms,
                part_11_electronic_signature_required=True,
                gamp_category=4,
                governing_sops=governing_sop_ids or ["SOP-VAL-401"],
                compliance_flags=flags,
            ),
            requalification_plan=requal_actions,
            audit_trail_reference=f"AuditRecord seq #{audit_record.sequence_num} (Hash: {audit_record.record_hash[:16]}...)",
            approval_recommendation="Approved" if shacl_report.conforms else "Requires_Remediation",
        )

        return assessment
