"""Structured compliance and graph traversal tools for Pydantic AI agents."""

from dataclasses import dataclass
from typing import Dict, Any, List, Optional
from pydantic_ai import RunContext

from src.core.graph_store import KuzuGraphStore
from src.core.vector_store import QdrantVectorStore
from src.core.shacl_validator import SHACLValidator
from src.audit.audit_logger import AuditLogger, AuditActionType


@dataclass
class AgentDependencies:
    """Shared contextual dependencies injected into agent tool calls."""
    graph_store: KuzuGraphStore
    vector_store: QdrantVectorStore
    shacl_validator: SHACLValidator
    audit_logger: AuditLogger
    operator_id: str = "VAL-LEAD-01"


def traverse_change_blast_radius(
    ctx: RunContext[AgentDependencies],
    change_or_entity_id: str,
) -> Dict[str, Any]:
    """Traverse the knowledge graph to determine the full upstream and downstream blast radius of a change."""
    deps = ctx.deps
    blast_radius = deps.graph_store.get_blast_radius(change_or_entity_id)

    # Log tool reasoning step to ALCOA+ audit trail
    deps.audit_logger.log_event(
        action_type=AuditActionType.AGENT_REASONING_STEP,
        entity_id=change_or_entity_id,
        operator_id=deps.operator_id,
        justification="Executed Cypher graph traversal for blast-radius impact analysis",
        payload={
            "tool": "traverse_change_blast_radius",
            "target": change_or_entity_id,
            "direct_impacted_count": len(blast_radius["directly_impacted_requirements"]),
            "dependent_child_count": len(blast_radius["dependent_child_requirements"]),
            "affected_risks_count": len(blast_radius["affected_risks"]),
            "tests_requiring_re_execution_count": len(blast_radius["tests_requiring_re_execution"]),
        },
    )

    return blast_radius


def validate_shacl_conformance(
    ctx: RunContext[AgentDependencies],
    turtle_data: Optional[str] = None,
) -> Dict[str, Any]:
    """Validate RDF data or current system conformance against SHACL shapes and CSA risk-to-test gates."""
    deps = ctx.deps
    if turtle_data:
        report = deps.shacl_validator.validate_turtle(turtle_data)
    else:
        # Validate baseline graph
        report = deps.shacl_validator.validate_graph(deps.shacl_validator.ontology_graph)

    deps.audit_logger.log_event(
        action_type=AuditActionType.SHACL_VALIDATION,
        entity_id="SHACL_GATE_CHECK",
        operator_id=deps.operator_id,
        justification="Evaluated pySHACL conformance and CSA risk-to-test gates",
        payload={
            "conforms": report.conforms,
            "violations_count": report.total_violations,
        },
    )

    return {
        "conforms": report.conforms,
        "total_violations": report.total_violations,
        "violations": [v.model_dump() for v in report.violations],
        "details": report.details,
    }


def retrieve_regulatory_sops(
    ctx: RunContext[AgentDependencies],
    query: str,
    category: Optional[str] = None,
    limit: int = 3,
) -> List[Dict[str, Any]]:
    """Perform hybrid semantic vector search on governing SOPs, technical specs, and CSV policies in Qdrant."""
    deps = ctx.deps
    results = deps.vector_store.search_sops(query=query, limit=limit, category=category)

    deps.audit_logger.log_event(
        action_type=AuditActionType.AGENT_REASONING_STEP,
        entity_id="SOP_RETRIEVAL",
        operator_id=deps.operator_id,
        justification="Retrieved governing SOP policies from Qdrant vector store",
        payload={"query": query, "category": category, "results_found": len(results)},
    )

    return results


def generate_requirements_traceability_matrix(
    ctx: RunContext[AgentDependencies],
    system_id: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Retrieve end-to-end Requirements Traceability Matrix (RTM) from the property graph."""
    deps = ctx.deps
    return deps.graph_store.get_rtm(system_id=system_id)


def check_unmitigated_risks_and_orphans(
    ctx: RunContext[AgentDependencies],
) -> Dict[str, Any]:
    """Query the graph for orphaned requirements without tests or critical risks without mitigations."""
    deps = ctx.deps
    orphans = deps.graph_store.get_orphaned_requirements()
    unmitigated = deps.graph_store.get_unmitigated_risks()

    return {
        "orphaned_requirements": orphans,
        "unmitigated_risks": unmitigated,
        "has_gaps": len(orphans) > 0 or len(unmitigated) > 0,
    }
