#!/usr/bin/env python3
"""GxP Validation Data Fabric - End-to-End Showcase Demonstration.

Demonstrates the 3-layer architecture:
1. Master Data & SHACL Ingestion Gate (pySHACL / RDFLib / Pydantic v2)
2. Graph Traversal & Hybrid Retrieval (Memgraph/Neo4j Bolt & NetworkX in-memory graph with Qdrant vector store)
3. Pydantic AI Agent with 21 CFR Part 11 & ALCOA+ Audit Lineage
"""

import sys
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.tree import Tree
from rich.text import Text

from src.core.models import (
    GxPSystem,
    UserRequirement,
    FunctionalRequirement,
    DesignSpecification,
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
from src.core.shacl_validator import SHACLValidator
from src.core.graph_store import InMemoryGraphStore, BaseGraphStore, get_graph_store
from src.core.vector_store import QdrantVectorStore
from src.audit.audit_logger import AuditLogger, AuditActionType
from src.agents.tools import AgentDependencies
from src.agents.change_impact_agent import ChangeImpactAgent

console = Console()


def print_banner():
    banner_text = r"""
   ______      ____   _    __      ___     __      __  _             ____        __          ______      __           _     
  / ____/  __ / __ \ | |  / /___ _/ (_)___/ /___ _/ /_(_)___  ____  / __ \____ _/ /_____ _  / ____/___ _/ /_  _____(_)____
 / / __ | |/_/ /_/ / | | / / __ `/ / / __  / __ `/ __/ / __ \/ __ \/ / / / __ `/ __/ __ `/ / /_  / __ `/ __ \/ ___/ / ___/
/ /_/ /_>  </ ____/  | |/ / /_/ / / / /_/ / /_/ / /_/ / /_/ / / / / /_/ / /_/ / /_/ /_/ / / __/ / /_/ / /_/ / /  / / /__  
\____//_/|_/_/       |___/\__,_/_/_/\__,_/\__,_/\__/_/\____/_/ /_/_____/\__,_/\__/\__,_/ /_/    \__,_/_.___/_/  /_/\___/   
    """
    console.print(Panel(Text(banner_text, style="bold cyan"), title="[bold white]Life Sciences & MedTech Computer Software Assurance[/bold white]", subtitle="[bold yellow]21 CFR Part 11 • GAMP 5 • FDA CSA • pySHACL • Memgraph/Neo4j & NetworkX • Qdrant • Pydantic AI[/bold yellow]"))


def main():
    print_banner()

    # ==========================================================================
    # STEP 1: Initialize Infrastructure & Ingest Master Data
    # ==========================================================================
    console.print("\n[bold green]═══ STEP 1: Master Data Ingestion & pySHACL Gate Verification ═══[/bold green]")

    shacl_validator = SHACLValidator()
    graph_store: BaseGraphStore = get_graph_store(use_in_memory=True)
    vector_store = QdrantVectorStore(location=":memory:")
    audit_logger = AuditLogger()

    operator_id = "VAL-DIR-01"

    # Define GxP Systems
    sys_scada = GxPSystem(
        id="SYS-SCADA-01",
        title="Bioreactor SCADA & Process Automation System",
        gxp_criticality=GxPCriticality.HIGH,
        status=ValidationStatus.APPROVED,
        gamp_category=4,
        vendor="Sartorius / DeltaV",
    )
    sys_ems = GxPSystem(
        id="SYS-EMS-02",
        title="Cleanroom Environmental Monitoring System",
        gxp_criticality=GxPCriticality.HIGH,
        status=ValidationStatus.APPROVED,
        gamp_category=4,
        vendor="Vaisala",
    )

    # Define SOPs
    sop_change = SOPDocument(
        id="SOP-VAL-401",
        title="Computerized System Validation (CSV) Change Control Policy",
        category="Change Control",
        version="3.2.0",
        content=(
            "All changes to GAMP Category 4 and 5 computerized systems impacting GxP critical process parameters "
            "must undergo formal blast-radius impact analysis, pySHACL semantic gate checks, and risk-commensurate "
            "re-qualification. Under FDA CSA guidelines, Direct-Impact features require formal scripted OQ testing."
        ),
        applicable_systems=[sys_scada.id, sys_ems.id],
    )
    sop_di = SOPDocument(
        id="SOP-QA-105",
        title="21 CFR Part 11 Electronic Records & Signatures Governance",
        category="Data Integrity",
        version="2.0.0",
        content=(
            "Electronic audit trails must be attributable, legible, contemporaneous, original, and accurate (ALCOA+). "
            "All electronic signatures must be cryptographically bound to the approval payload and verified for chain integrity."
        ),
        applicable_systems=[sys_scada.id, sys_ems.id],
    )

    # Ingest SOPs into Vector Store & Graph
    vector_store.add_sops([sop_change, sop_di])
    graph_store.ingest_sop(sop_change)
    graph_store.ingest_sop(sop_di)

    # Define Requirements Hierarchy (URS -> FRS -> DS)
    urs_ph = UserRequirement(
        id="URS-BIO-01",
        title="Continuous pH Monitoring and Automatic Titration",
        system_id=sys_scada.id,
        gxp_criticality=GxPCriticality.HIGH,
        csa_category=CSACategory.DIRECT_IMPACT,
        status=ValidationStatus.APPROVED,
        governed_by_sop_id=sop_change.id,
    )
    frs_pid = FunctionalRequirement(
        id="FRS-BIO-101",
        title="PID Closed-Loop Controller for Acid/Base Pumps",
        system_id=sys_scada.id,
        gxp_criticality=GxPCriticality.HIGH,
        csa_category=CSACategory.DIRECT_IMPACT,
        status=ValidationStatus.APPROVED,
        implements_id=urs_ph.id,
    )
    ds_pump = DesignSpecification(
        id="DS-BIO-201",
        title="Peristaltic Pump Stepper Motor Driver Interface",
        system_id=sys_scada.id,
        gxp_criticality=GxPCriticality.HIGH,
        csa_category=CSACategory.DIRECT_IMPACT,
        status=ValidationStatus.APPROVED,
        implements_id=frs_pid.id,
    )

    # Define Risk Assessment (FMEA / CSA)
    risk_ph = RiskItem(
        id="RISK-BIO-01",
        title="Acid Over-Titration Leading to Batch Acidification",
        system_id=sys_scada.id,
        failure_mode="Sensor lag causes overshoot in acid pump delivery, lowering pH below 6.5 and lysing cells",
        severity=RiskSeverity.CRITICAL,
        csa_category=CSACategory.DIRECT_IMPACT,
        associated_req_id=urs_ph.id,
        mitigated_by_ids=["TC-OQ-101"],
    )

    # Define Scripted Test Cases satisfying CSA High-Risk & Traceability Gates
    tc_oq = TestCase(
        id="TC-OQ-101",
        title="OQ Formal Scripted Test: pH Control Range & Failsafe Interlock",
        test_type=TestType.SCRIPTED,
        protocol_type=TestProtocolType.OQ,
        status=ValidationStatus.APPROVED,
        verifies_req_ids=[urs_ph.id, frs_pid.id],
        verifies_risk_ids=[risk_ph.id],
        mitigates_risk_ids=[risk_ph.id],
    )
    tc_iq = TestCase(
        id="TC-IQ-201",
        title="IQ Formal Scripted Test: Peristaltic Pump Stepper Driver Interface",
        test_type=TestType.SCRIPTED,
        protocol_type=TestProtocolType.IQ,
        status=ValidationStatus.APPROVED,
        verifies_req_ids=[ds_pump.id],
    )

    entities = [sys_scada, sys_ems, urs_ph, frs_pid, ds_pump, risk_ph, tc_oq, tc_iq]

    # Ingest into Graph Store
    graph_store.ingest_entities(entities)

    # Run pySHACL Conformance Gate
    report = shacl_validator.validate_entities(entities)
    if report.conforms:
        console.print("[bold green]✓ SHACL Conformance Gate: PASSED (0 violations)[/bold green]")
    else:
        console.print(f"[bold red]✗ SHACL Conformance Gate FAILED ({report.total_violations} violations)[/bold red]")
        for v in report.violations:
            console.print(f"  [red]• {v.source_shape}: {v.message}[/red]")

    # Log Master Data Ingestion to 21 CFR Part 11 Audit Trail
    audit_logger.log_event(
        action_type=AuditActionType.INGEST_MASTER_DATA,
        entity_id="MASTER_DATA_LOAD",
        operator_id=operator_id,
        justification="Baseline GxP validation data fabric load for Bioreactor SCADA & EMS",
        payload={"systems": 2, "requirements": 3, "risks": 1, "test_cases": 2, "sops": 2},
    )

    # Display Master Data Summary Table
    table = Table(title="Ingested GxP Master Data Summary", header_style="bold magenta")
    table.add_column("Entity ID", style="cyan")
    table.add_column("Type", style="green")
    table.add_column("Title", style="white")
    table.add_column("Criticality", style="yellow")
    table.add_column("CSA Category", style="blue")
    table.add_column("Status", style="magenta")

    for e in [sys_scada, urs_ph, frs_pid, ds_pump, risk_ph, tc_oq, tc_iq]:
        table.add_row(
            e.id,
            e.__class__.__name__,
            e.title,
            str(e.gxp_criticality),
            str(getattr(e, "csa_category", "N/A")),
            str(getattr(e, "status", "N/A")),
        )
    console.print(table)

    # ==========================================================================
    # STEP 2: Graph Traversals & Hybrid Retrieval
    # ==========================================================================
    console.print("\n[bold green]═══ STEP 2: Embedded Graph Traversals & Hybrid Retrieval ═══[/bold green]")

    # 1. Requirements Traceability Matrix (RTM)
    rtm = graph_store.get_rtm(system_id=sys_scada.id)
    rtm_table = Table(title=f"Requirements Traceability Matrix (RTM) - {sys_scada.id}", header_style="bold blue")
    rtm_table.add_column("Req ID", style="cyan")
    rtm_table.add_column("Requirement Title", style="white")
    rtm_table.add_column("Risk ID", style="red")
    rtm_table.add_column("Risk Severity", style="red")
    rtm_table.add_column("Test ID", style="green")
    rtm_table.add_column("Test Title", style="white")
    rtm_table.add_column("Test Type", style="yellow")

    for row in rtm:
        rtm_table.add_row(
            row.get("req_id", ""),
            row.get("req_title", ""),
            row.get("risk_id") or "None",
            row.get("risk_severity") or "None",
            row.get("test_id") or "[bold red]UNTESTED[/bold red]",
            row.get("test_title") or "None",
            row.get("test_type") or "None",
        )
    console.print(rtm_table)

    # 2. Hybrid Retrieval from Qdrant
    console.print("\n[bold cyan]Querying Qdrant Vector Store for Governing SOPs:[/bold cyan]")
    sop_query = "What are the re-qualification and change control requirements for critical process parameters?"
    matched_sops = vector_store.search_sops(sop_query, limit=2)
    for m in matched_sops:
        console.print(Panel(
            f"[bold yellow]{m['title']} (v{m['version']})[/bold yellow]\n"
            f"[italic]{m['content']}[/italic]\n\n"
            f"[dim]Cosine Relevance Score: {m['score']:.4f} | Category: {m['category']}[/dim]",
            title=f"[cyan]{m['sop_id']}[/cyan]",
        ))

    # ==========================================================================
    # STEP 3: Pydantic AI Agentic Change Impact Assessment
    # ==========================================================================
    console.print("\n[bold green]═══ STEP 3: Agentic Change Impact Assessment (Pydantic AI) ═══[/bold green]")

    # Submit a High-Impact Change Request
    cr = ChangeRequest(
        id="CR-2026-104",
        title="Upgrade Multi-Variable PID Controller Algorithm for pH & DO",
        justification="Improve response time and eliminate overshoot during high-density CHO cell perfusion runs.",
        proposed_by="Dr. Evelyn Vance (Lead Process Automation)",
        status=ValidationStatus.PENDING_REVIEW,
        gxp_criticality=GxPCriticality.HIGH,
        impacted_system_ids=[sys_scada.id],
        impacted_req_ids=[urs_ph.id],
    )
    graph_store.ingest_change_request(cr)

    deps = AgentDependencies(
        graph_store=graph_store,
        vector_store=vector_store,
        shacl_validator=shacl_validator,
        audit_logger=audit_logger,
        operator_id=operator_id,
    )

    console.print(f"[bold yellow]Analyzing Change Request {cr.id} with Pydantic AI Agent...[/bold yellow]")
    agent_facade = ChangeImpactAgent()
    assessment = agent_facade.analyze_change(change_request=cr, deps=deps)

    # Display Blast Radius Tree
    tree = Tree(f"[bold cyan]Blast Radius Analysis for {cr.id}[/bold cyan]")
    direct_branch = tree.add("[bold yellow]Directly Impacted Requirements[/bold yellow]")
    for r in assessment.blast_radius_summary["directly_impacted_requirements"]:
        direct_branch.add(f"[cyan]{r['id']}[/cyan]: {r['title']} (Criticality: {r['criticality']})")

    child_branch = tree.add("[bold blue]Downstream Dependent Requirements (implements*)[/bold blue]")
    for c in assessment.blast_radius_summary["dependent_child_requirements"]:
        child_branch.add(f"[blue]{c['id']}[/blue]: {c['title']} ({c.get('req_type', 'Req')})")

    risk_branch = tree.add("[bold red]Affected Risk Items (hasRisk)[/bold red]")
    for rk in assessment.blast_radius_summary["affected_risks"]:
        risk_branch.add(f"[red]{rk['id']}[/red]: {rk['title']} (Severity: {rk['severity']})")

    test_branch = tree.add("[bold green]Test Protocols Requiring Re-Execution[/bold green]")
    for t in assessment.blast_radius_summary["tests_requiring_re_execution"]:
        test_branch.add(f"[green]{t['id']}[/green]: {t['title']} ({t['test_type']} {t['protocol_type']})")

    console.print(tree)

    # Display Re-Qualification Plan Table
    plan_table = Table(title="Generated Re-Qualification & Re-Testing Plan", header_style="bold green")
    plan_table.add_column("Test ID", style="cyan")
    plan_table.add_column("Protocol Level", style="blue")
    plan_table.add_column("Test Rigor (CSA)", style="yellow")
    plan_table.add_column("Test Title", style="white")
    plan_table.add_column("Priority", style="magenta")
    plan_table.add_column("Rationale", style="italic")

    for act in assessment.requalification_plan:
        plan_table.add_row(
            act.test_id,
            act.protocol_level,
            act.test_type,
            act.test_title,
            act.priority,
            act.justification,
        )
    console.print(plan_table)

    # ==========================================================================
    # STEP 4: 21 CFR Part 11 Audit Trail & Cryptographic Hash Chain
    # ==========================================================================
    console.print("\n[bold green]═══ STEP 4: 21 CFR Part 11 Audit Trail & Chain Verification ═══[/bold green]")

    audit_table = Table(title="Immutable 21 CFR Part 11 Audit Trail Ledger", header_style="bold cyan")
    audit_table.add_column("Seq #", style="yellow")
    audit_table.add_column("Timestamp (UTC)", style="white")
    audit_table.add_column("Operator ID", style="cyan")
    audit_table.add_column("Action Type", style="magenta")
    audit_table.add_column("Entity ID", style="blue")
    audit_table.add_column("Previous Hash (64-char SHA256)", style="dim")
    audit_table.add_column("Record Hash (64-char SHA256)", style="bold green")

    for rec in audit_logger.records:
        audit_table.add_row(
            str(rec.sequence_num),
            rec.timestamp_utc[:19],
            rec.operator_id,
            str(rec.action_type),
            rec.entity_id,
            f"{rec.prev_hash[:8]}...{rec.prev_hash[-6:]}",
            f"{rec.record_hash[:8]}...{rec.record_hash[-6:]}",
        )
    console.print(audit_table)

    # Verify Cryptographic Chain
    verification = audit_logger.verify_integrity()
    if verification["valid"]:
        console.print(Panel(
            f"[bold green]✓ ALCOA+ & 21 CFR Part 11 Cryptographic Verification: SUCCESS[/bold green]\n"
            f"[white]Total Verified Blocks:[/white] [cyan]{verification['total_records']}[/cyan]\n"
            f"[white]Latest Merkle-Root Hash:[/white] [green]{verification['latest_hash']}[/green]\n"
            f"[white]Status:[/white] [italic]{verification['status']}[/italic]",
            title="[bold green]Cryptographic Audit Trail Integrity Status[/bold green]",
        ))
    else:
        console.print(Panel(
            f"[bold red]✗ Audit Trail Compromised / Tampered![/bold red]\n{verification['error']}",
            title="[bold red]Audit Trail Verification Failed[/bold red]",
        ))

    console.print("\n[bold cyan]✨ GxP Validation Data Fabric Execution Complete! ✨[/bold cyan]\n")


if __name__ == "__main__":
    main()
