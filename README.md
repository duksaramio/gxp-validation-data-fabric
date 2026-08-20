# GxP Validation Data Fabric Prototype

A production-grade, modular prototype of a **GxP Validation Data Fabric** designed for life sciences, pharmaceutical, and medtech software compliance (FDA 21 CFR Part 11, GAMP 5 2nd Edition, FDA Computer Software Assurance (CSA), and ALCOA+ data integrity principles).

---

## Architecture Overview

```mermaid
graph TD
    subgraph Layer1["Layer 1: Master Data & SHACL Ingestion Gate"]
        URS["Requirements (URS/FRS/DS)"] --> Models["Pydantic v2 Models"]
        Risks["Risk Assessments (FMEA/CSA)"] --> Models
        Tests["Test Protocols (IQ/OQ/PQ)"] --> Models
        CR["Change Requests"] --> Models
        Models --> RDFGraph["RDFLib Graph (schema.ttl)"]
        RDFGraph --> SHACL["pySHACL Engine (shapes.ttl)"]
        SHACL -->|Pass| IngestOK["Validated Knowledge Graph"]
        SHACL -->|Fail| RejectGate["Validation Conformance Violation"]
    end

    subgraph Layer2["Layer 2: Graph Traversal & Hybrid Retrieval"]
        IngestOK --> GraphStore["Dual-Mode Graph Store (Memgraph/Neo4j Bolt | NetworkX In-Memory)"]
        SOPDocs["SOPs, Tech Specs & Deviations"] --> Qdrant["Qdrant Vector Store (Dense Search)"]
        GraphStore --> Hybrid["Hybrid Retrieval & Blast Radius Engine"]
        Qdrant --> Hybrid
    end

    subgraph Layer3["Layer 3: Agentic Reasoning & Audit Lineage"]
        Hybrid --> Agent["Pydantic AI Change Impact Agent"]
        Agent --> Tools["Structured Compliance Tools"]
        Tools --> TraversalTool["Blast Radius Traversal Tool"]
        Tools --> SHACLTool["SHACL Re-verification Tool"]
        Tools --> SOPTool["SOP Retrieval Tool"]
        Tools --> RTMTool["RTM Traceability Matrix Tool"]
        Agent --> Assessment["Change Impact & Re-qualification Report"]
        Agent --> AuditLogger["21 CFR Part 11 Audit Logger (SHA-256 Hash Chain)"]
        Agent --> Langfuse["Langfuse Observability & Lineage"]
    end
```

---

## 3-Layer Architecture Highlights

### 1. Master Data & SHACL Ingestion Gate (`src/ontology/`, `src/core/models.py`, `src/core/shacl_validator.py`)
- **OWL Semantic Schema (`schema.ttl`)**: Formal ontology for `System`, `Requirement` (URS, FRS, DS), `RiskItem`, `TestCase`, `ExecutionRun`, `ChangeRequest`, `SOP`.
- **pySHACL Conformance Shapes (`shapes.ttl`)**:
  - **CSA High-Risk Test Gate**: High-criticality / Direct-Impact requirements **must** be verified with formal `Scripted` test cases.
  - **Traceability Completeness**: Closed / Approved requirements must have linked test protocols.
  - **Risk Mitigation Gate**: Critical/Major failure modes must have documented mitigations.
  - **21 CFR Part 11 Electronic Signature Gate**: Approved change requests require valid digital signatures and operator IDs.
- **Pydantic v2 Domain Models (`models.py`)**: Strict typing, data validation, and bidirectional RDFLib serialization.

### 2. Graph Traversal & Hybrid Retrieval (`src/core/graph_store.py`, `src/core/vector_store.py`)
- **Dual-Mode Graph Store (`graph_store.py`)**:
  - **`BoltGraphStore`**: Production-grade Cypher engine connecting to Memgraph or Neo4j over the official `neo4j` Bolt protocol driver.
  - **`InMemoryGraphStore`**: Zero-dependency `networkx` graph engine for instant local execution, test suites, and offline CLI demos.
  - Ingestion of nodes and typed relationships (`BELONGS_TO`, `IMPLEMENTS`, `HAS_RISK`, `MITIGATES`, `VERIFIES`, `IMPACTS`, `GOVERNED_BY`) and direct RDF triples.
  - Multi-tier **Blast Radius Analysis** (transitive dependencies across $n$-tier requirements returning structured `ImpactGraphResult`).
  - Requirements Traceability Matrix (RTM) generation and automated gap / orphan detection.
- **Qdrant Vector Store (`vector_store.py`)**:
  - Semantic vector indexing for unstructured SOPs, validation protocols, and technical specifications.
  - Hybrid retrieval combining dense vector similarity with metadata filtering.

### 3. Pydantic AI Agent & 21 CFR Part 11 Audit Lineage (`src/agents/`, `src/audit/`)
- **Pydantic AI Change Impact Agent (`change_impact_agent.py`)**:
  - Orchestrates blast radius graph traversal, SHACL gate re-verification, and SOP retrieval.
  - Generates structured, audit-ready `ChangeImpactAssessment` with FDA CSA-compliant re-qualification plans.
- **ALCOA+ Audit Trail & Tamper Evidence (`audit_logger.py`)**:
  - Cryptographic **SHA-256 block-hash chaining** (Merkle-style ledger).
  - Verifies chain continuity and detects unauthorized tampering or record modification.
  - Optional Langfuse tracing integration.

---

## Project Structure

```text
gxp_data_fabric/
├── pyproject.toml
├── run_demo.py                      # End-to-end interactive CLI demonstration
├── src/
│   ├── __init__.py
│   ├── config.py                    # Environment & fabric configuration
│   ├── ontology/
│   │   ├── schema.ttl               # Core OWL ontology definitions
│   │   └── shapes.ttl               # pySHACL validation rules (CSA risk-to-test gates)
│   ├── core/
│   │   ├── __init__.py
│   │   ├── models.py                # Pydantic v2 domain models with RDF/Graph export
│   │   ├── shacl_validator.py       # pySHACL execution engine & violation parser
│   │   ├── graph_store.py           # Dual-mode Bolt & NetworkX graph stores
│   │   └── vector_store.py          # Qdrant vector store for SOP retrieval
│   ├── agents/
│   │   ├── __init__.py
│   │   ├── tools.py                 # Parameterized tools for impact traversal & lineage
│   │   └── change_impact_agent.py   # Pydantic AI agent & structured output models
│   └── audit/
│       ├── __init__.py
│       └── audit_logger.py          # 21 CFR Part 11 & ALCOA+ SHA-256 audit logger
└── tests/
    ├── __init__.py
    ├── test_shacl_gates.py          # pySHACL conformance & CSA gate test cases
    ├── test_graph_traversals.py     # Graph traversals, blast radius & RTM tests
    └── test_change_impact_agent.py  # Agent, tools, and audit integrity tests
```

---

## Getting Started

### 1. Environment Setup
```bash
# Create virtual environment and install dependencies
uv venv .venv
source .venv/bin/activate
uv pip install -e ".[dev]"
```

### 2. Running Automated Tests
```bash
source .venv/bin/activate
pytest tests/ -v
```

### 3. Running End-to-End Showcase Demonstration
```bash
source .venv/bin/activate
python run_demo.py
```
