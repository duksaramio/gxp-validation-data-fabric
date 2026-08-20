"""Configuration settings for the GxP Validation Data Fabric."""

from pathlib import Path
from typing import Literal
from pydantic_settings import BaseSettings, SettingsConfigDict
from pydantic import Field


class FabricConfig(BaseSettings):
    """Data Fabric configuration with environment variable overrides."""

    model_config = SettingsConfigDict(
        env_prefix="GXP_FABRIC_",
        env_file=".env",
        extra="ignore"
    )

    # Base Paths
    BASE_DIR: Path = Path(__file__).resolve().parent.parent
    ONTOLOGY_DIR: Path = Field(default_factory=lambda: Path(__file__).resolve().parent / "ontology")
    SCHEMA_PATH: Path = Field(default_factory=lambda: Path(__file__).resolve().parent / "ontology" / "schema.ttl")
    SHAPES_PATH: Path = Field(default_factory=lambda: Path(__file__).resolve().parent / "ontology" / "shapes.ttl")
    
    # Storage Paths
    DATA_DIR: Path = Field(default_factory=lambda: Path(__file__).resolve().parent.parent / "data")
    AUDIT_LOG_PATH: Path = Field(default_factory=lambda: Path(__file__).resolve().parent.parent / "data" / "audit_trail.jsonl")

    # Graph Store Settings (Bolt / Memgraph / Neo4j or In-Memory NetworkX)
    USE_IN_MEMORY_GRAPH: bool = True
    GRAPH_STORE_TYPE: Literal["in_memory", "bolt"] = "in_memory"
    NEO4J_URI: str = "bolt://localhost:7687"
    NEO4J_USER: str = "neo4j"
    NEO4J_PASSWORD: str = "password"
    NEO4J_DATABASE: str = "neo4j"
    MEMGRAPH_URI: str = "bolt://localhost:7687"

    # Vector Store & Embeddings
    QDRANT_LOCATION: str = ":memory:"  # or path / URL
    QDRANT_COLLECTION: str = "gxp_sops_and_specs"
    EMBEDDING_MODEL: str = "all-MiniLM-L6-v2"
    EMBEDDING_DIM: int = 384
    USE_LOCAL_FALLBACK_EMBEDDINGS: bool = True

    # Pydantic AI & LLM Settings
    AGENT_MODEL: str = "test"  # 'test', 'openai:gpt-4o', 'gemini-1.5-pro', 'anthropic:claude-3-5-sonnet'
    AGENT_TEMPERATURE: float = 0.0

    # 21 CFR Part 11 & CSA Regulatory Gate Rules
    DEFAULT_OPERATOR_ID: str = "VAL-SYS-ADMIN-01"
    STRICT_SHACL_ENFORCEMENT: bool = True
    ALLOW_UNTESTED_LOW_RISK: bool = False  # CSA: All GxP items need documented assurance

    # Langfuse Observability
    LANGFUSE_ENABLED: bool = False
    LANGFUSE_PUBLIC_KEY: str = ""
    LANGFUSE_SECRET_KEY: str = ""
    LANGFUSE_HOST: str = "https://cloud.langfuse.com"


# Singleton instance
config = FabricConfig()
