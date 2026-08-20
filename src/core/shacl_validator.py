"""pySHACL validation engine for GxP semantic integrity and CSA gates."""

from pathlib import Path
from typing import List, Union, Optional
import rdflib
from rdflib import Graph, Namespace, URIRef, RDF, SH
import pyshacl

from src.config import config
from src.core.models import (
    BaseGxPEntity,
    ValidationReport,
    ValidationViolation,
)

GXP = Namespace("http://example.org/gxp#")


class SHACLValidator:
    """Validator executing pySHACL conformance checks against GxP ontologies and shapes."""

    def __init__(
        self,
        schema_path: Optional[Path] = None,
        shapes_path: Optional[Path] = None,
    ):
        self.schema_path = schema_path or config.SCHEMA_PATH
        self.shapes_path = shapes_path or config.SHAPES_PATH

        self.ontology_graph = Graph()
        if self.schema_path.exists():
            self.ontology_graph.parse(str(self.schema_path), format="turtle")

        self.shapes_graph = Graph()
        if self.shapes_path.exists():
            self.shapes_graph.parse(str(self.shapes_path), format="turtle")

    def validate_graph(self, data_graph: Graph) -> ValidationReport:
        """Run pySHACL validation on an RDF data graph."""
        conforms, results_graph, results_text = pyshacl.validate(
            data_graph=data_graph,
            shacl_graph=self.shapes_graph,
            ont_graph=self.ontology_graph,
            inference="rdfs",
            abort_on_first=False,
            allow_infos=True,
            allow_warnings=True,
            meta_shacl=False,
            advanced=True,
            js=False,
            debug=False,
        )

        violations: List[ValidationViolation] = []
        if not conforms:
            violations = self._parse_results_graph(results_graph)

        return ValidationReport(
            conforms=conforms,
            total_violations=len(violations),
            violations=violations,
            details=results_text if not conforms else "All SHACL gates passed successfully.",
        )

    def validate_entities(self, entities: List[BaseGxPEntity]) -> ValidationReport:
        """Serialize a list of Pydantic GxP entities to an RDF graph and validate."""
        graph = Graph()
        graph.bind("gxp", GXP)
        for entity in entities:
            entity.to_rdf(graph)
        return self.validate_graph(graph)

    def validate_turtle(self, turtle_content: str) -> ValidationReport:
        """Validate raw Turtle content against SHACL shapes."""
        graph = Graph()
        graph.bind("gxp", GXP)
        graph.parse(data=turtle_content, format="turtle")
        return self.validate_graph(graph)

    def _parse_results_graph(self, results_graph: Graph) -> List[ValidationViolation]:
        """Extract structured violation details from the pySHACL results graph."""
        violations = []
        sh_ns = Namespace("http://www.w3.org/ns/shacl#")

        for result in results_graph.subjects(RDF.type, sh_ns.ValidationResult):
            focus_node = results_graph.value(result, sh_ns.focusNode)
            result_path = results_graph.value(result, sh_ns.resultPath)
            result_severity = results_graph.value(result, sh_ns.resultSeverity)
            result_message = results_graph.value(result, sh_ns.resultMessage)
            source_shape = results_graph.value(result, sh_ns.sourceShape)

            focus_str = str(focus_node) if focus_node else "Unknown Focus"
            if focus_str.startswith(str(GXP)):
                focus_str = focus_str.replace(str(GXP), "gxp:")

            path_str = str(result_path) if result_path else None
            if path_str and path_str.startswith(str(GXP)):
                path_str = path_str.replace(str(GXP), "gxp:")

            sev_str = "Violation"
            if result_severity:
                sev_str = str(result_severity).split("#")[-1]

            msg_str = str(result_message) if result_message else "Constraint validation failed"

            shape_str = str(source_shape) if source_shape else None
            if shape_str and shape_str.startswith(str(GXP)):
                shape_str = shape_str.replace(str(GXP), "gxp:")

            violations.append(
                ValidationViolation(
                    focus_node=focus_str,
                    result_path=path_str,
                    severity=sev_str,
                    message=msg_str,
                    source_shape=shape_str,
                )
            )

        return violations
