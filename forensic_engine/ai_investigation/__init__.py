"""Phase 11 Explainable AI-Assisted Digital Forensic Investigation package."""

from forensic_engine.ai_investigation.assistant_conversation import (
    AssistantConversationManager,
)
from forensic_engine.ai_investigation.context_builder import (
    ContextItem,
    InvestigationContextBuilder,
    InvestigationContextBundle,
)
from forensic_engine.ai_investigation.evidence_correlator import (
    CorrelatedRelationship,
    EvidenceCorrelationReport,
    correlate_investigation_evidence,
)
from forensic_engine.ai_investigation.evidence_gap_analyzer import (
    EvidenceGapItem,
    EvidenceGapReport,
    analyze_evidence_gaps,
)
from forensic_engine.ai_investigation.investigation_explainer import (
    StructuredForensicExplanation,
    build_investigation_explanation,
    build_temporal_interpretation,
)
from forensic_engine.ai_investigation.ml_interpreter import (
    MLInterpretationSummary,
    MLRecordInterpretation,
    interpret_ml_results,
)
from forensic_engine.ai_investigation.query_classifier import (
    QuestionClassification,
    classify_forensic_question,
)
from forensic_engine.ai_investigation.response_generator import (
    ResponseGenerator,
    VerificationReport,
    build_rag_citations,
    validate_grounded_response,
)
from forensic_engine.ai_investigation.summary_generator import (
    InvestigationSummaryPayload,
    generate_investigation_summary,
)

__all__ = [
    "AssistantConversationManager",
    "ContextItem",
    "CorrelatedRelationship",
    "EvidenceCorrelationReport",
    "EvidenceGapItem",
    "EvidenceGapReport",
    "InvestigationContextBuilder",
    "InvestigationContextBundle",
    "InvestigationSummaryPayload",
    "MLInterpretationSummary",
    "MLRecordInterpretation",
    "QuestionClassification",
    "ResponseGenerator",
    "StructuredForensicExplanation",
    "VerificationReport",
    "analyze_evidence_gaps",
    "build_investigation_explanation",
    "build_rag_citations",
    "build_temporal_interpretation",
    "classify_forensic_question",
    "correlate_investigation_evidence",
    "generate_investigation_summary",
    "interpret_ml_results",
    "validate_grounded_response",
]
