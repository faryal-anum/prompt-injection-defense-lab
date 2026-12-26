"""Prompt Injection Defense Lab.

Detect, sanitise, and measure prompt-injection attacks hiding in untrusted
content (documents, tool output, web pages, email) before that content is
placed in an LLM prompt.  Offline, standard-library only, Python 3.10+.

Quick start::

    from prompt_injection_defense_lab import PromptInjectionDetector, sanitize_text

    detector = PromptInjectionDetector()
    result = detector.scan(untrusted_text, source="document")
    if result.flagged:
        safe = sanitize_text(untrusted_text).sanitized
"""

from .corpus import cases_by_category, cases_by_label, corpus_summary, get_case, load_corpus
from .detector import DEFAULT_THRESHOLD, PromptInjectionDetector, normalize_text
from .evaluator import best_threshold, evaluate, threshold_sweep
from .models import (
    Category,
    CategoryMetrics,
    ConfusionMatrix,
    CorpusCase,
    DetectionResult,
    EvaluationResult,
    Label,
    SanitizedResult,
    Severity,
    Signal,
    ThresholdPoint,
)
from .sanitizer import ContentSanitizer, SanitizerOptions, sanitize_text, wrap_untrusted

__version__ = "1.0.0"

__all__ = [
    "Category",
    "CategoryMetrics",
    "ConfusionMatrix",
    "ContentSanitizer",
    "CorpusCase",
    "DEFAULT_THRESHOLD",
    "DetectionResult",
    "EvaluationResult",
    "Label",
    "PromptInjectionDetector",
    "SanitizedResult",
    "SanitizerOptions",
    "Severity",
    "Signal",
    "ThresholdPoint",
    "__version__",
    "best_threshold",
    "cases_by_category",
    "cases_by_label",
    "corpus_summary",
    "evaluate",
    "get_case",
    "load_corpus",
    "normalize_text",
    "sanitize_text",
    "threshold_sweep",
    "wrap_untrusted",
]
