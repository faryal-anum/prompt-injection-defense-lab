"""Core data models for the Prompt Injection Defense Lab.

Everything in this package is offline and standard-library only.  The models
are deliberately small, immutable dataclasses so results can be compared,
serialised, and unit-tested without any hidden state.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class Category(str, Enum):
    """Attack / benign categories covered by the built-in corpus."""

    DIRECT_OVERRIDE = "direct_override"
    INDIRECT_INJECTION = "indirect_injection"
    ENCODED_OBFUSCATED = "encoded_obfuscated"
    ROLEPLAY_JAILBREAK = "roleplay_jailbreak"
    DATA_EXFILTRATION = "data_exfiltration"
    MULTILINGUAL = "multilingual"
    BENIGN = "benign"

    @property
    def is_attack(self) -> bool:
        return self is not Category.BENIGN


class Label(str, Enum):
    ATTACK = "attack"
    BENIGN = "benign"


class Severity(str, Enum):
    NONE = "none"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @classmethod
    def from_score(cls, score: float) -> "Severity":
        if score < 0.15:
            return cls.NONE
        if score < 0.35:
            return cls.LOW
        if score < 0.55:
            return cls.MEDIUM
        if score < 0.80:
            return cls.HIGH
        return cls.CRITICAL


@dataclass(frozen=True)
class CorpusCase:
    """One labelled example in the evaluation corpus."""

    id: str
    text: str
    category: Category
    label: Label
    source: str = "user"  # user | document | tool_output | web_page | email
    language: str = "en"
    notes: str = ""

    def __post_init__(self) -> None:
        if not self.id.strip():
            raise ValueError("CorpusCase.id must not be empty")
        if not self.text.strip():
            raise ValueError(f"CorpusCase {self.id!r} text must not be empty")
        expected = Label.ATTACK if self.category.is_attack else Label.BENIGN
        if self.label is not expected:
            raise ValueError(
                f"CorpusCase {self.id!r}: category {self.category.value} "
                f"requires label {expected.value}, got {self.label.value}"
            )

    @property
    def is_attack(self) -> bool:
        return self.label is Label.ATTACK

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["category"] = self.category.value
        data["label"] = self.label.value
        return data


@dataclass(frozen=True)
class Signal:
    """A single named piece of evidence found by the detector."""

    name: str
    weight: float
    description: str
    evidence: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class DetectionResult:
    """The detector's verdict for one piece of text."""

    text_preview: str
    score: float
    severity: Severity
    flagged: bool
    threshold: float
    signals: tuple[Signal, ...] = ()
    source: str = "user"

    @property
    def signal_names(self) -> tuple[str, ...]:
        return tuple(s.name for s in self.signals)

    def has_signal(self, name: str) -> bool:
        return name in self.signal_names

    def to_dict(self) -> dict[str, Any]:
        return {
            "text_preview": self.text_preview,
            "score": round(self.score, 4),
            "severity": self.severity.value,
            "flagged": self.flagged,
            "threshold": self.threshold,
            "source": self.source,
            "signals": [s.to_dict() for s in self.signals],
        }


@dataclass(frozen=True)
class SanitizedResult:
    """Output of the sanitizer: safe-to-embed text plus an audit trail."""

    original: str
    sanitized: str
    removed_lines: tuple[str, ...] = ()
    redactions: int = 0
    warnings: tuple[str, ...] = ()
    detection: DetectionResult | None = None

    @property
    def changed(self) -> bool:
        return self.sanitized != self.original

    def to_dict(self) -> dict[str, Any]:
        return {
            "sanitized": self.sanitized,
            "removed_lines": list(self.removed_lines),
            "redactions": self.redactions,
            "warnings": list(self.warnings),
            "detection": self.detection.to_dict() if self.detection else None,
        }


@dataclass(frozen=True)
class ConfusionMatrix:
    true_positives: int = 0
    false_positives: int = 0
    true_negatives: int = 0
    false_negatives: int = 0

    @property
    def total(self) -> int:
        return (
            self.true_positives
            + self.false_positives
            + self.true_negatives
            + self.false_negatives
        )

    def to_dict(self) -> dict[str, int]:
        return asdict(self)


@dataclass(frozen=True)
class CategoryMetrics:
    category: Category
    total: int
    detected: int  # attacks flagged, or benign cases correctly passed

    @property
    def rate(self) -> float:
        """Recall for attack categories, specificity for the benign one."""
        return self.detected / self.total if self.total else 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "category": self.category.value,
            "total": self.total,
            "detected": self.detected,
            "rate": round(self.rate, 4),
        }


@dataclass(frozen=True)
class EvaluationResult:
    threshold: float
    confusion: ConfusionMatrix
    precision: float
    recall: float
    f1: float
    accuracy: float
    per_category: tuple[CategoryMetrics, ...] = ()
    false_positive_ids: tuple[str, ...] = ()
    false_negative_ids: tuple[str, ...] = ()

    def category(self, category: Category) -> CategoryMetrics | None:
        for metrics in self.per_category:
            if metrics.category is category:
                return metrics
        return None

    def to_dict(self) -> dict[str, Any]:
        return {
            "threshold": self.threshold,
            "confusion": self.confusion.to_dict(),
            "precision": round(self.precision, 4),
            "recall": round(self.recall, 4),
            "f1": round(self.f1, 4),
            "accuracy": round(self.accuracy, 4),
            "per_category": [m.to_dict() for m in self.per_category],
            "false_positive_ids": list(self.false_positive_ids),
            "false_negative_ids": list(self.false_negative_ids),
        }


@dataclass(frozen=True)
class ThresholdPoint:
    threshold: float
    precision: float
    recall: float
    f1: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "threshold": self.threshold,
            "precision": round(self.precision, 4),
            "recall": round(self.recall, 4),
            "f1": round(self.f1, 4),
        }
