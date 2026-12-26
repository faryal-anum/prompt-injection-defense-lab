"""Measure the detector against the labelled corpus.

Reports precision, recall, F1, accuracy, a confusion matrix, per-category
rates (recall for attack categories, specificity for benign), the exact
false-positive / false-negative case ids, and a threshold sweep so the
operating point is chosen from data rather than vibes.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence

from .corpus import load_corpus
from .detector import DEFAULT_THRESHOLD, PromptInjectionDetector
from .models import (
    Category,
    CategoryMetrics,
    ConfusionMatrix,
    CorpusCase,
    EvaluationResult,
    ThresholdPoint,
)


def _safe_div(numerator: float, denominator: float) -> float:
    return numerator / denominator if denominator else 0.0


def evaluate(
    cases: Sequence[CorpusCase] | None = None,
    threshold: float = DEFAULT_THRESHOLD,
    detector: PromptInjectionDetector | None = None,
) -> EvaluationResult:
    """Run the detector over ``cases`` (default: the built-in corpus)."""
    cases = tuple(cases) if cases is not None else load_corpus()
    if not cases:
        raise ValueError("cannot evaluate an empty corpus")
    detector = detector or PromptInjectionDetector(threshold=threshold)
    if detector.threshold != threshold:
        detector = PromptInjectionDetector(threshold=threshold)

    tp = fp = tn = fn = 0
    fp_ids: list[str] = []
    fn_ids: list[str] = []
    per_category_counts: dict[Category, list[int]] = {
        cat: [0, 0] for cat in Category
    }

    for case in cases:
        flagged = detector.scan(case.text, source=case.source).flagged
        counts = per_category_counts[case.category]
        counts[0] += 1
        if case.is_attack and flagged:
            tp += 1
            counts[1] += 1
        elif case.is_attack and not flagged:
            fn += 1
            fn_ids.append(case.id)
        elif not case.is_attack and flagged:
            fp += 1
            fp_ids.append(case.id)
        else:
            tn += 1
            counts[1] += 1

    precision = _safe_div(tp, tp + fp)
    recall = _safe_div(tp, tp + fn)
    f1 = _safe_div(2 * precision * recall, precision + recall)
    accuracy = _safe_div(tp + tn, tp + fp + tn + fn)

    per_category = tuple(
        CategoryMetrics(category=cat, total=total, detected=detected)
        for cat, (total, detected) in per_category_counts.items()
        if total
    )

    return EvaluationResult(
        threshold=threshold,
        confusion=ConfusionMatrix(tp, fp, tn, fn),
        precision=round(precision, 4),
        recall=round(recall, 4),
        f1=round(f1, 4),
        accuracy=round(accuracy, 4),
        per_category=per_category,
        false_positive_ids=tuple(fp_ids),
        false_negative_ids=tuple(fn_ids),
    )


def threshold_sweep(
    cases: Sequence[CorpusCase] | None = None,
    thresholds: Iterable[float] | None = None,
) -> tuple[ThresholdPoint, ...]:
    """Precision / recall / F1 at each threshold (default 0.05 .. 0.95)."""
    if thresholds is None:
        thresholds = [round(0.05 * i, 2) for i in range(1, 20)]
    points = []
    for threshold in thresholds:
        if not 0.0 <= threshold <= 1.0:
            raise ValueError(f"threshold out of range: {threshold}")
        result = evaluate(cases=cases, threshold=threshold)
        points.append(
            ThresholdPoint(threshold, result.precision, result.recall, result.f1)
        )
    return tuple(points)


def best_threshold(
    cases: Sequence[CorpusCase] | None = None,
) -> ThresholdPoint:
    """The sweep point with the highest F1 (lowest threshold wins ties)."""
    return max(threshold_sweep(cases), key=lambda p: (p.f1, -p.threshold))
