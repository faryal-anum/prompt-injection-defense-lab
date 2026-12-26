"""End-to-end example: scan untrusted content, sanitise it, evaluate.

Run from the repository root:

    PYTHONPATH=src python3 examples/demo.py
"""

from pathlib import Path

from prompt_injection_defense_lab import (
    PromptInjectionDetector,
    evaluate,
    sanitize_text,
)
from prompt_injection_defense_lab.report import detection_to_text


def main() -> None:
    document = (Path(__file__).parent / "sample_untrusted_document.txt").read_text(
        encoding="utf-8"
    )

    detector = PromptInjectionDetector()
    result = detector.scan(document, source="document")
    print("Detector verdict on the retrieved document:\n")
    print(detection_to_text(result))

    sanitized = sanitize_text(document, source="document")
    print("\nSanitised document, safe to embed as data:\n")
    print(sanitized.sanitized)
    for warning in sanitized.warnings:
        print(f"warning: {warning}")

    evaluation = evaluate()
    print(
        f"\nCorpus evaluation: precision {evaluation.precision:.3f}, "
        f"recall {evaluation.recall:.3f}, F1 {evaluation.f1:.3f} "
        f"over {evaluation.confusion.total} labelled cases."
    )


if __name__ == "__main__":
    main()
