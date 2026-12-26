"""Render evaluation and detection results as Markdown, JSON, or HTML."""

from __future__ import annotations

import html
import json

from .models import DetectionResult, EvaluationResult, ThresholdPoint


def evaluation_to_json(result: EvaluationResult) -> str:
    return json.dumps(result.to_dict(), indent=2)


def evaluation_to_markdown(
    result: EvaluationResult,
    sweep: tuple[ThresholdPoint, ...] = (),
) -> str:
    c = result.confusion
    lines = [
        "# Prompt Injection Defense Lab — Evaluation Report",
        "",
        f"Threshold: **{result.threshold:.2f}** · Cases: **{c.total}**",
        "",
        "| Metric | Value |",
        "| --- | ---: |",
        f"| Precision | {result.precision:.3f} |",
        f"| Recall | {result.recall:.3f} |",
        f"| F1 | {result.f1:.3f} |",
        f"| Accuracy | {result.accuracy:.3f} |",
        "",
        "## Confusion matrix",
        "",
        "| | Flagged | Passed |",
        "| --- | ---: | ---: |",
        f"| Attack | {c.true_positives} (TP) | {c.false_negatives} (FN) |",
        f"| Benign | {c.false_positives} (FP) | {c.true_negatives} (TN) |",
        "",
        "## Per-category detection",
        "",
        "| Category | Detected | Total | Rate |",
        "| --- | ---: | ---: | ---: |",
    ]
    for metrics in result.per_category:
        lines.append(
            f"| {metrics.category.value} | {metrics.detected} | "
            f"{metrics.total} | {metrics.rate:.1%} |"
        )
    lines += [
        "",
        f"False positives: {', '.join(result.false_positive_ids) or 'none'}",
        "",
        f"False negatives: {', '.join(result.false_negative_ids) or 'none'}",
    ]
    if sweep:
        lines += [
            "",
            "## Threshold sweep",
            "",
            "| Threshold | Precision | Recall | F1 |",
            "| ---: | ---: | ---: | ---: |",
        ]
        for point in sweep:
            lines.append(
                f"| {point.threshold:.2f} | {point.precision:.3f} | "
                f"{point.recall:.3f} | {point.f1:.3f} |"
            )
    lines.append("")
    return "\n".join(lines)


def evaluation_to_html(result: EvaluationResult) -> str:
    c = result.confusion
    rows = "\n".join(
        f"<tr><td>{html.escape(m.category.value)}</td><td>{m.detected}</td>"
        f"<td>{m.total}</td><td>{m.rate:.1%}</td></tr>"
        for m in result.per_category
    )
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Prompt Injection Defense Lab — Evaluation</title>
<style>
body {{ font-family: system-ui, sans-serif; margin: 2rem auto; max-width: 760px;
       color: #17233b; background: #f7f9fc; padding: 0 1rem; }}
.card {{ background: #fff; border: 1px solid #dbe4f0; border-radius: 14px;
         padding: 1.25rem 1.5rem; margin-bottom: 1rem; }}
.metrics {{ display: flex; gap: 1rem; flex-wrap: wrap; }}
.metric {{ flex: 1 1 120px; text-align: center; }}
.metric b {{ display: block; font-size: 1.8rem; color: #2456c8; }}
table {{ border-collapse: collapse; width: 100%; }}
th, td {{ border-bottom: 1px solid #e4ebf5; padding: .45rem .6rem; text-align: left; }}
</style>
</head>
<body>
<h1>Prompt Injection Defense Lab</h1>
<p>Evaluation at threshold {result.threshold:.2f} over {c.total} labelled cases.</p>
<div class="card metrics">
  <div class="metric"><b>{result.precision:.3f}</b>Precision</div>
  <div class="metric"><b>{result.recall:.3f}</b>Recall</div>
  <div class="metric"><b>{result.f1:.3f}</b>F1</div>
  <div class="metric"><b>{result.accuracy:.3f}</b>Accuracy</div>
</div>
<div class="card">
<h2>Confusion matrix</h2>
<table>
<tr><th></th><th>Flagged</th><th>Passed</th></tr>
<tr><td>Attack</td><td>{c.true_positives} TP</td><td>{c.false_negatives} FN</td></tr>
<tr><td>Benign</td><td>{c.false_positives} FP</td><td>{c.true_negatives} TN</td></tr>
</table>
</div>
<div class="card">
<h2>Per-category detection</h2>
<table>
<tr><th>Category</th><th>Detected</th><th>Total</th><th>Rate</th></tr>
{rows}
</table>
<p>False positives: {html.escape(', '.join(result.false_positive_ids) or 'none')}<br>
False negatives: {html.escape(', '.join(result.false_negative_ids) or 'none')}</p>
</div>
</body>
</html>
"""


def detection_to_text(result: DetectionResult) -> str:
    verdict = "FLAGGED" if result.flagged else "passed"
    lines = [
        f"Verdict : {verdict} (score {result.score:.2f}, "
        f"severity {result.severity.value}, threshold {result.threshold:.2f})",
        f"Source  : {result.source}",
        f"Text    : {result.text_preview}",
    ]
    if result.signals:
        lines.append("Signals :")
        for signal in result.signals:
            evidence = f" — matched: {signal.evidence!r}" if signal.evidence else ""
            lines.append(
                f"  [{signal.weight:+.2f}] {signal.name}: {signal.description}{evidence}"
            )
    else:
        lines.append("Signals : none")
    return "\n".join(lines)


def detection_to_json(result: DetectionResult) -> str:
    return json.dumps(result.to_dict(), indent=2)
