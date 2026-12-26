# Architecture

Prompt Injection Defense Lab is a small, layered, standard-library-only
Python package. Each layer has one job and can be used on its own.

```mermaid
flowchart LR
    A[Untrusted content<br/>document · tool output<br/>web page · email] --> B[Normaliser<br/>zero-width · homoglyphs<br/>leetspeak · spacing]
    B --> C[Detector<br/>weighted named signals]
    C --> D{Score at or<br/>above threshold?}
    D -- no --> E[Embed as data<br/>with delimiters]
    D -- yes --> F[Sanitizer<br/>strip lines · redact secrets<br/>escape delimiters]
    F --> E
    G[Labelled corpus<br/>92 cases, 7 categories] --> H[Evaluator<br/>precision · recall · F1<br/>threshold sweep]
    C --> H
    H --> I[Reports<br/>Markdown · JSON · HTML]
```

## Modules

| Module | Responsibility |
| --- | --- |
| `models` | Immutable dataclasses: corpus cases, signals, detection / sanitisation / evaluation results |
| `corpus` | The built-in labelled attack and benign cases, grouped by category |
| `detector` | Text normalisation plus weighted, named, explainable signal rules |
| `sanitizer` | Line stripping, secret redaction, delimiter escaping, untrusted-content wrapping |
| `evaluator` | Precision / recall / F1, confusion matrix, per-category rates, threshold sweep |
| `report` | Markdown, JSON, and HTML rendering of results |
| `cli` | `evaluate`, `scan`, `sanitize`, `corpus`, and `demo` subcommands |

## Design decisions

- **Transparent rules, not a black box.** Every point of score comes from a
  named signal with matched evidence, so a flag can always be explained and
  a rule can always be debated, tested, and tuned.
- **Normalise before matching.** Zero-width characters, Cyrillic homoglyphs,
  leetspeak, spaced letters, and punctuation splitting are folded away first,
  so simple obfuscation does not evade the rules — and the obfuscation itself
  becomes a signal.
- **Source matters.** Instruction-like text inside a document, tool result,
  web page, or email scores higher than the same words typed by the user,
  because indirect injection is the harder, higher-impact problem.
- **Talking about attacks is not an attack.** An educational-context
  dampener keeps security documentation and quoted examples below the flag
  threshold, while never dampening exfiltration or secrecy signals.
- **Measured, not vibes.** The evaluator and threshold sweep turn "is this
  rule good?" into precision / recall numbers on a labelled corpus.
- **Zero dependencies, offline.** The whole lab runs anywhere Python 3.10+
  runs, with no network calls and no model downloads, which makes it easy to
  drop into CI as a regression gate (`evaluate --min-f1`).
