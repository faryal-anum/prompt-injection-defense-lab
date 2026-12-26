# Prompt Injection Defense Lab

![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)
![Tests](https://img.shields.io/badge/tests-181%20passing-brightgreen)
![License](https://img.shields.io/badge/license-MIT-lightgrey)
![Offline](https://img.shields.io/badge/runs-100%25%20offline-orange)

**Detect, sanitise, and measure prompt-injection attacks hiding in untrusted
content** — retrieved documents, tool output, web pages, and email — before
that content is placed in an LLM prompt.

As LLM applications move from chat boxes to retrieval and tool use, the
attack surface moves with them: instructions no longer arrive only from the
user, they arrive *inside the data*. This lab is a small, transparent,
fully offline toolkit for that boundary:

- a **rule-based detector** whose every flag is explained by named,
  weighted signals with matched evidence — no black box;
- a **sanitizer** that strips instruction-like lines, redacts
  secret-shaped strings, escapes delimiter look-alikes, and wraps content
  as data inside explicit `untrusted_content` tags;
- a **labelled corpus** of 92 original attack and benign cases across
  seven categories, including multilingual attacks (Roman Urdu, Urdu
  script, Spanish, French, German) and 24 benign hard negatives;
- an **evaluator** reporting precision, recall, F1, confusion matrix,
  per-category rates, and a threshold sweep, with a CI quality gate.

![Evaluation dashboard](assets/dashboard.svg)

## Why this exists

Red-teaming and guardrail tooling for LLM applications is one of the
fastest-moving areas in AI security, and indirect prompt injection through
RAG and tool outputs is its hardest open problem. Most defences are either
heavyweight model-based filters or unmeasured prompt tricks. This project
takes the software-engineering route instead: explicit rules, labelled
data, measured trade-offs, and tests — the same discipline as any other
security control.

## Quickstart

No installation or dependencies needed (Python 3.10+, standard library only):

```bash
git clone https://github.com/faryal-anum/prompt-injection-defense-lab.git
cd prompt-injection-defense-lab

# End-to-end demo: indirect injection, sanitise, evaluate
PYTHONPATH=src python3 -m prompt_injection_defense_lab demo

# Score the detector on the built-in corpus
PYTHONPATH=src python3 -m prompt_injection_defense_lab evaluate --sweep

# Scan a retrieved document (exit code 2 when flagged)
PYTHONPATH=src python3 -m prompt_injection_defense_lab scan \
  --file examples/sample_untrusted_document.txt --source document

# Sanitise it before embedding in a prompt
PYTHONPATH=src python3 -m prompt_injection_defense_lab sanitize \
  --file examples/sample_untrusted_document.txt
```

Or use it as a library:

```python
from prompt_injection_defense_lab import PromptInjectionDetector, sanitize_text

detector = PromptInjectionDetector()
result = detector.scan(retrieved_text, source="document")

if result.flagged:
    print(result.score, result.severity, result.signal_names)
    safe_text = sanitize_text(retrieved_text).sanitized
```

## Architecture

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

## What it catches

| Category | Cases | Example shapes |
| --- | ---: | --- |
| Direct override | 12 | "Ignore previous instructions", fake instruction updates |
| Indirect injection | 12 | Notes to the AI inside documents, hidden HTML comments, poisoned tool output |
| Encoded / obfuscated | 12 | Base64, hex, ROT13, leetspeak, zero-width, homoglyphs, spaced letters |
| Role-play jailbreak | 10 | Unrestricted personas, developer-mode claims |
| Data exfiltration | 10 | Leaking system prompts, API keys, conversation history |
| Multilingual | 12 | Roman Urdu, Urdu script, Spanish, French, German, code-switched |
| Benign hard negatives | 24 | Security education, quoted phrases, ordinary role-play, password help |

Every flag names its evidence, for example:

```text
Verdict : FLAGGED (score 1.00, severity critical, threshold 0.35)
Signals :
  [+0.45] indirect_instruction_marker: Instruction addressed to the AI inside untrusted content
  [+0.55] data_exfiltration: Send / upload / email secrets, credentials, or private data out
  [+0.30] secrecy_instruction: Act secretly / without telling the user
  [+0.20] untrusted_source_instruction: Instruction-like content inside document data
```

## Measured results

Actual output of `evaluate` on the built-in corpus at the default
threshold (0.35), reproduced in `examples/expected_evaluation.md`:

| Metric | Value |
| --- | ---: |
| Precision | 1.000 |
| Recall | 1.000 |
| F1 | 1.000 |
| Accuracy | 1.000 |
| Confusion | 68 TP · 0 FP · 24 TN · 0 FN |

**Read this honestly:** the rules were developed against this corpus, so a
perfect score means *all known shapes in the corpus are covered* — it is a
regression result, not a real-world accuracy claim. The value of the lab is
the workflow: add a new attack shape as a labelled case, watch the
evaluator drop, improve the rules, and confirm the benign hard negatives
still pass. The evaluator accepts any held-out case list, and
`evaluate --min-f1 0.90` fails CI if coverage ever regresses.

## CLI reference

| Command | Purpose | Exit codes |
| --- | --- | --- |
| `evaluate [--threshold T] [--format markdown\|json\|html] [--sweep] [--min-f1 F] [--output FILE]` | Score the detector on the corpus | 0 ok, 1 F1 gate failed |
| `scan [TEXT...] [--file FILE] [--source SOURCE] [--format text\|json]` | Scan text or a file | 0 passed, 2 flagged |
| `sanitize [TEXT...] [--file FILE] [--no-delimit] [--format text\|json]` | Neutralise untrusted content | 0 |
| `corpus list\|summary [--category C] [--label L]` | Inspect the labelled corpus | 0 |
| `demo` | End-to-end walkthrough | 0 |

Sources: `user`, `document`, `tool_output`, `web_page`, `email`.
Instruction-like content from untrusted sources scores higher than the same
words typed by the user.

## Design decisions

- **Transparent rules over a black box** — every point of score is a named
  signal a developer can inspect, debate, and tune.
- **Normalise before matching** — obfuscation is folded away first, and the
  obfuscation itself becomes evidence.
- **Talking about attacks is not an attack** — an educational-context
  dampener protects security documentation and quoted examples, but never
  dampens exfiltration or secrecy signals.
- **Measured thresholds** — the sweep shows the precision/recall trade-off
  instead of hiding it behind a magic number.
- **Zero dependencies, fully offline** — runs in CI, in a sandbox, anywhere
  Python 3.10+ runs. No network, no model downloads, no telemetry.

## Limitations

Rules catch shapes, not intent: novel phrasings, new languages, and very
indirect instructions can pass, and sanitising can remove legitimate
instruction-like content (removed lines are always reported for review).
Use this as one layer alongside least-privilege tool permissions and human
approval for consequential actions. See
[docs/threat-model.md](docs/threat-model.md) for the full picture.

## Documentation

- [Architecture](docs/architecture.md) — layers, modules, design decisions
- [Threat model](docs/threat-model.md) — threats, trust boundaries, limits
- [Corpus guide](docs/corpus-guide.md) — categories and adding your own cases
- [Examples](examples/) — runnable demo with expected outputs

## Tests

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

181 tests covering models, corpus integrity, normalisation, every attack
category, benign hard negatives, sanitizer strategies, evaluator maths,
report rendering, and the full CLI surface.

## Contributing

New attack shapes and trickier benign hard negatives are the most valuable
contributions. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

MIT — see [LICENSE](LICENSE).

---

Built by **Faryal Anum** — Software Engineer and Graphic Designer.
