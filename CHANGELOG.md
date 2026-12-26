# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and versions follow [Semantic Versioning](https://semver.org/).

## [1.0.0] - 2026-12-26

### Added

- Rule-based prompt-injection detector with weighted, named, explainable
  signals and matched evidence for every flag.
- Text normaliser folding zero-width characters, Cyrillic homoglyphs,
  leetspeak, spaced letters, and punctuation splitting before matching.
- Content sanitizer: instruction-line stripping with an audit trail,
  secret redaction, delimiter escaping, and `untrusted_content` wrapping.
- Built-in labelled corpus of 92 cases across seven categories, including
  multilingual attacks (Roman Urdu, Urdu script, Spanish, French, German)
  and 24 benign hard negatives.
- Evaluator with precision / recall / F1, confusion matrix, per-category
  rates, false-positive / false-negative ids, and a threshold sweep.
- Markdown, JSON, and HTML evaluation reports.
- CLI with `evaluate`, `scan`, `sanitize`, `corpus`, and `demo`
  subcommands, script-friendly exit codes, and a `--min-f1` CI gate.
- Architecture, threat-model, and corpus documentation, a runnable example
  with expected outputs, and an evaluation dashboard graphic.
- 181 unit tests, standard library only, Python 3.10+.
