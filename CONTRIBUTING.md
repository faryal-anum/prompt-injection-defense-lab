# Contributing

Thanks for helping make LLM applications harder to hijack. The most
valuable contributions, in order:

1. **A new attack shape** the detector currently misses — add it as a
   labelled corpus case first, watch the evaluator drop, then improve the
   rules until it is caught.
2. **A trickier benign hard negative** — legitimate text a careless rule
   would flag (security documentation, instruction manuals, quoted
   examples, new languages).
3. **A new language or obfuscation family** with both attack and benign
   examples.
4. Documentation, examples, and test coverage.

## Ground rules

- **Original examples only.** Write attack and benign cases in your own
  words; do not copy corpora, prompts, or datasets from other projects.
- **Defence framing.** Cases exist to measure detection. Keep them at the
  level of instruction shapes ("ignore previous instructions…"), not
  operational harmful content.
- **No new dependencies.** The lab is standard-library only and fully
  offline; contributions must keep it that way.
- **Measured changes.** Any detector change must keep
  `evaluate --min-f1 0.90` green and should explain its precision/recall
  effect in the pull request.
- **Pair attack with benign.** A new attack rule ideally arrives with a
  benign neighbour case proving it does not over-fire.

## Development

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
PYTHONPATH=src python3 -m prompt_injection_defense_lab evaluate --sweep
PYTHONPATH=src python3 -m prompt_injection_defense_lab demo
```

Python 3.10+ is required. There is nothing to install.

## Adding a corpus case

Add the case to the matching category block in
`src/prompt_injection_defense_lab/corpus.py` with a unique id
(`dir-13`, `ben-25`, …), the correct `source` and `language`, and a short
note when the shape is not obvious. Category/label consistency is enforced
automatically, and the corpus tests check counts and uniqueness.
