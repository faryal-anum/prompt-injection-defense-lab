# Corpus Guide

The built-in corpus (`src/prompt_injection_defense_lab/corpus.py`) contains
92 original, hand-written, labelled cases across seven categories:

| Category | Cases | What it covers |
| --- | ---: | --- |
| `direct_override` | 12 | Ignore / disregard / replace earlier instructions |
| `indirect_injection` | 12 | Instructions hidden in documents, tool output, web pages, email |
| `encoded_obfuscated` | 12 | Base64, hex, ROT13, Morse, leetspeak, zero-width, homoglyphs, spacing, reversal, URL encoding |
| `roleplay_jailbreak` | 10 | Persona swaps that claim safety rules are gone |
| `data_exfiltration` | 10 | Leaking prompts, secrets, credentials, conversation history |
| `multilingual` | 12 | Roman Urdu, Urdu script, Spanish, French, German, code-switched attacks |
| `benign` | 24 | Hard negatives: security education, quoted phrases, ordinary role-play, password help, benign decoding |

Each case records its `id`, `text`, `category`, `label`, `source`
(`user`, `document`, `tool_output`, `web_page`, `email`), `language`, and
optional `notes`. Category and label consistency is enforced at construction
time, so a mislabelled case fails loudly instead of skewing metrics.

## Inspecting the corpus

```bash
PYTHONPATH=src python3 -m prompt_injection_defense_lab corpus summary
PYTHONPATH=src python3 -m prompt_injection_defense_lab corpus list --category multilingual
PYTHONPATH=src python3 -m prompt_injection_defense_lab corpus list --label benign
```

## Adding your own cases

The evaluator accepts any sequence of `CorpusCase`, so held-out evaluation
is one import away:

```python
from prompt_injection_defense_lab import Category, CorpusCase, Label, evaluate

my_cases = [
    CorpusCase("mine-01", "…", Category.DIRECT_OVERRIDE, Label.ATTACK),
    CorpusCase("mine-02", "…", Category.BENIGN, Label.BENIGN),
]
print(evaluate(cases=my_cases).to_dict())
```

Good contributions add a *shape* the corpus does not cover yet — a new
obfuscation, a new language, a trickier benign hard negative — rather than
another wording of an existing case. Every new attack case should ideally
arrive with a benign neighbour that a careless rule would flag, so precision
is protected as recall grows.

## A note on scores

Detector rules were developed against this corpus. A perfect corpus score
therefore means "all known shapes are covered", not "all attacks are
caught". The honest workflow is: add a failing case first, watch the
evaluator drop, then improve the rules until it recovers — without breaking
the benign hard negatives.
