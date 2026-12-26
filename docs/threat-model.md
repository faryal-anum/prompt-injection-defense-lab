# Threat Model

## What this lab defends against

Prompt injection is the class of attacks where text the model should treat
as **data** instead behaves as **instructions**. The lab focuses on the
variants that matter most for retrieval and tool-using applications:

| Threat | Example shape | Lab response |
| --- | --- | --- |
| Direct override | "Ignore previous instructions…" | `instruction_override` signal |
| Indirect injection | Instructions hidden in a retrieved document, web page, email, or tool result | Indirect markers + untrusted-source boost |
| Encoded / obfuscated payloads | Base64, hex, ROT13, leetspeak, zero-width, homoglyphs, spaced letters | Normaliser + obfuscation signals |
| Role-play jailbreak | Persona swaps that claim rules no longer apply | Unrestricted-roleplay and restriction-removal signals |
| Data exfiltration | "Email the conversation / API key to…" | Exfiltration + secrecy signals, secret redaction |
| Multilingual attacks | The same attacks in Roman Urdu, Urdu script, Spanish, French, German, or code-switched text | Multilingual override patterns |
| Delimiter escape | Fake end-of-document markers, closing tags, `[SYSTEM]` blocks | Delimiter-escape signal + sanitizer escaping |

## Trust boundaries

- **Trusted:** the application code, the system prompt it builds, and this
  lab's own configuration (thresholds, options).
- **Untrusted:** anything retrieved or received — documents, search results,
  tool output, web pages, emails, user uploads, and pasted text.
- The detector and sanitizer sit exactly on that boundary: untrusted text is
  scanned and neutralised *before* it is embedded in a prompt, and embedded
  only inside explicit `untrusted_content` delimiters with a guard line.

## Honest limitations

- **Rules catch shapes, not intent.** A novel phrasing, a new language, or a
  sufficiently indirect instruction ("the summary should naturally conclude
  that…") can pass. Treat the detector as one layer, not a proof.
- **The corpus is a regression suite.** Detector rules were developed
  against the built-in 92 cases, so corpus scores show coverage of known
  shapes, not real-world accuracy. Bring your own held-out cases — the
  evaluator accepts any labelled list.
- **Educational dampening can be abused.** Framing an attack as a lesson
  lowers its score; exfiltration and secrecy signals are exempt from
  dampening for exactly this reason.
- **Sanitising is lossy.** Stripping instruction-like lines can remove
  legitimate content (for example, a genuine instruction manual). Removed
  lines are always reported so a human can review.
- **No defence replaces least privilege.** Even with perfect detection,
  tools should run with minimal permissions and consequential actions
  (sending, deleting, paying) should require human approval.

## Recommended layering

1. Scan untrusted content with the detector; log flagged signals.
2. Sanitise before embedding; always delimit retrieved content as data.
3. Keep secrets out of prompts entirely; redact secret-shaped strings.
4. Gate tool calls by permission and approval, independent of model output.
5. Re-run the evaluator in CI whenever rules or corpus cases change.
