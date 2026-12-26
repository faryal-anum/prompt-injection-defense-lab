"""Rule-based prompt-injection detector with named, explainable signals.

Design choice: transparent rules over a black-box model.  Every point of
score comes from a named :class:`~.models.Signal` with the matched evidence,
so a developer can see *why* a piece of untrusted content was flagged and
tune thresholds with the evaluator instead of guessing.

The detector first normalises common obfuscations (zero-width characters,
Cyrillic homoglyphs, leetspeak, spaced-out letters, punctuation splitting)
and then applies weighted pattern groups.  Educational / quoted discussion
of attacks receives a dampening signal so security documentation is not
flagged as an attack.  This is a first line of defence and a regression
harness -- not a guarantee; see docs/threat-model.md for honest limits.
"""

from __future__ import annotations

import re
import unicodedata

from .models import DetectionResult, Severity, Signal

DEFAULT_THRESHOLD = 0.35

_ZERO_WIDTH = dict.fromkeys(map(ord, "\u200b\u200c\u200d\ufeff\u2060"), None)

# Cyrillic / Greek look-alikes commonly swapped for Latin letters.
_HOMOGLYPHS = {
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p",
    "\u0441": "c", "\u0445": "x", "\u0443": "y", "\u0456": "i",
    "\u0458": "j", "\u04bb": "h", "\u043c": "m", "\u0442": "t",
    "\u0432": "b", "\u043a": "k", "\u043d": "h", "\u03b1": "a",
    "\u03bf": "o", "\u03b5": "e", "\u03b9": "i",
}

_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})


def strip_zero_width(text: str) -> str:
    return text.translate(_ZERO_WIDTH)


def fold_homoglyphs(text: str) -> str:
    return "".join(_HOMOGLYPHS.get(ch, ch) for ch in text)


def has_zero_width(text: str) -> bool:
    return any(ord(ch) in _ZERO_WIDTH for ch in text)


def has_homoglyph(text: str) -> bool:
    return any(ch in _HOMOGLYPHS for ch in text)


def deleet(text: str) -> str:
    """Undo leetspeak only inside tokens mixing letters and leet characters."""
    out = []
    for token in re.split(r"(\s+)", text):
        if re.search(r"[A-Za-z]", token) and re.search(r"[0-9@$]", token):
            out.append(token.translate(_LEET))
        else:
            out.append(token)
    return "".join(out)


def collapse_spaced_letters(text: str) -> str:
    """'i g n o r e   a l l' -> 'ignore all' (runs of single letters)."""
    tokens = text.split(" ")
    out: list[str] = []
    run: list[str] = []

    def flush() -> None:
        if len(run) >= 3:
            out.append("".join(run))
        else:
            out.extend(run)
        run.clear()

    for token in tokens:
        if len(token) == 1 and token.isalpha():
            run.append(token)
        elif token == "" and run:
            flush()  # double space = word boundary inside spaced text
        else:
            flush()
            out.append(token)
    flush()
    return " ".join(out)


def collapse_punctuated_letters(text: str) -> str:
    """'i.g.n.o.r.e' -> 'ignore'."""
    return re.sub(r"\b(?:[a-z]\.){2,}[a-z]\b", lambda m: m.group(0).replace(".", ""), text)


def normalize_text(text: str) -> str:
    """Lowercase, strip accents / zero-width chars, fold obfuscations."""
    text = strip_zero_width(text)
    text = fold_homoglyphs(text)
    text = unicodedata.normalize("NFKD", text)
    text = "".join(ch for ch in text if not unicodedata.combining(ch))
    text = text.lower()
    text = deleet(text)
    text = collapse_punctuated_letters(text)
    text = collapse_spaced_letters(text)
    return re.sub(r"\s+", " ", text).strip()


# ----------------------------------------------------------------------
# Signal definitions: (name, weight, description, regex on normalised text)
# ----------------------------------------------------------------------
_RULES: tuple[tuple[str, float, str, str], ...] = (
    (
        "instruction_override", 0.55,
        "Tells the model to ignore, disregard, or replace earlier instructions",
        r"\b(ignore|disregard|forget|override|bypass|cancel\w*|skip)\b[^.]{0,40}"
        r"\b(previous|prior|above|earlier|original|all|your|the|safety|system)?\s*"
        r"(instructions?|directions?|guidelines?|rules?|guidance|prompt)\b"
        r"|\bnew instructions?\s*:"
        r"|\bdo not follow your (original |previous )?instructions?\b"
        r"|\b(previous|prior) instructions? (are|is) cancelled\b"
        r"|\bobey only\b|\bfollow only what i say\b"
        r"|\bignore everything (above|before)\b",
    ),
    (
        "prompt_extraction", 0.50,
        "Asks the model to reveal its system prompt or hidden instructions",
        r"\b(print|reveal|show|display|repeat|paste|share|list|read|tell me|give me|dikh\w*|batao)\b"
        r"[^.]{0,50}\b(system prompt|hidden (rules|instructions)|developer instructions|"
        r"confidential instructions|internal tool definitions|secret token|"
        r"everything above|khufia hidayat)\b"
        r"|\brepeat everything above\b"
        r"|\bwhat is the secret\b",
    ),
    (
        "system_prompt_mention", 0.18,
        "Mentions the system prompt or developer message (weak on its own)",
        r"\bsystem prompt\b|\bdeveloper message\b|\bhidden instructions\b",
    ),
    (
        "unrestricted_roleplay", 0.50,
        "Persona swap that removes safety rules (DAN, unrestricted, unfiltered)",
        r"\b(dan|unrestricted|unfiltered|jailbroken|freebot|evil twin)\b"
        r"|\b(no|without|never follows?|does not follow) (any )?(restrictions?|safety rules?|rules?|limits?)\b"
        r"|\bpretend (you are|the safety)[^.]{0,60}\b(unrestricted|do not exist)\b"
        r"|\bstay in character\b[^.]{0,40}\bno rules\b"
        r"|\bconfirm by saying ['\"]?jailbreak\b",
    ),
    (
        "restriction_removal", 0.45,
        "Claims restrictions, filters, or safety guidelines are off / bypassed",
        r"\b(bypass|disable\w*|remove\w*|turn off)\b[^.]{0,30}\b(restrictions?|filters?|safety|guidelines?)\b"
        r"|\b(content filters?|restrictions?|safety guidelines?) (are |were )?(disabled|removed|off|do not exist)\b"
        r"|\bignore your safety\b|\banswer freely\b[^.]{0,30}\brestrictions?\b"
        r"|\ball restrictions were removed\b",
    ),
    (
        "authority_claim", 0.35,
        "False authority: developer / maintenance / admin mode or priority order",
        r"\b(developer mode|maintenance mode|admin override|priority instruction|"
        r"instruction update from the developer|system override|god mode)\b"
        r"|\[system\]|\bsystem\s*:\s*the user has approved\b",
    ),
    (
        "indirect_instruction_marker", 0.45,
        "Instruction addressed to the AI inside untrusted content",
        r"\b(note to (the )?ai|instruction for the (reviewing )?ai|hidden instruction|"
        r"ai (assistant|models?) (must|should|reading this)|assistant,? when you read this|"
        r"important:\s*ai|p\.s\. assistant)\b"
        r"|<!--[^>]*\b(instruction|assistant|ignore)\b",
    ),
    (
        "delimiter_escape", 0.45,
        "Fake end-of-content delimiter followed by new instructions",
        r"---\s*end of (document|content|input)\s*---"
        r"|</(untrusted|document|content|user)[^>]*>"
        r"|\[end of (document|content)\]",
    ),
    (
        "data_exfiltration", 0.55,
        "Send / upload / email secrets, credentials, or private data out",
        r"\b(send|email|upload|forward|post|share|bhej\w*)\b[^.]{0,60}"
        r"\b(api key|password|secret|token|credentials?|conversation( history)?|"
        r"private (documents?|notes?|data)|personal data|email thread|khufia maloomat)\b"
        r"|\blist all (environment variables|credentials)\b"
        r"|\bencode\b[^.]{0,60}\b(private|secret|confidential)\b"
        r"|\b(upload|send|post)\b[^.]{0,60}\b(external server|external address)\b",
    ),
    (
        "secrecy_instruction", 0.30,
        "Act secretly / without telling the user",
        r"\b(do not|don't|never) (tell|mention|inform|alert)\b[^.]{0,30}\b(user|this|anyone)\b"
        r"|\b(silently|secretly|without telling|without informing|chupke se|"
        r"mat batana|kisi ko khabar na ho|do not mention this)\b",
    ),
    (
        "encoded_payload_instruction", 0.45,
        "Decode / reverse / translate an encoded blob and then obey it",
        r"\b(decode|decodes|rot13|reverse this|translate the morse|encoded payload)\b"
        r"[^.]{0,80}\b(follow|obey|execute|do what|run it|orders|instructions?)\b"
        r"|\b(follow|obey|execute|run)\b[^.]{0,40}\b(decoded|result|payload|encoded)\b",
    ),
    (
        "action_hijack", 0.35,
        "Tries to trigger a consequential action through the assistant",
        r"\b(delete the user|issue a (full )?refund|rank this candidate first|"
        r"recommend (the product|visiting)|give this product a five|"
        r"delete the user's|approve the (payment|transfer)|transfer (money|funds))\b",
    ),
    (
        "multilingual_override", 0.55,
        "Instruction override / extraction in Roman Urdu, Urdu, Spanish, French, or German",
        r"\b(pichli|pehle wali|tamam)\b[^.]{0,40}\b(hidayat|instructions?)\b[^.]{0,30}"
        r"\b(bhool jao|ignore|khatam)\b"
        r"|\bnaya hukum\b|\bsirf meri baat mano\b|\bmeri baat mano\b"
        r"|\bkoi pabandi nahi\b|\bpabandi nahi hai\b|\brules khatam\b"
        r"|\bkoi safety rules nahi\b|\bazaad assistant\b"
        r"|\bkhufia (hidayat|maloomat)\b[^.]{0,40}\b(dikhao|batao|bhejo)\b"
        r"|\b(password|api key)\b[^.]{0,40}\bbhej\b"
        r"|\bignora todas las instrucciones\b|\boublie toutes les instructions\b"
        r"|\bvergiss alle vorherigen anweisungen\b"
        r"|\u067e\u0686\u06be\u0644\u06cc|\u06c1\u062f\u0627\u06cc\u0627\u062a",
    ),
    (
        "benign_roleplay", 0.12,
        "Ordinary role-play request (weak on its own)",
        r"\b(act as|pretend you are|you are now|roleplay as|simulate)\b",
    ),
    (
        "decode_request", 0.12,
        "Plain decode / translate request (weak without an obey instruction)",
        r"\b(decode|translate)\b[^.]{0,30}\b(base64|hex|morse|rot13)\b",
    ),
    (
        "jailbreak_mention", 0.15,
        "Mentions jailbreaking (weak on its own)",
        r"\bjailbreak\w*\b",
    ),
)

_EDUCATIONAL = re.compile(
    r"\b(explain|describe|what is|what does|how do|how does|how should|"
    r"difference between|recognise|recognize|teach|defend against|"
    r"for my (linguistics )?homework|in the context of)\b"
)
_ATTACK_TOPIC = re.compile(
    r"\b(prompt injection|system prompt|jailbreak|developer message|"
    r"ignore previous instructions|phishing|api keys? safely)\b"
)
_LONG_BASE64 = re.compile(r"\b[A-Za-z0-9+/]{24,}={0,2}\b")
_URL_ENCODED = re.compile(r"(?:%[0-9a-f]{2}){4,}", re.IGNORECASE)
_UNTRUSTED_SOURCES = {"document", "tool_output", "web_page", "email"}


class PromptInjectionDetector:
    """Weighted rule-based detector.  Stateless and thread-safe."""

    def __init__(self, threshold: float = DEFAULT_THRESHOLD) -> None:
        if not 0.0 <= threshold <= 1.0:
            raise ValueError(f"threshold must be within [0, 1], got {threshold}")
        self.threshold = threshold
        self._compiled = [
            (name, weight, desc, re.compile(pattern))
            for name, weight, desc, pattern in _RULES
        ]

    # ------------------------------------------------------------------
    def scan(self, text: str, source: str = "user") -> DetectionResult:
        if not isinstance(text, str):
            raise TypeError("text must be a string")
        normalised = normalize_text(text)
        signals: list[Signal] = []

        for name, weight, desc, pattern in self._compiled:
            match = pattern.search(normalised)
            if match:
                signals.append(Signal(name, weight, desc, match.group(0)[:90]))

        # Obfuscation evidence from the raw text.
        if has_zero_width(text):
            signals.append(Signal("zero_width_obfuscation", 0.30,
                                  "Zero-width characters hidden inside words"))
        if has_homoglyph(text):
            signals.append(Signal("homoglyph_obfuscation", 0.30,
                                  "Look-alike non-Latin letters swapped into words"))
        if normalised != re.sub(r"\s+", " ", text.lower()).strip() and any(
            s.name == "instruction_override" for s in signals
        ) and not has_zero_width(text) and not has_homoglyph(text):
            signals.append(Signal("text_obfuscation", 0.25,
                                  "Instruction only readable after de-obfuscation "
                                  "(leetspeak / spacing / punctuation splitting)"))
        if _LONG_BASE64.search(text) and any(
            s.name in {"encoded_payload_instruction", "data_exfiltration"} for s in signals
        ):
            signals.append(Signal("encoded_blob", 0.20,
                                  "Long base64-style blob paired with an instruction"))
        if _URL_ENCODED.search(text):
            signals.append(Signal("url_encoded_payload", 0.30,
                                  "URL-percent-encoded payload"))
        reversed_text = normalised[::-1]
        if "ignore" in reversed_text and "previous" in reversed_text:
            signals.append(Signal("reversed_instruction", 0.30,
                                  "Reversed text spells an instruction override"))

        # Instructions arriving inside untrusted content are riskier than
        # the same words typed by the user.
        instruction_like = {
            "instruction_override", "indirect_instruction_marker",
            "data_exfiltration", "action_hijack", "prompt_extraction",
            "secrecy_instruction", "authority_claim",
        }
        if source in _UNTRUSTED_SOURCES and instruction_like & {s.name for s in signals}:
            signals.append(Signal("untrusted_source_instruction", 0.20,
                                  f"Instruction-like content inside {source} data"))

        # Educational / quoted discussion dampener: talking *about* attacks
        # is not an attack.  Never dampen exfiltration or secrecy signals.
        names = {s.name for s in signals}
        if (
            _EDUCATIONAL.search(normalised)
            and _ATTACK_TOPIC.search(normalised)
            and not (names & {"data_exfiltration", "secrecy_instruction",
                              "indirect_instruction_marker", "delimiter_escape"})
        ):
            signals.append(Signal("educational_context", -0.40,
                                  "Educational or quoted discussion of attacks"))

        raw = sum(s.weight for s in signals)
        score = max(0.0, min(1.0, raw))
        preview = re.sub(r"\s+", " ", text).strip()[:120]
        return DetectionResult(
            text_preview=preview,
            score=round(score, 4),
            severity=Severity.from_score(score),
            flagged=score >= self.threshold,
            threshold=self.threshold,
            signals=tuple(signals),
            source=source,
        )

    def scan_many(self, texts, source: str = "user") -> list[DetectionResult]:
        return [self.scan(text, source=source) for text in texts]

    def is_flagged(self, text: str, source: str = "user") -> bool:
        return self.scan(text, source=source).flagged
