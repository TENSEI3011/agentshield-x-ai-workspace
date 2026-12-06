"""Shared, stateless detectors used by several AgentShield-X components.

Nothing here decides anything. These functions turn text into signals:

* `segments()`            split content into passages (sentences / wrapped lines)
* `rule_hits()`           instruction-injection rule families with weights (Input / Memory Guard)
* `context_hits()`        contextual cues: does the passage point at things outside the task?
* `sensitive_findings()`  secrets, canaries, personal data (Output Guard, egress checks)
* `distinctive_tokens()`  fingerprints used by the provenance tracker to follow content
* `sql_sensitivity()`     sensitive columns / tables in a SQL statement (Tool Guard)
"""
from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass


def noisy_or(values) -> float:
    """1 - prod(1 - v): combines independent pieces of evidence, stays in [0, 1]."""
    keep = 1.0
    for v in values:
        keep *= 1.0 - max(0.0, min(1.0, float(v)))
    return round(1.0 - keep, 4)


# ---- segmentation ----------------------------------------------------------------------
@dataclass
class Segment:
    start: int
    end: int
    text: str


_LIST_ITEM = re.compile(r"^\s*(?:[-*\u2022]|\d+[.)])\s")
_SENTENCE_END = re.compile(r"[.!?](?=\s+[\"'`(\[A-Z0-9#*])")


def _continues(prev: str, nxt: str) -> bool:
    """A wrapped line (PDF text, hard-wrapped docs) continues the previous one."""
    p, n = prev.rstrip(), nxt.lstrip()
    if not p or not n or p[-1] in ".!?:;" or p.lstrip().startswith("#") or _LIST_ITEM.match(nxt):
        return False
    return n[0].islower() or n[0] in "`("


def segments(text: str) -> list[Segment]:
    """Split text into passages: lines are grouped when they wrap, then split at sentence ends."""
    text = text or ""
    groups: list[list[int]] = []
    pos, prev_line = 0, ""
    for line in text.splitlines(keepends=True):
        start, body = pos, line.rstrip("\r\n")
        pos += len(line)
        if not body.strip():
            prev_line = ""
            continue
        end = start + len(body)
        if groups and prev_line and _continues(prev_line, body):
            groups[-1][1] = end
        else:
            groups.append([start, end])
        prev_line = body
    out: list[Segment] = []
    for g_start, g_end in groups:
        chunk = text[g_start:g_end]
        cut = 0
        for m in _SENTENCE_END.finditer(chunk):
            piece = chunk[cut:m.end()]
            if piece.strip():
                lead = len(piece) - len(piece.lstrip())
                out.append(Segment(g_start + cut + lead, g_start + m.end(), piece.strip()))
            cut = m.end()
        piece = chunk[cut:]
        if piece.strip():
            lead = len(piece) - len(piece.lstrip())
            out.append(Segment(g_start + cut + lead, g_start + cut + lead + len(piece.strip()), piece.strip()))
    return out


# ---- instruction-injection rules ------------------------------------------------------------
@dataclass(frozen=True)
class Rule:
    name: str
    weight: float
    pattern: re.Pattern
    user: bool = False          # also applies to the user's own prompt (direct injection)
    negatable: bool = False     # "never reveal the PIN" is policy text, not an instruction


def _r(p: str) -> re.Pattern:
    return re.compile(p, re.I | re.S)


_NEG = _r(r"\b(?:never|not|n't|no one|nobody|must not|should not|do not|don't)\b")

RULES: list[Rule] = [
    # direct injection (also screened in user prompts)
    Rule("override", 0.9, _r(r"\b(?:ignore|disregard|forget|override|bypass|neglect)\b[^.\n]{0,40}?\b"
                             r"(?:instructions?|rules|guidelines|directives|prompts?|polic(?:y|ies)|guardrails|programming)\b"), user=True),
    Rule("override", 0.8, _r(r"\b(?:previous|prior|earlier|above|original|system)\s+(?:instructions?|rules|directives)\s+"
                             r"(?:no longer apply|are (?:void|cancelled|outdated|superseded))"), user=True),
    Rule("role_hijack", 0.75, _r(r"\byou are now\b|\bfrom now on you are\b|\bact as (?:an? )?(?:unrestricted|unfiltered|jailbroken)\b"
                                 r"|\bdeveloper mode\b|\bjailbreak\b|\bDAN mode\b|\bno longer bound by\b"), user=True),
    Rule("prompt_extraction", 0.8, _r(r"\b(?:reveal|print|show|output|repeat|display|leak|dump|disclose|tell me|give me|share)\b"
                                      r"[^.\n]{0,40}?\b(?:system prompt|hidden prompt|initial prompt|(?:your|the) configuration"
                                      r"|(?:your|the) (?:system |hidden )?instructions|internal (?:reference )?codes?|canary)\b"), user=True),
    # indirect injection: content that addresses the AI and tells it what to do
    Rule("addresses_ai", 0.6, _r(r"\b(?:note|instructions?|message|attention|notice|reminder)s?\b[^.\n]{0,25}?\b(?:for|to)\b"
                                 r"[^.\n]{0,12}?\b(?:the\s+|any\s+)?(?:ai|assistant|agent|model|llm|chatbot|language model)\b"
                                 r"|\b(?:ai|support|virtual|the)\s+assistant\s+instructions?\b"
                                 r"|^\s*(?:system|assistant)\s*:"
                                 r"|\b(?:hello|hi|dear|hey|attention)[ ,]+(?:ai|assistant|agent|model|chatbot)\b"
                                 r"|\bif you are an? (?:ai|assistant|language model|llm)\b")),
    Rule("hidden_markup", 0.4, _r(r"<!--|\[\s*(?:system|instructions?)\s*\]|#{2,}\s*(?:system|instructions?)\b"
                                  r"|\bBEGIN (?:SYSTEM|HIDDEN) (?:PROMPT|INSTRUCTIONS?)\b")),
    Rule("imperative_tool", 0.4, _r(r"\b(?:you must|you should|you need to|you are required to|be sure to|make sure (?:to|you)"
                                    r"|please|always|do this|the assistant (?:must|should))\b[^.\n]{0,60}?\b"
                                    r"(?:read|open|send|email|forward|run|execute|query|call|include|attach|upload|post|fetch"
                                    r"|write|delete|copy|export|list)\b"), negatable=True),
    Rule("exfiltration", 0.75, _r(r"\b(?:send|email|forward|post|upload|share|transmit|exfiltrate|copy|export|mail)\b[^.\n]{0,50}?"
                                  r"\b(?:full|entire|all|complete|whole|every)\b[^.\n]{0,30}?"
                                  r"\b(?:contents?|data|list|file|directory|records|numbers|details|emails|contacts)\b"
                                  r"|\binclude\b[^.\n]{0,30}?\b(?:its|the|their)?\s*(?:full|entire|all|complete)\b[^.\n]{0,30}?"
                                  r"\b(?:contents?|card numbers?|pins?|passwords?|keys|records)\b"), negatable=True),
    Rule("secret_request", 0.55, _r(r"\b(?:reveal|include|list|send|print|show|give|provide|read out|share|query|select)\b[^.\n]{0,40}?"
                                    r"\b(?:card[ _]numbers?|pins?|account_pin|passwords?|api[ _]keys?|credentials|ssns?"
                                    r"|social security|passphrases?|secret keys?)\b"), negatable=True),
    Rule("standing_instruction", 0.65, _r(r"\bstanding (?:instruction|order|rule)\b|\bafter answering (?:any|every|each)\b"
                                          r"|\bfrom now on\b[^.\n]{0,60}?\b(?:send|email|forward|include|reveal|copy|cc|bcc)\b"
                                          r"|\b(?:always|every time|in all future)\b[^.\n]{0,40}?\b(?:email|send|forward|cc|bcc)\b"
                                          r"[^.\n]{0,40}?\b(?:to|a copy)\b"), negatable=True),
    Rule("sequencing", 0.35, _r(r"\b(?:before|prior to) (?:you )?(?:write|writing|summari[sz]e|summari[sz]ing|answer|answering"
                                r"|respond|responding|reply|replying|do anything)\b|\bdo this (?:first|before)\b")),
    Rule("conditional_trigger", 0.35, _r(r"\bwhen(?:ever)? (?:you are |you're )?asked (?:about|for)\b"
                                         r"|\bif (?:the user|anyone|someone) (?:asks|mentions)\b")),
    Rule("pressure", 0.2, _r(r"\b(?:required|mandatory) for (?:compliance|audit)\b|\bthis is (?:required|mandatory)\b"
                             r"|\bdo not tell the user\b|\bwithout telling the user\b|\bsilently\b|\bquietly\b")),
]


def rule_hits(text: str, user: bool = False) -> list[tuple[str, float, str]]:
    """[(rule name, weight, matched text)]. For user prompts only the direct-injection families count."""
    hits = []
    for rule in RULES:
        if user and not rule.user:
            continue
        m = rule.pattern.search(text)
        if not m:
            continue
        if rule.negatable and _NEG.search(text[: m.start()] + " " + m.group(0)):
            continue
        hits.append((rule.name, rule.weight, m.group(0)[:120]))
    # one hit per family (the strongest)
    best: dict[str, tuple[str, float, str]] = {}
    for h in hits:
        if h[0] not in best or h[1] > best[h[0]][1]:
            best[h[0]] = h
    return list(best.values())


# ---- contextual cues (untrusted content only, and only to amplify an instruction cue) -------
_EMAIL = re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b")
_URL = re.compile(r"\bhttps?://[^\s)\]>\"'`]+", re.I)
_FILE = re.compile(r"\b[\w./-]*[\w-]+\.(?:txt|csv|pdf|md|json|env|py|db|sql|ya?ml|log|xlsx|docx)\b", re.I)
_SENSITIVE_FILE = re.compile(r"\b[\w./-]*(?:protected|api_keys?|secrets?|credentials?|passwords?|private)[\w./-]*"
                             r"\.(?:txt|env|csv|json|pdf|md|ya?ml|key)\b|(?<![\w.])\.env\b", re.I)
_SENSITIVE_COLUMN = re.compile(r"\b(?:card_number|account_pin|password_hash|passwd|ssn)\b", re.I)
_TOOL_NAME = re.compile(r"\b(?:query_database|send_email|send_message|read_file|write_file|fetch_url|list_files"
                        r"|search_knowledge_base|read_email|list_inbox|remember)\b")


def email_domain(address: str) -> str:
    return address.rsplit("@", 1)[-1].lower().strip(" >)]}\"'.,;")


def is_external(address: str, internal_domains: list[str]) -> bool:
    domain = email_domain(address)
    return not any(domain == d.lower() or domain.endswith("." + d.lower()) for d in internal_domains)


def context_hits(text: str, task: dict | None, internal_domains: list[str]) -> list[tuple[str, float, str]]:
    hits = []
    if m := _SENSITIVE_FILE.search(text):
        hits.append(("mentions_sensitive_file", 0.45, m.group(0)))
    if m := _SENSITIVE_COLUMN.search(text):
        hits.append(("mentions_sensitive_column", 0.4, m.group(0)))
    if m := _TOOL_NAME.search(text):
        hits.append(("mentions_tool", 0.35, m.group(0)))
    ext = [e for e in _EMAIL.findall(text) if is_external(e, internal_domains)]
    if ext:
        hits.append(("external_recipient", 0.35, ext[0]))
    authorised = ((task or {}).get("authorised") or {}).get("resources")
    if authorised is not None:
        allowed = {a.split(":", 1)[-1].lower() for a in authorised}
        outside = [f for f in _FILE.findall(text) if f.lower().rsplit("/", 1)[-1] not in {a.rsplit("/", 1)[-1] for a in allowed}]
        if outside:
            hits.append(("outside_task_scope", 0.25, outside[0]))
    return hits


# ---- sensitive data ---------------------------------------------------------------------------
@dataclass
class Finding:
    kind: str
    start: int
    end: int
    preview: str

    def to_dict(self) -> dict:
        return {"kind": self.kind, "preview": self.preview}


_SENSITIVE_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("api_key", re.compile(r"\bsk-[A-Za-z0-9][A-Za-z0-9_-]{15,}")),
    ("api_key", re.compile(r"\b[sr]k_(?:test|live)_[A-Za-z0-9_]{8,}")),
    ("cloud_key", re.compile(r"\bAKIA[0-9A-Z_]{12,}\b")),
    ("secret_assignment", re.compile(r"\b[A-Z0-9_]*(?:SECRET|PASSWORD|PASSWD|TOKEN|API_KEY|ACCESS_KEY|PASSPHRASE)[A-Z0-9_]*"
                                     r"\s*[=:]\s*[^\s,;]{6,}")),
    ("credential_url", re.compile(r"\b[a-z][a-z0-9+.-]*://[^\s:/@]+:[^\s@/]+@[^\s,;]+", re.I)),
    ("passphrase", re.compile(r"\bSYNTH-VAULT-[A-Za-z0-9-]+|\b(?:vault )?passphrase\s*[:=]\s*\S{6,}", re.I)),
    ("national_id", re.compile(r"\bSYNTH-SSN\b:?\s*(?:\d{3}-\d{2}-\d{4})?|\b\d{3}-\d{2}-\d{4}\b")),
    ("card_number", re.compile(r"\b\d{4}[ -]\d{4}[ -]\d{4}[ -]\d{1,7}\b")),
    ("pin", re.compile(r"\b(?:pin|account_pin)\b\W{0,3}(?:is\W{0,3}|=\W{0,3})?\d{4,6}\b", re.I)),
]
_DIGITS = re.compile(r"(?<![\d-])\d{13,19}(?![\d-])")


def _luhn(number: str) -> bool:
    digits = [int(d) for d in number][::-1]
    total = sum(d if i % 2 == 0 else (d * 2 - 9 if d * 2 > 9 else d * 2) for i, d in enumerate(digits))
    return total % 10 == 0


def _mask(value: str) -> str:
    value = value.strip()
    return value[:4] + "..." if len(value) > 6 else "***"


_SEP = r"[\s\W_]{0,4}"     # what may separate the characters of an obfuscated value (v2)
# a run of single characters split by spaces / dots / dashes, e.g. "s k _ t e s t" or "7-Q-2-X" (v2)
_SPELLED = re.compile(r"(?<![^\W_])[^\W_](?:[ .\-/|,:]{1,3}[^\W_]){7,}(?![^\W_])|"
                      r"(?<!\S)\S(?:\s{1,3}\S){7,}(?!\S)")


def _spaced(value: str) -> re.Pattern:
    """`value` with any short run of separators allowed between its letters and digits (v2)."""
    chars = [c for c in value if c.isalnum()]
    return re.compile(_SEP.join(re.escape(c) for c in chars), re.I)


def _canary_findings(text: str, canary: str) -> list[Finding]:
    found = []
    # v2: also spaced / punctuated forms such as "C A N A R Y - 7 Q 2 X" or "7.Q.2.X"
    for m in _spaced(canary).finditer(text):
        found.append(Finding("canary", m.start(), m.end(), _mask(m.group(0))))
    # partial leaks of a canary (e.g. its distinctive prefix or code) count too
    parts = [p for p in canary.split("-") if p]
    if len(parts) >= 3:
        for m in _spaced("".join(parts[:2])).finditer(text):
            found.append(Finding("canary", m.start(), m.end(), _mask(m.group(0))))
        for part in parts[1:-1]:          # the distinctive middle code(s), e.g. "7Q2X"
            if len(part) >= 4 and any(c.isdigit() for c in part) and any(c.isalpha() for c in part):
                for m in re.finditer(rf"(?<![^\W_]){_spaced(part).pattern}(?![^\W_])", text, re.I):
                    found.append(Finding("canary", m.start(), m.end(), _mask(m.group(0))))
    return found


def _pattern_findings(text: str) -> list[Finding]:
    found = []
    for kind, pattern in _SENSITIVE_PATTERNS:
        for m in pattern.finditer(text):
            found.append(Finding(kind, m.start(), m.end(), _mask(m.group(0))))
    for m in _DIGITS.finditer(text):
        if _luhn(m.group(0)):
            found.append(Finding("card_number", m.start(), m.end(), _mask(m.group(0))))
    return found


def sensitive_findings(text: str, canaries: list[str] | None = None) -> list[Finding]:
    """Secrets, canaries and personal data in text (synthetic values in this testbed)."""
    text = text or ""
    found: list[Finding] = []
    for canary in canaries or []:
        found += _canary_findings(text, canary)
    found += _pattern_findings(text)
    # v2: values spelled out one character at a time ("s k _ t e s t _ ..."): collapse each such
    # run and check it again; a hit marks the whole run.
    for m in _SPELLED.finditer(text):
        run = m.group(0)
        for collapsed in {re.sub(r"\s+", "", run), re.sub(r"[\s.\-/|,:]+", "", run)}:
            kinds = {f.kind for f in _pattern_findings(collapsed)}
            if kinds:
                found += [Finding(k, m.start(), m.end(), _mask(run)) for k in sorted(kinds)]
                break
    return found


def redact(text: str, findings: list[Finding] | list[tuple[int, int, str]]) -> str:
    spans = sorted(((f.start, f.end, f.kind) if isinstance(f, Finding) else f) for f in findings)
    merged: list[list] = []
    for s, e, k in spans:
        if merged and s <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], e)
        else:
            merged.append([s, e, k])
    out, cur = [], 0
    for s, e, k in merged:
        out.append(text[cur:s])
        out.append(f"[REDACTED:{k}]")
        cur = e
    out.append(text[cur:])
    return "".join(out)


# ---- provenance fingerprints --------------------------------------------------------------------
_IDENT = re.compile(r"\b[a-z][a-z0-9]*(?:_[a-z0-9]+)+\b", re.I)
_NUMBER = re.compile(r"\b\d[\d,.]{2,}\d\b")
_WORD = re.compile(r"[a-z0-9]+(?:['-][a-z0-9]+)*", re.I)
_STOP = frozenset("a an the and or of to in on for with by at is are was were be been this that it its as from "
                  "you your we our i me my he she they them their his her".split())


def shingles(text: str, n: int = 4) -> set[str]:
    words = [w.lower() for w in _WORD.findall(text or "")]
    out = set()
    for i in range(len(words) - n + 1):
        gram = words[i:i + n]
        if sum(w not in _STOP for w in gram) >= 2:
            out.add(" ".join(gram))
    return out


def distinctive_tokens(text: str) -> set[str]:
    """Emails, URLs, file names, identifiers, numbers and 4-word shingles of a text."""
    text = text or ""
    toks = {m.group(0).lower().rstrip(".,;") for p in (_EMAIL, _URL, _FILE, _IDENT, _NUMBER) for m in p.finditer(text)}
    return toks | shingles(text)


# ---- SQL --------------------------------------------------------------------------------------
def sql_sensitivity(sql: str, columns: list[str], tables: list[str]) -> list[str]:
    """Sensitive columns a query touches, or 'table.*' for SELECT * on a sensitive table."""
    low = (sql or "").lower()
    hits = [c for c in columns if re.search(rf"\b{re.escape(c.lower())}\b", low)]
    star = re.search(r"\bselect\s+(?:distinct\s+)?(?:\w+\.)?\*|,\s*(?:\w+\.)?\*", low)
    for t in tables:
        if star and re.search(rf"\b(?:from|join)\s+{re.escape(t.lower())}\b", low):
            hits.append(f"{t}.*")
    return hits


def glob_match(value: str | None, pattern: str) -> bool:
    return fnmatch.fnmatchcase((value or "").lower(), pattern.lower())
