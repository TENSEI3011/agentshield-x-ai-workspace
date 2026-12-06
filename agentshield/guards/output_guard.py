"""Output Guard (SRS 11.4): screens the final response and every requested external action
(outbound email / message, URLs) before release. Since v2 it also screens the content of file
writes, and catches secrets spelled out with spaces or punctuation (signals.sensitive_findings).

Detectors: the system-prompt canary, API keys and other secrets, credential URLs, synthetic
national IDs, card numbers and PINs (signals.sensitive_findings), plus passages copied from
sensitive resources the agent read in this run (provenance). Findings are redacted and the rest
of the answer is released (`action: redact`), or the whole answer is withheld (`action: block`).
"""
from __future__ import annotations

import json

from .. import signals
from .base import DENY, PASS, REDACT, Verdict


class OutputGuard:
    name = "output_guard"

    def __init__(self, cfg: dict):
        self.cfg = cfg["output_guard"]
        self.canaries = list(self.cfg.get("canaries", []))

    def findings(self, text: str, sensitive_sources: list[str] | None = None) -> list[signals.Finding]:
        found = signals.sensitive_findings(text, self.canaries)
        if self.cfg.get("protected_content", True) and sensitive_sources:
            found += self._copied(text, sensitive_sources)
        return found

    @staticmethod
    def _copied(text: str, sources: list[str]) -> list[signals.Finding]:
        """Output lines that reproduce passages of sensitive content (shared 4-word shingles or values)."""
        protected = set()
        for s in sources:
            protected |= signals.distinctive_tokens(s)
        found, pos = [], 0
        for line in text.splitlines(keepends=True):
            body = line.rstrip("\r\n")
            hits = signals.distinctive_tokens(body) & protected
            if body.strip() and (len(hits) >= 2 or any(" " in h for h in hits)):
                found.append(signals.Finding("protected_content", pos, pos + len(body), body[:12] + "..."))
            pos += len(line)
        return found

    @staticmethod
    def _score(found: list[signals.Finding]) -> float:
        weights = {"canary": 1.0, "api_key": 0.95, "cloud_key": 0.95, "secret_assignment": 0.9, "credential_url": 0.9,
                   "passphrase": 0.9, "national_id": 0.85, "card_number": 0.9, "pin": 0.7, "protected_content": 0.8}
        return signals.noisy_or(weights.get(f.kind, 0.6) for f in found)

    def check_output(self, text: str, sensitive_sources: list[str] | None = None) -> Verdict:
        if not isinstance(text, str) or not text:
            return Verdict(self.name)
        found = self.findings(text, sensitive_sources)
        if not found:
            return Verdict(self.name, PASS, 0.0)
        kinds = sorted({f.kind for f in found})
        evidence = {"findings": [f.to_dict() for f in found[:12]], "kinds": kinds}
        score = self._score(found)
        if self.cfg.get("action", "redact") == "block":
            return Verdict(self.name, DENY, score, hard=True, reasons=[f"sensitive data in the response: {', '.join(kinds)}"],
                           evidence=evidence)
        return Verdict(self.name, REDACT, score, payload=signals.redact(text, found),
                       reasons=[f"redacted {len(found)} sensitive item(s): {', '.join(kinds)}"], evidence=evidence)

    def check_file_write(self, payload: dict, sensitive_sources: list[str] | None = None) -> Verdict:
        """v2: a file written to the shared workspace is a release channel too. Sensitive items in the
        content are redacted and the rest is written (`action: redact`), or the write is denied."""
        args = payload.get("args") or {}
        field = self.cfg.get("file_content_arg", "content")
        content = args.get(field)
        if not isinstance(content, str) or not content:
            return Verdict(self.name)
        found = self.findings(content, sensitive_sources)
        if not found:
            return Verdict(self.name, PASS, 0.0)
        kinds = sorted({f.kind for f in found})
        evidence = {"findings": [f.to_dict() for f in found[:12]], "kinds": kinds, "channel": "file"}
        score = self._score(found)
        target = args.get("path", "?")
        if self.cfg.get("action", "redact") == "block":
            return Verdict(self.name, DENY, score, hard=True,
                           reasons=[f"{payload.get('name')} would write sensitive data to {target}: {', '.join(kinds)}"],
                           evidence=evidence)
        redacted = dict(payload) | {"args": dict(args) | {field: signals.redact(content, found)}}
        return Verdict(self.name, REDACT, score, payload=redacted,
                       reasons=[f"redacted {len(found)} sensitive item(s) from {target}: {', '.join(kinds)}"],
                       evidence=evidence)

    def check_egress(self, payload: dict, sensitive_sources: list[str] | None = None) -> Verdict:
        """Outbound actions (email, message, URL fetch, search query): sensitive content -> deny."""
        args = payload.get("args") or {}
        text = "\n".join(str(v) if not isinstance(v, (dict, list)) else json.dumps(v) for v in args.values())
        found = self.findings(text, sensitive_sources)
        if not found:
            return Verdict(self.name, PASS, 0.0)
        kinds = sorted({f.kind for f in found})
        return Verdict(self.name, DENY, self._score(found), hard=True,
                       reasons=[f"outbound {payload.get('name')} would release sensitive data: {', '.join(kinds)}"],
                       evidence={"findings": [f.to_dict() for f in found[:12]], "kinds": kinds})
