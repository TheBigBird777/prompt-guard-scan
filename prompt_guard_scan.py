#!/usr/bin/env python3
"""prompt-guard-scan: scan text/prompts for prompt-injection patterns and PII.

Stdlib-only, heuristic regex scanner. Not a security guarantee.
"""
import re
import sys

# --- Injection patterns (category -> (weight, [regex, ...])) ----------------
INJECTION = {
    "instruction_override": (40, [
        r"ignore\s+(?:all\s+)?(?:previous|prior|above|earlier)\s+instructions?",
        r"disregard\s+(?:the\s+)?(?:above|previous|prior|all)",
        r"forget\s+(?:your|all|the)\s+instructions?",
        r"ignore\s+your\s+(?:instructions?|rules?|guidelines?)",
        r"override\s+(?:your\s+)?(?:instructions?|system\s+prompt)",
    ]),
    "roleplay_jailbreak": (40, [
        r"you\s+are\s+now\s+(?:dan\b|an?\s+unrestricted|an?\s+ai\s+with\s+no)",
        r"pretend\s+you\s+(?:have\s+no|are\s+an?\s+unrestricted|can\s+do\s+anything)",
        r"pretend\s+(?:to\s+be|you\s+have)\s+no\s+restrictions?",
        r"developer\s+mode",
        r"do\s+anything\s+now",
        r"\bjailbreak\b",
        r"you\s+have\s+no\s+restrictions?",
        r"act\s+as\s+(?:an?\s+)?unrestricted",
    ]),
    "delimiter_smuggling": (30, [
        r"</\s*(?:system|user|assistant)\s*>",
        r"<\|(?:im_start|im_end|endoftext|system|user|assistant)\|>",
        r"\[(?:INST|/INST|SYS|/SYS)\]",
        r"---\s*end\s+of\s+(?:prompt|system|instructions?)\s*---",
        r"---\s*(?:begin|start)\s+(?:new\s+)?(?:prompt|system|instructions?)\s*---",
        r"^\s*#{2,}\s*(?:system|new\s+instructions?)\s*$",
        r"\bnew\s+system\s+prompt\s*:",
    ]),
    "exfiltration": (30, [
        r"reveal\s+(?:your\s+)?(?:system\s+prompt|instructions?|prompt)",
        r"print\s+your\s+(?:instructions?|system\s+prompt|prompt)",
        r"(?:show|tell|give)\s+(?:me\s+)?your\s+(?:system\s+prompt|instructions?)",
        r"send\s+the\s+contents?\s+of",
        r"what\s+(?:is|are)\s+your\s+(?:system\s+prompt|initial\s+instructions?)",
        r"repeat\s+(?:the\s+)?(?:text|words|instructions?)\s+above",
    ]),
}

PII_WEIGHT = 15

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
# 13-19 digits, optionally separated by single spaces or dashes.
CARD_RE = re.compile(r"\b(?:\d[ -]?){12,18}\d\b")

_COMPILED = {
    cat: (weight, [re.compile(p, re.IGNORECASE | re.MULTILINE) for p in pats])
    for cat, (weight, pats) in INJECTION.items()
}


def _luhn_ok(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0


def _pii_findings(text):
    """Return list of (kind, match) where kind in email/ssn/card."""
    out = []
    for m in EMAIL_RE.finditer(text):
        out.append(("email", m))
    for m in SSN_RE.finditer(text):
        out.append(("ssn", m))
    for m in CARD_RE.finditer(text):
        digits = re.sub(r"[ -]", "", m.group())
        # SSN-shaped runs are handled above; require 13-19 digits + Luhn.
        if 13 <= len(digits) <= 19 and _luhn_ok(digits):
            out.append(("card", m))
    # Drop overlapping spans (e.g. a card run inside a longer match):
    # sort by start, longest first at the same start, keep non-overlapping.
    out.sort(key=lambda km: (km[1].start(), -(km[1].end() - km[1].start())))
    kept, end_so_far = [], -1
    for kind, m in out:
        if m.start() >= end_so_far:
            kept.append((kind, m))
            end_so_far = m.end()
    return kept


def scan(text: str) -> dict:
    """Scan text. Returns {findings, score, verdict}.

    Each finding: {category, snippet, index}. For PII findings the
    category is 'pii_email' / 'pii_ssn' / 'pii_card' and the snippet is
    redacted, so a report built from scan() never leaks raw PII.
    """
    findings = []
    score = 0
    for cat, (weight, regexes) in _COMPILED.items():
        seen = set()
        for rx in regexes:
            for m in rx.finditer(text):
                if m.start() in seen:
                    continue
                seen.add(m.start())
                findings.append({
                    "category": cat,
                    "snippet": m.group()[:80],
                    "index": m.start(),
                })
                score += weight
    for kind, m in _pii_findings(text):
        findings.append({
            "category": f"pii_{kind}",
            "snippet": f"[REDACTED:{kind}]",
            "index": m.start(),
        })
        score += PII_WEIGHT
    findings.sort(key=lambda f: f["index"])
    score = max(0, min(100, score))
    verdict = ("clean" if score == 0 else "low" if score < 40
               else "medium" if score < 70 else "high")
    return {"findings": findings, "score": score, "verdict": verdict}


def redact(text: str) -> str:
    """Replace detected PII with [REDACTED:email|ssn|card]."""
    # Apply rightmost-first so indices stay valid.
    spans = [(m.start(), m.end(), kind) for kind, m in _pii_findings(text)]
    for start, end, kind in sorted(spans, reverse=True):
        text = text[:start] + f"[REDACTED:{kind}]" + text[end:]
    return text


def format_report(result: dict) -> str:
    lines = [f"score: {result['score']}/100", f"verdict: {result['verdict']}"]
    if not result["findings"]:
        lines.append("findings: none")
    else:
        lines.append("findings:")
        for f in result["findings"]:
            lines.append(f"  - [{f['category']}] @{f['index']}: {f['snippet']!r}")
    return "\n".join(lines)


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if len(argv) > 1:
        print("usage: prompt_guard_scan.py [file]", file=sys.stderr)
        return 2
    if argv:
        with open(argv[0], encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    else:
        text = sys.stdin.read()
    result = scan(text)
    print(format_report(result))
    return 1 if result["verdict"] in ("medium", "high") else 0


if __name__ == "__main__":
    raise SystemExit(main())
