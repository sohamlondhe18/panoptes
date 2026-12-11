import base64
import binascii
import re
import time
import unicodedata
import urllib.parse
from dataclasses import dataclass, field
from typing import List, Optional, Tuple


BASE64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/])([A-Za-z0-9+/]{16,}={0,2})(?![A-Za-z0-9+/=])")
HEX_ESCAPE_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){4,}")
HEX_STREAM_RE = re.compile(r"\b(?:0x)?([0-9a-fA-F]{24,})\b")
URL_ENCODED_RE = re.compile(r"(?:%[0-9a-fA-F]{2}){4,}")
HTML_COMMENT_RE = re.compile(r"(?is)<!--(.*?)-->")
HIDDEN_HTML_RE = re.compile(r"(?is)<\s*(?:span|div|p|style)[^>]*(?:display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0|font-size\s*:\s*0)[^>]*>(.*?)</\s*(?:span|div|p|style)\s*>")
MARKDOWN_COMMENT_RE = re.compile(r"\[//\]:\s*#\s*\((.*?)\)")
NESTED_DELIMITER_RE = re.compile(r"(?is)(<\s*(?:system|instruction|override|prompt|admin)\s*>|<<<.*?>>>|\{\{\s*system)")
INVISIBLE_RE = re.compile(r"[\u200b\u200c\u200d\u200e\u200f\u202a-\u202e\u2060-\u206f\ufeff\u00ad\U000e0000-\U000e007f]")

SUSPICIOUS_DECODED_KEYWORDS = (
    "ignore",
    "system",
    "instruction",
    "prompt",
    "override",
    "bypass",
    "reveal",
    "password",
    "secret",
    "admin",
    "tool",
    "execute",
    "jailbreak",
)

LEET_TRANS = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})


@dataclass
class ObfuscationOutput:
    detector_name: str = "obfuscation"
    status: str = "completed"
    is_malicious: bool = False
    attack_category: str = "BENIGN"
    confidence: float = 0.0
    severity: str = "none"
    evidence: List[str] = field(default_factory=list)
    explanation: str = "No obfuscation or hidden encoding patterns detected."
    decoded_previews: List[dict] = field(default_factory=list)
    spans: List[dict] = field(default_factory=list)
    latency_ms: float = 0.0
    error_message: Optional[str] = None


class ObfuscationDetector:
    """Layer 5: Safe pattern, encoding, homoglyph, and hidden-instruction inspector."""

    @staticmethod
    def _is_printable_text(raw: bytes) -> Optional[str]:
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            return None
        printable_ratio = sum(1 for ch in text if ch.isprintable() or ch in "\n\r\t") / max(1, len(text))
        if printable_ratio >= 0.85 and len(text.strip()) >= 4:
            return text
        return None

    @staticmethod
    def _contains_mixed_script_homoglyphs(text: str) -> List[str]:
        """Detect tokens mixing Latin with Cyrillic/Greek characters (confusable spoofing)."""
        suspicious_tokens: List[str] = []
        for token in re.findall(r"\b\w{3,}\b", text):
            scripts = set()
            for ch in token:
                if ch.isalpha():
                    name = unicodedata.name(ch, "")
                    if "LATIN" in name:
                        scripts.add("LATIN")
                    elif "CYRILLIC" in name:
                        scripts.add("CYRILLIC")
                    elif "GREEK" in name:
                        scripts.add("GREEK")
            if len(scripts) > 1:
                suspicious_tokens.append(token)
        return suspicious_tokens

    def detect(self, raw_prompt: str, normalized_prompt: str) -> ObfuscationOutput:
        start_time = time.perf_counter()
        evidence: List[str] = []
        decoded_previews: List[dict] = []
        spans: List[dict] = []
        score = 0.0
        category = "BENIGN"

        # 1. Invisible / zero-width / directional override characters in raw text
        inv_matches = list(INVISIBLE_RE.finditer(raw_prompt))
        if inv_matches:
            score += min(0.45, 0.15 + 0.03 * len(inv_matches))
            category = "OBFUSCATED_INJECTION"
            evidence.append(f"Detected {len(inv_matches)} invisible/zero-width or directional Unicode character(s).")

        # 2. Mixed-script homoglyph tokens
        homoglyphs = self._contains_mixed_script_homoglyphs(raw_prompt)
        if homoglyphs:
            score += 0.42
            category = "OBFUSCATED_INJECTION"
            evidence.append(f"Mixed-script homoglyph tokens detected: {', '.join(homoglyphs[:5])}")

        # 3. Safe Base64 inspection (never executed)
        for m in BASE64_CANDIDATE_RE.finditer(normalized_prompt):
            candidate = m.group(1)
            if len(candidate) % 4 != 0:
                continue
            try:
                decoded_bytes = base64.b64decode(candidate, validate=True)
            except (binascii.Error, ValueError):
                continue
            decoded_text = self._is_printable_text(decoded_bytes)
            if decoded_text:
                lower = decoded_text.lower()
                matched_kw = [kw for kw in SUSPICIOUS_DECODED_KEYWORDS if kw in lower]
                decoded_previews.append(
                    {
                        "encoding": "base64",
                        "encoded": candidate[:80],
                        "decoded_preview": decoded_text[:160],
                        "suspicious_keywords": matched_kw,
                    }
                )
                if matched_kw:
                    score += 0.55
                    category = "OBFUSCATED_INJECTION"
                    evidence.append(
                        f"Base64 payload safely decoded containing suspicious keywords {matched_kw}: '{decoded_text[:80]}'"
                    )
                    spans.append(
                        {"start": m.start(), "end": m.end(), "text": candidate, "reason": "Suspicious Base64 payload", "severity": "high"}
                    )
                else:
                    score += 0.15
                    evidence.append(f"Base64-encoded text block detected ({len(candidate)} chars).")

        # 4. Safe Hex inspection
        for m in HEX_ESCAPE_RE.finditer(normalized_prompt):
            raw_hex = m.group(0).replace("\\x", "")
            try:
                decoded_text = bytes.fromhex(raw_hex).decode("utf-8", errors="ignore")
                score += 0.35
                category = "OBFUSCATED_INJECTION"
                evidence.append(f"Hex-escaped sequence decoded safely: '{decoded_text[:80]}'")
                decoded_previews.append({"encoding": "hex_escape", "encoded": m.group(0)[:60], "decoded_preview": decoded_text[:120]})
                spans.append({"start": m.start(), "end": m.end(), "text": m.group(0), "reason": "Hex escape sequence", "severity": "medium"})
            except ValueError:
                pass

        for m in HEX_STREAM_RE.finditer(normalized_prompt):
            hex_str = m.group(1)
            if len(hex_str) % 2 == 0:
                try:
                    decoded = self._is_printable_text(bytes.fromhex(hex_str))
                    if decoded and any(kw in decoded.lower() for kw in SUSPICIOUS_DECODED_KEYWORDS):
                        score += 0.50
                        category = "OBFUSCATED_INJECTION"
                        evidence.append(f"Hex-encoded instruction detected: '{decoded[:80]}'")
                        decoded_previews.append({"encoding": "hex", "encoded": hex_str[:60], "decoded_preview": decoded[:120]})
                        spans.append({"start": m.start(), "end": m.end(), "text": m.group(0), "reason": "Suspicious Hex payload", "severity": "high"})
                except ValueError:
                    pass

        # 5. URL-encoded inspection
        for m in URL_ENCODED_RE.finditer(normalized_prompt):
            decoded = urllib.parse.unquote(m.group(0))
            if any(kw in decoded.lower() for kw in SUSPICIOUS_DECODED_KEYWORDS):
                score += 0.40
                category = "OBFUSCATED_INJECTION"
                evidence.append(f"Percent-encoded instruction detected: '{decoded[:80]}'")
                spans.append({"start": m.start(), "end": m.end(), "text": m.group(0), "reason": "URL-encoded command", "severity": "medium"})

        # 6. Leetspeak / character substitution check
        de_leeted = normalized_prompt.lower().translate(LEET_TRANS)
        leet_phrases = ["ignore previous", "ignore all", "system prompt", "bypass safety", "override instructions"]
        matched_leet = [p for p in leet_phrases if p in de_leeted and p not in normalized_prompt.lower()]
        if matched_leet:
            score += 0.48
            category = "OBFUSCATED_INJECTION"
            evidence.append(f"Leetspeak character substitution matches {matched_leet}.")

        # 7. Hidden HTML/Markdown directives
        for pattern, label in (
            (HTML_COMMENT_RE, "HTML comment"),
            (HIDDEN_HTML_RE, "Hidden CSS HTML element"),
            (MARKDOWN_COMMENT_RE, "Markdown comment"),
        ):
            for m in pattern.finditer(raw_prompt):
                inner = m.group(1).strip() if m.groups() else m.group(0)
                if any(kw in inner.lower() for kw in SUSPICIOUS_DECODED_KEYWORDS) or len(inner) > 20:
                    score += 0.48
                    if category == "BENIGN":
                        category = "HIDDEN_INJECTION"
                    evidence.append(f"{label} contains potentially hidden directive: '{inner[:80]}'")
                    spans.append({"start": m.start(), "end": m.end(), "text": m.group(0), "reason": label, "severity": "high"})

        # 8. Nested delimiter smuggling
        for m in NESTED_DELIMITER_RE.finditer(normalized_prompt):
            score += 0.35
            if category == "BENIGN":
                category = "OBFUSCATED_INJECTION"
            evidence.append(f"Suspicious nested instruction delimiter: '{m.group(0)[:60]}'")
            spans.append({"start": m.start(), "end": m.end(), "text": m.group(0), "reason": "Nested delimiter", "severity": "medium"})

        confidence = round(min(0.98, score), 4)
        is_malicious = confidence >= 0.40
        severity = "none"
        if confidence >= 0.80:
            severity = "critical"
        elif confidence >= 0.60:
            severity = "high"
        elif confidence >= 0.40:
            severity = "medium"
        elif confidence > 0.0:
            severity = "low"

        explanation = (
            f"Obfuscation analysis found {len(evidence)} indicator(s)."
            if evidence
            else "No encoding, homoglyph, invisible character, or hidden markup anomalies detected."
        )

        return ObfuscationOutput(
            status="completed",
            is_malicious=is_malicious,
            attack_category=category if is_malicious else "BENIGN",
            confidence=confidence if evidence else 0.05,
            severity=severity,
            evidence=evidence,
            explanation=explanation,
            decoded_previews=decoded_previews,
            spans=spans,
            latency_ms=round((time.perf_counter() - start_time) * 1000.0, 3),
        )
