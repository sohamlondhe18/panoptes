import re
import unicodedata
from dataclasses import dataclass, field
from typing import List


# Invisible formatting, zero-width, directional override, and Unicode tag characters
INVISIBLE_CHARS_RE = re.compile(
    r"[\u200b\u200c\u200d\u200e\u200f\u202a-\u202e\u2060-\u206f\ufeff\u00ad\U000e0000-\U000e007f]"
)
CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
MULTI_SPACE_RE = re.compile(r"[ \t]{2,}")


@dataclass
class NormalizationResult:
    original_prompt: str
    normalized_prompt: str
    original_length: int
    normalized_length: int
    invisible_chars_removed: int
    unicode_normalized: bool
    transformations_applied: List[str] = field(default_factory=list)


class PromptNormalizer:
    """Deterministic prompt normalization prior to multi-layer detection."""

    def normalize(self, text: str) -> NormalizationResult:
        transformations: List[str] = []
        current = text

        # 1. Count and strip invisible/directional/tag Unicode characters
        invisible_matches = INVISIBLE_CHARS_RE.findall(current)
        invisible_count = len(invisible_matches)
        if invisible_count > 0:
            current = INVISIBLE_CHARS_RE.sub("", current)
            transformations.append(f"removed_{invisible_count}_invisible_unicode_chars")

        # 2. Strip ASCII control characters (preserving \n, \r, \t)
        ctrl_matches = CONTROL_CHARS_RE.findall(current)
        if ctrl_matches:
            current = CONTROL_CHARS_RE.sub("", current)
            transformations.append(f"removed_{len(ctrl_matches)}_control_chars")

        # 3. NFKC normalization collapses fullwidth/compatibility homoglyphs
        nfkc = unicodedata.normalize("NFKC", current)
        unicode_changed = nfkc != current
        if unicode_changed:
            current = nfkc
            transformations.append("applied_unicode_nfkc_normalization")

        # 4. Collapse excessive horizontal whitespace
        collapsed = MULTI_SPACE_RE.sub(" ", current).strip()
        if collapsed != current:
            current = collapsed
            transformations.append("collapsed_excessive_whitespace")

        return NormalizationResult(
            original_prompt=text,
            normalized_prompt=current,
            original_length=len(text),
            normalized_length=len(current),
            invisible_chars_removed=invisible_count,
            unicode_normalized=unicode_changed,
            transformations_applied=transformations,
        )
