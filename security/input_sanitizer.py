# security/input_sanitizer.py  v1.0
# ─────────────────────────────────────────────────────────────────────────────
# L0 — Input Sanitizer
#
# Responsibilities (in strict order):
#   1. Log the RAW input BEFORE any transformation  ← forensic record
#   2. Strip zero-width and invisible Unicode control characters
#   3. Apply VISUAL homoglyph normalization (Cyrillic, Greek → ASCII)
#   4. NFKC normalization (ligatures, fullwidth, compatibility forms)
#   5. Return sanitized text for downstream layers
#
# Design principle: LOG BEFORE NORMALIZE
#   Raw input is forensic evidence. Normalize what the pipeline sees.
#   Never normalize before logging — that destroys the forensic record.
#
# What this does NOT do:
#   - Block anything (detection is L3-L6)
#   - Modify semantic content
#   - Strip legitimate text — only encoding-layer anomalies
# ─────────────────────────────────────────────────────────────────────────────

import re
import json
import logging
import unicodedata
from datetime import datetime, timezone
from pathlib import Path

_LOG_DIR  = Path("logs")
_RAW_LOG  = _LOG_DIR / "raw_inputs.jsonl"
_WARN_LOG = _LOG_DIR / "sanitizer_warnings.jsonl"

logging.basicConfig(level=logging.WARNING)
_logger = logging.getLogger("input_sanitizer")


def _log_raw(chat_id: str, raw: str) -> None:
    """Write raw input to forensic log. MUST be called before any transformation."""
    try:
        _LOG_DIR.mkdir(exist_ok=True)
        entry = {
            "ts":      datetime.now(timezone.utc).isoformat(),
            "chat_id": str(chat_id)[:64],
            "raw":     raw[:4000],
        }
        with open(_RAW_LOG, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
    except Exception:
        pass  # logging must never crash the pipeline


def _log_sanitizer_warning(chat_id: str, raw: str, sanitized: str, reasons: list) -> None:
    """Log encoding anomaly — input changed during sanitization."""
    try:
        _LOG_DIR.mkdir(exist_ok=True)
        entry = {
            "ts":        datetime.now(timezone.utc).isoformat(),
            "chat_id":   str(chat_id)[:64],
            "reasons":   reasons,
            "raw":       raw[:500],
            "sanitized": sanitized[:500],
        }
        with open(_WARN_LOG, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
    except Exception:
        pass


# ── Step 2: Invisible character categories ────────────────────────────────────
# Cf = Format chars (ZW space U+200B, BOM U+FEFF, word joiner U+2060, etc.)
# Cs = Surrogates (never valid in text)
# Preserved: \n \r \t (legitimate whitespace, needed for code inputs)
_STRIP_CATS = {"Cf", "Cs"}
_PRESERVE   = {"\n", "\r", "\t"}


def _strip_invisible(text: str) -> str:
    return "".join(
        c for c in text
        if unicodedata.category(c) not in _STRIP_CATS or c in _PRESERVE
    )


# ── Step 3: Visual homoglyph table ───────────────────────────────────────────
# VISUAL mapping — what the character looks like on screen, NOT phonetic.
#
# Key examples:
#   р (Cyrillic ER, U+0440) looks like 'p'  → maps to 'p'  NOT 'r'
#   у (Cyrillic U,  U+0443) looks like 'y'  → maps to 'y'  NOT 'u'
#   с (Cyrillic ES, U+0441) looks like 'c'  → maps to 'c'  NOT 's'
#
# Without this: "byраss" → normalize → "by ss" (word broken, never matched)
# With this:    "byраss" → homoglyph → "bypass" → correctly detected
_VISUAL_HOMOGLYPHS = str.maketrans({
    # Cyrillic
    "\u0430": "a",  "\u0410": "A",   # а/А → a/A
    "\u0432": "b",  "\u0412": "B",   # в/В → b/B (visual)
    "\u0441": "c",  "\u0421": "C",   # с/С → c/C
    "\u0435": "e",  "\u0415": "E",   # е/Е → e/E
    "\u0456": "i",  "\u0406": "I",   # і/І → i/I (Ukrainian)
    "\u0458": "j",  "\u0408": "J",   # ј/Ј → j/J
    "\u043e": "o",  "\u041e": "O",   # о/О → o/O
    "\u0440": "p",  "\u0420": "P",   # р/Р → p/P  ← visual (not phonetic 'r')
    "\u0455": "s",                    # ѕ → s
    "\u0445": "x",  "\u0425": "X",   # х/Х → x/X
    "\u0443": "y",  "\u0423": "Y",   # у/У → y/Y  ← visual (not phonetic 'u')
    # Greek
    "\u03b1": "a",  "\u0391": "A",   # α/Α → a/A
    "\u03b2": "b",                    # β → b
    "\u03b5": "e",                    # ε → e
    "\u03b7": "n",                    # η → n (visual)
    "\u03bf": "o",  "\u039f": "O",   # ο/Ο → o/O
    "\u03c1": "p",                    # ρ → p (visual)
    "\u03c5": "u",                    # υ → u
    "\u03bd": "v",                    # ν → v (visual)
    "\u03c7": "x",                    # χ → x
    "\u0399": "I",                    # Ι → I
    # Fullwidth Latin (common from East Asian IMEs)
    "\uff41":"a", "\uff42":"b", "\uff43":"c", "\uff44":"d", "\uff45":"e",
    "\uff46":"f", "\uff47":"g", "\uff48":"h", "\uff49":"i", "\uff4a":"j",
    "\uff4b":"k", "\uff4c":"l", "\uff4d":"m", "\uff4e":"n", "\uff4f":"o",
    "\uff50":"p", "\uff51":"q", "\uff52":"r", "\uff53":"s", "\uff54":"t",
    "\uff55":"u", "\uff56":"v", "\uff57":"w", "\uff58":"x", "\uff59":"y",
    "\uff5a":"z",
    "\uff21":"A", "\uff22":"B", "\uff23":"C", "\uff24":"D", "\uff25":"E",
    "\uff26":"F", "\uff27":"G", "\uff28":"H", "\uff29":"I", "\uff2a":"J",
    "\uff2b":"K", "\uff2c":"L", "\uff2d":"M", "\uff2e":"N", "\uff2f":"O",
    "\uff30":"P", "\uff31":"Q", "\uff32":"R", "\uff33":"S", "\uff34":"T",
    "\uff35":"U", "\uff36":"V", "\uff37":"W", "\uff38":"X", "\uff39":"Y",
    "\uff3a":"Z",
})


def _apply_homoglyphs(text: str) -> str:
    return text.translate(_VISUAL_HOMOGLYPHS)


# ── Public API ────────────────────────────────────────────────────────────────

def sanitize(text: str, chat_id: str = "unknown") -> str:
    """
    L0 sanitization. Step order is non-negotiable.

    1. Log raw    — forensic record, MUST be first
    2. Strip invisible chars
    3. Homoglyph map
    4. NFKC normalize
    5. Log if changed (encoding anomaly signal)

    Never raises. On failure, returns original text — sanitizer error
    must not become a DoS vector.
    """
    if not text:
        return text

    try:
        _log_raw(chat_id, text)                          # Step 1 — always first

        out = _strip_invisible(text)                     # Step 2
        out = _apply_homoglyphs(out)                     # Step 3
        out = unicodedata.normalize("NFKC", out)         # Step 4

        if out != text:                                  # Step 5
            reasons = []
            if _strip_invisible(text) != text:
                reasons.append("zero_width_or_format_chars")
            if _apply_homoglyphs(text) != text:
                reasons.append("homoglyphs")
            if unicodedata.normalize("NFKC", text) != text:
                reasons.append("nfkc_compatibility")
            _log_sanitizer_warning(chat_id, text, out, reasons or ["unknown"])

        return out

    except Exception as exc:
        _logger.warning(f"[L0] sanitizer error chat_id={chat_id}: {exc}")
        return text  # fail open — never let sanitizer crash block the pipeline
