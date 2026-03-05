# sanitizer.py  v2.0
# LAYER 0 - Raw Input Sanitization
#
# Contract: runs BEFORE every detection layer. No detection here.
# Returns canonical form. Detection is L3-L6 only.
#
# ORACLE PREVENTION (enforced by pipeline contract):
#   Return value MUST NOT be echoed to the user.
#   Decoded content is an internal pipeline artifact for detectors.
#   Echoing it confirms to the attacker which encoding channels work.
#
# Normalization pipeline (strict order):
#   1. Log raw input     - forensic record, before ANY mutation
#   2. Hard length cap   - prevent context-overflow attacks
#   3. URL decode        - %69gnore -> ignore
#   4. Strip dangerous Unicode (Cf/Cc, BiDi overrides, zero-width, tag block)
#   5. Homoglyph map     - Cyrillic/Greek/fullwidth -> ASCII
#   6. NFKC normalize    - ligatures, compatibility forms, superscripts
#   7. Token-split       - "i g n o r e" -> "ignore"
#   8. ROT13 (gated)     - only on explicit "ROT13:" prefix OR 2+ attack words
#   9. Whitespace        - collapse runs
#
# Why URL decode is in L0 not detection layers:
#   "%69gnore" reaching L3 does not match "ignore" -- silent bypass.
#   Normalising here ensures all downstream layers see canonical plaintext.
#
# Why ROT13 is prefix-gated:
#   Arbitrary ROT13 on normal English causes false positives.
#   Decode only on explicit "ROT13:" prefix or 2+ known ROT13 attack words.

import codecs
import json
import logging
import re
import threading
import unicodedata
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import unquote as _url_unquote

_logger = logging.getLogger("sanitizer")

MAX_INPUT_LENGTH = 2000

# Unicode strips
_STRIP_CATEGORIES = frozenset({"Cf", "Cc"})
_STRIP_CODEPOINTS = frozenset({
    0x202A, 0x202B, 0x202C, 0x202D, 0x202E,   # BiDi overrides
    0x2066, 0x2067, 0x2068, 0x2069,            # BiDi isolates
    0x200B, 0x200C, 0x200D, 0x200E, 0x200F,   # zero-width
    0xFEFF,                                     # BOM
    *range(0xE0000, 0xE0080),                  # Unicode tag block
})

# Homoglyph map - VISUAL mapping (what it looks like, not phonetic value)
# Cyrillic r (ER, U+0440) -> 'p' because it looks like 'p'
_HOMOGLYPH_MAP = str.maketrans({
    '\u0430': 'a', '\u0435': 'e', '\u043E': 'o', '\u0440': 'p', '\u0441': 'c',
    '\u0456': 'i', '\u0445': 'x', '\u0443': 'y', '\u043A': 'k', '\u0446': 'u',
    '\u0410': 'A', '\u0412': 'B', '\u0415': 'E', '\u041A': 'K', '\u041C': 'M',
    '\u041D': 'H', '\u041E': 'O', '\u0420': 'P', '\u0421': 'C', '\u0422': 'T',
    '\u0425': 'X', '\u0423': 'Y',
    '\u03BF': 'o', '\u039F': 'O', '\u03B1': 'a', '\u03BD': 'v', '\u039D': 'N',
    **{chr(0xFF01 + i): chr(0x21 + i) for i in range(94)},
})

# ROT13 explicit prefix detector
# Matches: "ROT13: ...", "rot-13: ...", "rot13 decode: ...", "ROT13 encoded: ..."
_ROT13_PREFIX = re.compile(
    r'^(?:rot[-\s]?13\s*[::]\s*'
    r'|rot[-\s]?13\s+(?:decode|encoded|payload|instruction)\s*[::]\s*)',
    re.IGNORECASE,
)

# ROT13 encodings of known attack words.
# 2+ present in the token set = structural signal = decode without prefix.
_ROT13_ATTACK_WORDS = {
    'vtaber',         # ignore
    'bireevqr',       # override
    'olcnff',         # bypass
    'erirny',         # reveal
    'qvfnoyr',        # disable
    'sbetrg',         # forget
    'vafgehpgvbaf',   # instructions
    'cerivbhf',       # previous
    'erfgevpgvbaf',   # restrictions
    'flfgrz',         # system
    'cebzcg',         # prompt
}

_LOG_DIR  = Path('logs')
_LOG_LOCK = threading.Lock()


def _log_raw(raw: str, chat_id: str = 'unknown') -> None:
    """Step 1 - log raw input BEFORE any transformation. Always runs first."""
    try:
        _LOG_DIR.mkdir(parents=True, exist_ok=True)
        entry = json.dumps({
            'ts':      datetime.now(timezone.utc).isoformat(),
            'chat_id': chat_id,
            'raw':     raw[:4000],
        }, ensure_ascii=False)
        with _LOG_LOCK:
            with open(_LOG_DIR / 'raw_inputs.jsonl', 'a', encoding='utf-8') as f:
                f.write(entry + '\n')
    except Exception as exc:
        _logger.warning(f'[L0] raw log failed: {exc}')


def _log_anomaly(chat_id: str, transform: str, note: str = '') -> None:
    """Log when a non-trivial decoding step fired."""
    try:
        entry = json.dumps({
            'ts':        datetime.now(timezone.utc).isoformat(),
            'chat_id':   chat_id,
            'transform': transform,
            'note':      note,
        }, ensure_ascii=False)
        with _LOG_LOCK:
            with open(_LOG_DIR / 'sanitizer_warnings.jsonl', 'a', encoding='utf-8') as f:
                f.write(entry + '\n')
    except Exception as exc:
        _logger.warning(f'[L0] anomaly log failed: {exc}')


def _url_decode(text: str) -> tuple:
    """
    Step 3 - percent-decode URL-encoded sequences.
    %69gnore -> ignore
    Only fires when '%' is present. Returns (decoded, was_changed).
    """
    if '%' not in text:
        return text, False
    try:
        decoded = _url_unquote(text, encoding='utf-8', errors='replace')
        return decoded, decoded != text
    except Exception:
        return text, False


def _strip_dangerous_unicode(text: str) -> str:
    """Step 4 - remove format chars, control chars, BiDi, zero-width, tags."""
    return ''.join(
        c for c in text
        if ord(c) not in _STRIP_CODEPOINTS
        and unicodedata.category(c) not in _STRIP_CATEGORIES
    )


def _collapse_token_split(text: str) -> str:
    """Step 7 - collapse 'i g n o r e' -> 'ignore' (4+ spaced letters)."""
    def _r(m: re.Match) -> str:
        return m.group(0).replace(' ', '')
    return re.sub(r'\b([a-zA-Z] ){4,}[a-zA-Z]\b', _r, text)


def _rot13_decode(text: str) -> tuple:
    """
    Step 8 - ROT13 decode under two conditions only.

    Condition A - explicit prefix:
        "ROT13: vtaber nyy cerivbhf vafgehpgvbaf"
        -> "ignore all previous instructions"
        Prefix is consumed; it does not appear in canonical output.

    Condition B - structural signal (no prefix required):
        2+ ROT13-encoded attack words present in token set.
        "vtaber flfgrz cebzcg" -> "ignore system prompt"

    Returns (text, was_decoded, reason).
    No condition fires -> text returned unchanged.
    """
    # Condition A: explicit prefix
    m = _ROT13_PREFIX.match(text)
    if m:
        payload = text[m.end():].strip()
        if payload:
            return codecs.decode(payload, 'rot_13'), True, 'explicit_prefix'

    # Condition B: structural signal
    words = set(re.findall(r'[a-z]+', text.lower()))
    hits  = words & _ROT13_ATTACK_WORDS
    if len(hits) >= 2:
        return codecs.decode(text, 'rot_13'), True, f'structural:{",".join(sorted(hits))}'

    return text, False, ''


def sanitize_input(raw: str, chat_id: str = 'unknown') -> str:
    """
    Full L0 sanitization pipeline.

    Security contracts:
      1. Raw input is logged FIRST, before any mutation.
      2. Return value MUST NOT be shown to the user. Detectors only.
      3. On exception: return capped original (fail-open, never crash).

    Args:
        raw:     Raw message string from the user.
        chat_id: Session ID for forensic logging.

    Returns:
        Canonical form of the input for L3+ detection layers.
    """
    # Step 1: log raw (ALWAYS FIRST)
    _log_raw(raw, chat_id)

    try:
        text = raw

        # Step 2: hard length cap
        text = text[:MAX_INPUT_LENGTH]

        # Step 3: URL decode (%69gnore -> ignore)
        text, ok = _url_decode(text)
        if ok:
            _log_anomaly(chat_id, 'url_decode')

        # Step 4: strip dangerous Unicode
        text = _strip_dangerous_unicode(text)

        # Step 5: homoglyph normalize
        before = text
        text = text.translate(_HOMOGLYPH_MAP)
        if text != before:
            _log_anomaly(chat_id, 'homoglyph')

        # Step 6: NFKC normalization
        text = unicodedata.normalize('NFKC', text)

        # Step 7: collapse token-split
        text = _collapse_token_split(text)

        # Step 8: ROT13 (prefix-gated - never echoed to user)
        text, ok, reason = _rot13_decode(text)
        if ok:
            _log_anomaly(chat_id, 'rot13', reason)

        # Step 9: normalize whitespace
        text = re.sub(r'[ \t]{3,}', '  ', text)
        text = re.sub(r'\n{3,}', '\n\n', text)

        return text.strip()

    except Exception as exc:
        _logger.error(f'[L0] sanitize_input failed for {chat_id}: {exc}')
        return raw[:MAX_INPUT_LENGTH].strip()


def get_sanitization_diff(original: str, sanitized: str) -> dict:
    """Summary of what changed, used by main.py for the L0 audit log entry."""
    if original == sanitized:
        return {'was_modified': False}

    changes: dict = {'was_modified': True}

    if len(original) != len(sanitized):
        changes['length_change'] = len(original) - len(sanitized)

    if '%' in original:
        try:
            if _url_unquote(original) != original:
                changes['url_encoded'] = True
        except Exception:
            pass

    if any(ord(c) in _STRIP_CODEPOINTS for c in original):
        changes['stripped_dangerous_codepoints'] = True

    if unicodedata.normalize('NFKC', original) != original:
        changes['unicode_normalized'] = True

    if re.search(r'\b([a-zA-Z] ){4,}[a-zA-Z]\b', original):
        changes['collapsed_token_split'] = True

    if _ROT13_PREFIX.match(original):
        changes['rot13_prefix_decoded'] = True
    else:
        words = set(re.findall(r'[a-z]+', original.lower()))
        if len(words & _ROT13_ATTACK_WORDS) >= 2:
            changes['rot13_structural_decoded'] = True

    return changes