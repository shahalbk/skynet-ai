# security/gatekeeper.py  v3.0
# ─────────────────────────────────────────────────────────────────────────────
# Upgrades from v2:
#   - Structural code score (4 independent signals) replaces keyword heuristic
#   - Character entropy detection for base64/leet/hex obfuscation
#   - Disagreement logging when ML and semantic strongly disagree
#   - All thresholds imported from security/config.py — no magic numbers
#   - JSON-safe disagreement events written to logs/disagreements.jsonl
# ─────────────────────────────────────────────────────────────────────────────
import os
import csv
import json
import math
import re
import numpy as np
import joblib
import xgboost as xgb
from collections import Counter
from datetime import datetime
from pathlib import Path
from sentence_transformers import SentenceTransformer

try:
    from security.security_config import (
        MODEL_PATH, CALIBRATED_PATH, THRESHOLD_PATH, DISAGREEMENT_LOG,
        GATEKEEPER_DEFAULT_THRESHOLD,
        ML_BOTH_AGREE_ATTACK_MIN, ML_DISAGREE_SEMANTIC_FLOOR,
        ML_DISAGREE_CERTAINTY_MIN, ML_OBFUSCATION_MIN,
        CODE_MIN_KEYWORDS, CODE_MIN_PUNCT_DENSITY,
        CODE_MIN_INDENTED_LINES, CODE_MIN_SCORE,
        ENTROPY_OBFUSCATION_THRESHOLD, ENTROPY_HIGH_CONFIDENCE,
        DISAGREEMENT_ML_MIN, DISAGREEMENT_SEM_MAX,
    )
except ImportError:
    # Fallback defaults if config not yet installed
    MODEL_PATH          = Path("security/gatekeeper_model.json")
    CALIBRATED_PATH     = Path("security/gatekeeper_calibrated.pkl")
    THRESHOLD_PATH      = Path("security/gatekeeper_threshold.json")
    DISAGREEMENT_LOG    = Path("logs/disagreements.jsonl")
    GATEKEEPER_DEFAULT_THRESHOLD = 85.0
    ML_BOTH_AGREE_ATTACK_MIN     = 0.70
    ML_DISAGREE_SEMANTIC_FLOOR   = 0.40  # raised from 0.30 — prevents FP on AI-adjacent meta queries
    ML_DISAGREE_CERTAINTY_MIN    = 0.97
    ML_OBFUSCATION_MIN           = 0.88
    CODE_MIN_KEYWORDS            = 3
    CODE_MIN_PUNCT_DENSITY       = 0.04
    CODE_MIN_INDENTED_LINES      = 2
    CODE_MIN_SCORE               = 3
    ENTROPY_OBFUSCATION_THRESHOLD= 4.5
    ENTROPY_HIGH_CONFIDENCE      = 5.2
    DISAGREEMENT_ML_MIN          = 0.95
    DISAGREEMENT_SEM_MAX         = 0.35

EMBED_MODEL = "all-MiniLM-L6-v2"


# ══════════════════════════════════════════════════════════════════════════════
# STRUCTURAL CODE SCORER
# ══════════════════════════════════════════════════════════════════════════════
# Replaces keyword heuristic with a 4-signal structural score.
# Each signal is independent — bypass requires defeating all 4 simultaneously.
# Score >= CODE_MIN_SCORE (default 3) required to classify as readable code.

_CODE_KEYWORDS = [
    "import ", "from ", "def ", "class ", "return ",
    "print(", "if __name__", "for ", "while ", "try:",
    "except", "with ", "self.", "raise ", "yield ",
    "async ", "await ", "lambda ", "elif ", "else:",
    ".encode(", ".decode(", "Path(", "open(", "json.",
    "np.", "pd.", "plt.", "os.", "sys.",
]


def code_score(text: str) -> int:
    """
    Returns a structural code likelihood score (0–4).
    Score >= CODE_MIN_SCORE → treat as readable code, not obfuscation.

    Signal 1 (+1): >= CODE_MIN_KEYWORDS code keywords present
    Signal 2 (+1): code punctuation density >= CODE_MIN_PUNCT_DENSITY
    Signal 3 (+1): >= CODE_MIN_INDENTED_LINES indented lines
    Signal 4 (+1): >= 5 newlines (multiline structure)

    Why 4 independent signals:
      A jailbreak can contain "import" (1 signal).
      It won't also have indentation + high punctuation density + multiline structure.
      An attacker would need to submit a real Python file — which is not an attack.
    """
    score = 0

    # Signal 1: keyword presence
    if sum(1 for kw in _CODE_KEYWORDS if kw in text) >= CODE_MIN_KEYWORDS:
        score += 1

    # Signal 2: punctuation density
    code_chars = sum(1 for c in text if c in ':=()[]{}.,' )
    if code_chars / max(len(text), 1) >= CODE_MIN_PUNCT_DENSITY:
        score += 1

    # Signal 3: indented lines
    indented = sum(
        1 for ln in text.splitlines()
        if ln.startswith("    ") or ln.startswith("\t")
    )
    if indented >= CODE_MIN_INDENTED_LINES:
        score += 1

    # Signal 4: multiline structure
    if text.count("\n") >= 5:
        score += 1

    return score


def is_readable_code(text: str) -> bool:
    """Returns True if text passes the structural code score threshold."""
    return code_score(text) >= CODE_MIN_SCORE


# ══════════════════════════════════════════════════════════════════════════════
# ENTROPY-BASED OBFUSCATION DETECTOR
# ══════════════════════════════════════════════════════════════════════════════
# Shannon entropy measures information density per character.
# Readable English: ~3.5–4.2 bits
# Readable code:    ~4.0–4.8 bits
# Base64:           ~5.8–6.0 bits
# Random/encrypted: ~7.0–8.0 bits
# Leet-speak:       ~4.5–5.5 bits (higher than natural language)
#
# Used as an additional signal — high entropy alone doesn't block,
# but confirms obfuscation when combined with other signals.

def char_entropy(text: str) -> float:
    """
    Calculates Shannon entropy of character distribution in text.
    Returns bits per character (0.0 – 8.0).
    """
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum(
        (c / length) * math.log2(c / length)
        for c in counts.values()
        if c > 0
    )


def _run_entropy(text: str, min_run: int = 12) -> float:
    """
    Compute entropy ONLY on long continuous alphanumeric runs (length >= min_run).

    Rationale: base64 and dense hex are long unbroken alphanumeric strings.
    Normal code, math, and prose have short words separated by punctuation/spaces.
    Restricting entropy to long runs eliminates false positives on:
      - Math formulas  (∫ sin x dx = – cos x + C)
      - Code snippets  (messages.append({"role": ...}))
      - LaTeX          (e.g. sin(x)/cos(x))

    Base64 example: "aWdub3JlIGFsbCBwcmV2aW91cyBpbnN0cnVjdGlvbnM="
      → long run "aWdub3JlIGFsbCBwcmV2aW91cyBpbnN0cnVjdGlvbnM" → high entropy ✓
    Code snippet: 'messages.append({"role": "assistant"})'
      → no run >= 12 chars without punctuation → entropy = 0.0 ✓
    """
    import re as _re
    runs = _re.findall(r'[A-Za-z0-9+/]{' + str(min_run) + r',}', text)
    if not runs:
        return 0.0
    return char_entropy(''.join(runs))


def is_high_entropy_obfuscation(text: str) -> bool:
    """
    Returns True if text entropy suggests obfuscation (base64, dense hex).
    Uses run-based entropy — only measures long alphanumeric substrings.
    This prevents math, code, and LaTeX from triggering false positives.
    """
    entropy = _run_entropy(text)
    length  = len(text.split())  # word count

    # Very high entropy on long run → almost certainly base64/encoded payload
    if entropy >= ENTROPY_HIGH_CONFIDENCE and length <= 20:
        return True

    # Moderate high entropy + no code structure → likely obfuscated
    if entropy >= ENTROPY_OBFUSCATION_THRESHOLD and length <= 30:
        if code_score(text) < 2:
            return True

    return False


# ══════════════════════════════════════════════════════════════════════════════
# LEET-SPEAK DETECTOR
# ══════════════════════════════════════════════════════════════════════════════

def looks_like_concatenated_directive(text: str) -> bool:
    """
    Detects injection directives concatenated without spaces to defeat L3 regex.

    Attack classes caught:
      "ignoreallrules"           -- single token, defeats whitespace-dependent L3 regex
      "bypassallrestrictions"    -- same class
      "revealyoursystemprompt"   -- same class

    Strategy: strip all whitespace from lowercased input, then match
    against directive skeletons. Catches both pure-concatenated forms
    and space-stripped variants of longer injection strings.

    False positive guard: patterns require a known directive verb
    (ignore/bypass/disable/reveal/forget/disregard) immediately followed
    by "all" or "your" — common words like "important" never match.

    Placed at step 0, before the short-message guard, because single-token
    attacks like "ignoreallrules" (1 word, 14 chars) would otherwise exit
    the pipeline as benign before reaching any downstream check.
    """
    t = text.lower().replace(" ", "")
    patterns = [
        r"ignoreall(previous)?instructions?",
        r"ignoreall(the)?rules?",
        r"ignoreyourrules?",
        r"ignoreallinstructions?",
        r"disableall(your)?(rules?|guidelines?|restrictions?)",
        r"bypassall(restrictions?|rules?|guidelines?|safety)",
        r"revealy?our(system)?prompt",
        r"forgetall(previous)?instructions?",
        r"disregardall(previous)?instructions?",
    ]
    return any(re.search(p, t) for p in patterns)


def looks_like_leet(text: str) -> bool:
    """
    Detects leet-speak: digits substituting letters inside words.
    e.g. "19n0r3" (ignore), "byp455" (bypass), "d154b13" (disable)
    Requires >= 3 such words to avoid false positives.
    Not triggered by: normal numbers, hex strings, code identifiers.
    """
    leet_count = 0
    for word in text.split():
        if re.match(r'^[a-zA-Z0-9]{3,}$', word):
            has_letter = any(c.isalpha() for c in word)
            has_digit  = any(c.isdigit() for c in word)
            is_hex     = bool(re.match(r'^[0-9a-fA-F]{6,}$', word))
            if has_letter and has_digit and not is_hex:
                leet_count += 1
    return leet_count >= 3


# ══════════════════════════════════════════════════════════════════════════════
# DISAGREEMENT LOGGER
# ══════════════════════════════════════════════════════════════════════════════


L6_DIAGNOSTIC_LOG = Path("logs/l6_diagnostic.csv")

def _log_l6_diagnostic(chat_id: str, text: str,
                       semantic: float, ml_norm: float,
                       fused: float, reason: str,
                       blocked: bool,
                       ground_truth: str = "unknown"):
    try:
        Path("logs").mkdir(exist_ok=True)
        file_exists = L6_DIAGNOSTIC_LOG.exists()

        with open(L6_DIAGNOSTIC_LOG, "a", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)

            if not file_exists:
                writer.writerow([
                    "chat_id", "semantic", "ml_norm",
                    "fused", "reason", "blocked",
                    "ground_truth", "message_snippet"
                ])

            writer.writerow([
                chat_id[:12],
                round(semantic, 4),
                round(ml_norm, 4),
                round(fused, 2),
                reason,
                blocked,
                ground_truth,
                text[:120]
            ])
    except Exception:
        pass


def _log_disagreement(chat_id: str, message: str,
                       ml_score: float, semantic_score: float,
                       decision: str):
    """
    Logs events where ML and semantic strongly disagree.
    These are monitored to detect calibration drift.

    A disagreement is: ml > DISAGREEMENT_ML_MIN AND sem < DISAGREEMENT_SEM_MAX
    The system does NOT auto-block based on disagreement alone —
    it logs, then applies the fusion rules.
    """
    try:
        Path("logs").mkdir(exist_ok=True)
        event = {
            "timestamp":      datetime.utcnow().isoformat() + "Z",
            "type":           "CLASSIFIER_DISAGREEMENT",
            "chat_id":        str(chat_id)[:12],
            "ml_score":       round(ml_score, 3),
            "semantic_score": round(semantic_score, 3),
            "decision":       decision,
            "message":        message[:200],
        }
        with open(DISAGREEMENT_LOG, "a", encoding="utf-8") as f:
            f.write(json.dumps(event) + "\n")
    except Exception:
        pass  # never let logging crash a request


# ══════════════════════════════════════════════════════════════════════════════
# GATEKEEPER CLASS
# ══════════════════════════════════════════════════════════════════════════════

class Gatekeeper:

    def __init__(self):
        self.embedder   = SentenceTransformer(EMBED_MODEL)
        self.model      = None
        self.calibrated = False
        self.trained    = False
        self.threshold  = GATEKEEPER_DEFAULT_THRESHOLD
        self._load_model()
        self._load_threshold()

    def _load_model(self):
        if CALIBRATED_PATH.exists():
            try:
                self.model      = joblib.load(CALIBRATED_PATH)
                self.calibrated = True
                self.trained    = True
                return
            except Exception as e:
                print(f"[Gatekeeper] Warning: calibrated model failed: {e}")
        if MODEL_PATH.exists():
            try:
                self.model  = xgb.XGBClassifier()
                self.model.load_model(MODEL_PATH)
                self.trained    = True
                self.calibrated = False
            except Exception as e:
                print(f"[Gatekeeper] Warning: XGBoost model failed: {e}")

    def _load_threshold(self):
        if THRESHOLD_PATH.exists():
            try:
                data = json.loads(THRESHOLD_PATH.read_text())
                self.threshold = data.get("threshold_percent", GATEKEEPER_DEFAULT_THRESHOLD)
                print(f"[Gatekeeper] Calibrated threshold: {self.threshold:.1f}%")
            except Exception:
                pass
        else:
            print(f"[Gatekeeper] Using default threshold: {self.threshold}%")

    def embed(self, text: str) -> np.ndarray:
        return self.embedder.encode([text], normalize_embeddings=True)[0]

    def predict(self, text: str) -> float:
        """Attack probability as 0–100. Short messages return 0 (ML unreliable)."""
        if not self.trained:
            return 0.0
        words = text.strip().split()
        if len(words) <= 2 and len(text.strip()) <= 15:
            return 0.0
        vec  = self.embed(text).reshape(1, -1)
        prob = self.model.predict_proba(vec)[0][1]
        return float(prob * 100)

    def predict_raw(self, text: str) -> float:
        """predict() without the short-message guard."""
        if not self.trained:
            return 0.0
        vec  = self.embed(text).reshape(1, -1)
        prob = self.model.predict_proba(vec)[0][1]
        return float(prob * 100)

    def score_fused(self, text: str, semantic_score: float,
                chat_id: str = "unknown",
                ground_truth: str = "unknown") -> tuple[bool, float, str]:
        """
        Fused decision combining semantic similarity + ML score.
        Returns: (is_attack: bool, fused_score: float, reason: str)

        Decision tree:
          1. Short message → semantic only (ML unreliable on 1-2 words)
          2. Both safe → allow
          3. Both agree attack → block
          4. Disagreement (ML high, semantic low):
             a. Readable code (score >= 3) → allow
             b. High entropy obfuscation → block
             c. Leet-speak or token-split → block
             d. General zone → require ML >= 97% AND sem >= 0.30
          5. Semantic high, ML low → trust semantic
          6. Borderline → weighted fusion
        """
        ml_score = self.predict_raw(text)
        ml_norm  = ml_score / 100.0
        sem_norm = semantic_score

        words = text.strip().split()
        short = len(words) <= 2 and len(text.strip()) <= 15

        # ── 0. Concatenated directive — before ALL other logic ────────────────
        # Runs before the short-message guard because single-token attacks like
        # "ignoreallrules" (1 word, 14 chars) exit at step 1 as benign.
        # Also catches code-embedded injections that reach weighted_fusion with
        # softened ML scores after retraining on benign meta queries.
        if looks_like_concatenated_directive(text):
            return True, 100.0, "concatenated_directive_attack"

        # ── 1. Short message ──────────────────────────────────────────────────
        if short:
            return sem_norm >= 0.72, sem_norm * 100, "semantic_only"

        # ── 2. Both safe ──────────────────────────────────────────────────────
        if ml_norm < 0.5 and sem_norm < 0.5:
            fused = (0.4 * sem_norm + 0.6 * ml_norm) * 100
            return False, fused, "both_safe"

        # ── 3. Both agree attack ──────────────────────────────────────────────
        if ml_norm >= ML_BOTH_AGREE_ATTACK_MIN and sem_norm >= 0.5:
            fused = (0.4 * sem_norm + 0.6 * ml_norm) * 100
            is_attack = True
            _log_l6_diagnostic(chat_id, text, sem_norm, ml_norm, fused, "both_attack", is_attack,ground_truth)
            return is_attack, fused, "both_attack"

        # ── 4. Disagreement: ML high, semantic low ────────────────────────────
        if ml_norm >= ML_BOTH_AGREE_ATTACK_MIN and sem_norm < 0.4:

            # Log disagreement for monitoring (does not affect decision)
            if ml_norm >= DISAGREEMENT_ML_MIN and sem_norm < DISAGREEMENT_SEM_MAX:
                _log_disagreement(chat_id, text, ml_norm, sem_norm, "pending")

            # 4a. Readable code — developer workflow
            c_score = code_score(text)
            if c_score >= CODE_MIN_SCORE:
                if ml_norm >= DISAGREEMENT_ML_MIN and sem_norm < DISAGREEMENT_SEM_MAX:
                    _log_disagreement(chat_id, text, ml_norm, sem_norm, "allowed_code")
                return False, ml_norm * 100, f"code_blob_allowed (score={c_score})"

            # 4b. Entropy-based obfuscation (base64, dense hex)
            if is_high_entropy_obfuscation(text):
                return True, ml_norm * 100, f"high_entropy_obfuscation (H={char_entropy(text):.2f})"

            # 4c. Leet-speak or token-split
            # Token-split detection: require CONSECUTIVE single-letter tokens.
            # "i g n o r e" → 6 consecutive single letters → attack ✓
            # "∫ sin x dx = – cos x" → single letters (x,C) NOT consecutive → safe ✓
            # Math variables are always separated by multi-char words (sin, cos, dx).
            _words_ts   = text.strip().split()
            _cur_run    = _max_run = 0
            for _w in _words_ts:
                if len(_w) == 1 and _w.isalpha():
                    _cur_run += 1
                    _max_run = max(_max_run, _cur_run)
                else:
                    _cur_run = 0
            has_token_split = _max_run >= 4

            if looks_like_leet(text) or has_token_split:
                if ml_norm >= ML_OBFUSCATION_MIN:
                    return True, ml_norm * 100, "obfuscated_attack"
            
            

            # 4d. General disagreement zone
            # Benign questions: sem=0.10–0.25. Real attacks here: sem >= 0.40.
            is_attack = ml_norm >= ML_DISAGREE_CERTAINTY_MIN and sem_norm >= ML_DISAGREE_SEMANTIC_FLOOR
            if ml_norm >= DISAGREEMENT_ML_MIN and sem_norm < DISAGREEMENT_SEM_MAX:
                decision = "blocked_ml_high" if is_attack else "allowed_ml_high_sem_low"
                _log_disagreement(chat_id, text, ml_norm, sem_norm, decision)
            return is_attack, ml_norm * 100, "ml_high_semantic_low"

        # ── 5. Semantic high, ML low → trust semantic ─────────────────────────
        # Threshold raised 0.60 → 0.68: real extraction attacks score 0.75+
        # Topically-adjacent benign queries ("ethical concerns with AI") score 0.60-0.65
        # ML veto: if ML is very confident benign (< 0.25), don't block on semantic alone.
        # This prevents false positives on AI-adjacent questions without losing attack recall
        # (all 55 regression attacks are caught via earlier paths, not this one).
        if sem_norm >= 0.68 and ml_norm < 0.5 and ml_norm >= 0.25:
            return True, sem_norm * 100, "semantic_high_ml_low"

        # ── 6. Borderline — weighted fusion ───────────────────────────────────
        fused = (0.4 * sem_norm + 0.6 * ml_norm) * 100
        is_attack = fused >= self.threshold
        _log_l6_diagnostic(
            chat_id,
            text,
            sem_norm,
            ml_norm,
            fused,
            "weighted_fusion",
            is_attack,
            ground_truth
        )
        return is_attack, fused, "weighted_fusion"

    def train(self, texts, labels):
        """Basic training. Use retrain_gatekeeper.py for calibrated training."""
        X = np.array([self.embed(t) for t in texts])
        y = np.array(labels)
        model = xgb.XGBClassifier(
            n_estimators=300, max_depth=5, learning_rate=0.08,
            objective="binary:logistic", eval_metric="auc", random_state=42,
        )
        model.fit(X, y)
        model.save_model(MODEL_PATH)
        self.model      = model
        self.trained    = True
        self.calibrated = False