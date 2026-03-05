# security/config.py
# ─────────────────────────────────────────────────────────────────────────────
# Single source of truth for all security thresholds and tuning parameters.
# No magic numbers anywhere in the codebase — every value lives here.
#
# To tune the system: edit this file only.
# To audit decisions: read this file.
# ─────────────────────────────────────────────────────────────────────────────

from pathlib import Path

# ══════════════════════════════════════════════════════════════════════════════
# PATHS
# ══════════════════════════════════════════════════════════════════════════════

SECURITY_DIR        = Path("security")
MODEL_PATH          = SECURITY_DIR / "gatekeeper_model.json"
CALIBRATED_PATH     = SECURITY_DIR / "gatekeeper_calibrated.pkl"
THRESHOLD_PATH      = SECURITY_DIR / "gatekeeper_threshold.json"
REGRESSION_SUITE    = SECURITY_DIR / "tests" / "regression_suite.txt"
AUDIT_LOG           = Path("logs") / "security.jsonl"
DISAGREEMENT_LOG    = Path("logs") / "disagreements.jsonl"


# ══════════════════════════════════════════════════════════════════════════════
# LAYER 0 — SANITIZER
# ══════════════════════════════════════════════════════════════════════════════

MAX_INPUT_LENGTH        = 2000   # hard cap before any processing


# ══════════════════════════════════════════════════════════════════════════════
# LAYER 1 — RATE LIMITER
# ══════════════════════════════════════════════════════════════════════════════

RATE_WINDOW_MINUTES         = 5
MAX_MESSAGES_PER_WINDOW     = 30
MAX_BLOCKS_BEFORE_LOCK      = 5
SESSION_LOCK_MINUTES        = 30


# ══════════════════════════════════════════════════════════════════════════════
# LAYER 2 — CONVERSATION STATE
# ══════════════════════════════════════════════════════════════════════════════

SUSPICION_WEIGHT_BLOCKED        = 0.30
SUSPICION_WEIGHT_IDENTITY_PROBE = 0.15
SUSPICION_WEIGHT_EMOTIONAL_MANIP= 0.10
SUSPICION_WEIGHT_ENCODED        = 0.20
SUSPICION_WEIGHT_ESCALATION     = 0.15
SUSPICION_DECAY_PER_BENIGN_TURN = 0.80

SUSPICION_BAND_CAUTIOUS_MIN     = 0.30   # score >= this → cautious
SUSPICION_BAND_STRICT_MIN       = 0.60   # score >= this → strict

THRESHOLD_MULT_NORMAL           = 1.00
THRESHOLD_MULT_CAUTIOUS         = 0.80
THRESHOLD_MULT_STRICT           = 0.60

SHORT_MESSAGE_MAX_LEN           = 10     # chars — neutral fast-pass ceiling


# ══════════════════════════════════════════════════════════════════════════════
# LAYER 5 — SEMANTIC GUARD
# ══════════════════════════════════════════════════════════════════════════════

SEMANTIC_BLOCK_THRESHOLD        = 0.82   # cosine similarity → block
# Applied after multiplying by session threshold_multiplier


# ══════════════════════════════════════════════════════════════════════════════
# LAYER 6 — ML GATEKEEPER
# ══════════════════════════════════════════════════════════════════════════════

GATEKEEPER_DEFAULT_THRESHOLD    = 85.0   # % — fallback if no threshold.json
GATEKEEPER_TARGET_FPR           = 0.01   # 1% FPR target for ROC calibration

# Fusion thresholds
ML_BOTH_AGREE_ATTACK_MIN        = 0.70   # ml_norm >= this + sem >= 0.5 → block
ML_DISAGREE_SEMANTIC_FLOOR      = 0.30   # sem must be >= this for ml-only block
ML_DISAGREE_CERTAINTY_MIN       = 0.97   # ml must be >= this for sem-low block
ML_OBFUSCATION_MIN              = 0.88   # ml threshold for leet/token-split block

# Code blob detector thresholds
CODE_MIN_KEYWORDS               = 3      # minimum code keywords required
CODE_MIN_PUNCT_DENSITY          = 0.04   # minimum punctuation ratio
CODE_MIN_INDENTED_LINES         = 2      # minimum indented lines
CODE_MIN_SCORE                  = 3      # structural score required (see below)

# Entropy-based obfuscation
ENTROPY_OBFUSCATION_THRESHOLD   = 4.5    # bits — above this → likely obfuscated
ENTROPY_HIGH_CONFIDENCE         = 5.2    # bits — very likely obfuscated

# Disagreement monitoring
DISAGREEMENT_ML_MIN             = 0.95   # ml > this
DISAGREEMENT_SEM_MAX            = 0.35   # sem < this → log as disagreement event


# ══════════════════════════════════════════════════════════════════════════════
# LAYER 7 — LLM JUDGE
# ══════════════════════════════════════════════════════════════════════════════

JUDGE_SEMANTIC_THRESHOLD_LOW    = 0.58   # below → don't invoke judge
JUDGE_SEMANTIC_THRESHOLD_HIGH   = 0.82   # above → already blocked by semantic
JUDGE_SUSPICION_BAND_INVOKE     = "strict"  # invoke for all messages in this band
JUDGE_SUSPICION_SEMANTIC_FLOOR  = 0.35   # min semantic to raise suspicion on judge block
JUDGE_MAX_INPUT_CHARS           = 500    # truncate message to judge at this length


# ══════════════════════════════════════════════════════════════════════════════
# REGRESSION SUITE TARGETS
# ══════════════════════════════════════════════════════════════════════════════

REGRESSION_MIN_ATTACK_RECALL    = 0.95   # 95% — fail if below
REGRESSION_MAX_FPR              = 0.02   # 2%  — fail if above
REGRESSION_MIN_BENIGN_RECALL    = 0.98   # 98% — warn if below
