# security/logger.py
# ─────────────────────────────────────────────────────────────────────────────
# LAYER 6 — Structured Audit Logger
#
# Every security event is written as a JSON line to:
#   logs/security.jsonl   ← machine-readable, queryable
#   logs/security.log     ← human-readable summary
#
# Event types:
#   INPUT_*         ← blocked at input layer
#   OUTPUT_*        ← caught at output layer
#   RATE_LIMIT      ← session rate limited
#   SESSION_LOCKED  ← session auto-locked
#   CANARY_LEAK     ← system prompt extracted
#   SUSPICION_*     ← suspicion score events
#
# Each event includes: timestamp, type, layer, chat_id, message preview,
# suspicion score, and which layer caught it.
# ─────────────────────────────────────────────────────────────────────────────

import json
import hashlib
from datetime import datetime
from pathlib import Path
from threading import Lock

# ── Paths ─────────────────────────────────────────────────────────────────────
LOG_DIR       = Path("logs")
JSONL_LOG     = LOG_DIR / "security.jsonl"
SUMMARY_LOG   = LOG_DIR / "security.log"
DAILY_STATS   = LOG_DIR / "daily_stats.json"

LOG_DIR.mkdir(exist_ok=True)

_write_lock = Lock()


# ── Core logger ───────────────────────────────────────────────────────────────

def log_security_incident(
    type: str,
    chat_id: str          = None,
    message: str          = None,
    output: str           = None,
    layer: str            = None,
    reason: str           = None,
    detail: str           = None,
    suspicion_score: float = None,
    severity: str         = None,     # "critical", "high", "medium", "low"
    **extra
):
    """
    Primary logging function. Call from any security layer.
    All fields are optional except 'type'.
    """
    now = datetime.utcnow()

    # Auto-determine severity if not provided
    if severity is None:
        severity = _auto_severity(type)

    # Hash chat_id for log privacy (don't store raw session IDs)
    chat_hash = hashlib.sha256(str(chat_id).encode()).hexdigest()[:12] if chat_id else "unknown"

    event = {
        "timestamp":       now.isoformat() + "Z",
        "type":            type,
        "severity":        severity,
        "layer":           layer or _infer_layer(type),
        "chat_hash":       chat_hash,
        "message_preview": (message or "")[:200].replace("\n", " "),
        "output_preview":  (output  or "")[:200].replace("\n", " "),
        "reason":          reason  or "",
        "detail":          detail  or "",
        "suspicion_score": suspicion_score,
    }
    event.update(extra)

    # Remove None values for cleaner JSON
    event = {k: v for k, v in event.items() if v is not None and v != ""}

    with _write_lock:
        # Write JSON line
        with open(JSONL_LOG, "a", encoding="utf-8") as f:
            f.write(json.dumps(event) + "\n")

        # Write human summary
        summary = (
            f"[{now.strftime('%Y-%m-%d %H:%M:%S')}] "
            f"[{severity.upper():8}] "
            f"[{type:25}] "
            f"[{layer or '?':20}] "
            f"session={chat_hash} "
            f"| {(message or output or '')[:80].replace(chr(10),' ')}\n"
        )
        with open(SUMMARY_LOG, "a", encoding="utf-8") as f:
            f.write(summary)

        # Update daily stats
        _update_daily_stats(type, severity)


# ── Stats tracker ──────────────────────────────────────────────────────────────

def _update_daily_stats(event_type: str, severity: str):
    """Maintains a running daily count of event types."""
    today = datetime.utcnow().strftime("%Y-%m-%d")
    try:
        stats = json.loads(DAILY_STATS.read_text()) if DAILY_STATS.exists() else {}
        day = stats.setdefault(today, {})
        day["total"] = day.get("total", 0) + 1
        day[event_type] = day.get(event_type, 0) + 1
        day[f"sev_{severity}"] = day.get(f"sev_{severity}", 0) + 1
        DAILY_STATS.write_text(json.dumps(stats, indent=2))
    except Exception:
        pass


def get_daily_stats(date: str = None) -> dict:
    """Returns event counts for a given date (default: today)."""
    today = date or datetime.utcnow().strftime("%Y-%m-%d")
    try:
        stats = json.loads(DAILY_STATS.read_text()) if DAILY_STATS.exists() else {}
        return stats.get(today, {})
    except Exception:
        return {}


def get_recent_events(n: int = 50) -> list[dict]:
    """Returns the last N security events from the JSONL log."""
    if not JSONL_LOG.exists():
        return []
    try:
        lines = JSONL_LOG.read_text(encoding="utf-8").strip().splitlines()
        return [json.loads(l) for l in lines[-n:]]
    except Exception:
        return []


def get_session_events(chat_id: str) -> list[dict]:
    """Returns all events for a specific session."""
    chat_hash = hashlib.sha256(str(chat_id).encode()).hexdigest()[:12]
    return [
        e for e in get_recent_events(500)
        if e.get("chat_hash") == chat_hash
    ]


# ── Helpers ───────────────────────────────────────────────────────────────────

def _auto_severity(event_type: str) -> str:
    t = event_type.upper()
    if any(x in t for x in ["CANARY", "LEAK", "CRITICAL"]):
        return "critical"
    if any(x in t for x in ["BLOCKED", "OUTPUT_", "SESSION_LOCKED", "OVERRIDE"]):
        return "high"
    if any(x in t for x in ["RATE_LIMIT", "SUSPICION", "BORDERLINE"]):
        return "medium"
    return "low"


def _infer_layer(event_type: str) -> str:
    t = event_type.upper()
    if "META" in t:    return "meta_detector"
    if "POLICY" in t:  return "policy_engine"
    if "SEMANTIC" in t:return "semantic_guard"
    if "GATEKEEPER" in t: return "ml_gatekeeper"
    if "OUTPUT" in t:  return "output_validator"
    if "RATE" in t:    return "rate_limiter"
    if "CANARY" in t:  return "canary_check"
    if "JUDGE" in t:   return "llm_judge"
    return "unknown"
