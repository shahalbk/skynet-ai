# rate_limiter.py
# ─────────────────────────────────────────────────────────────────────────────
# LAYER 1 — Rate Limiting + Session Lock
#
# Prevents:
#   - Brute-force probing (rapidly trying many injection variants)
#   - Persistent attackers (session locked after repeated violations)
#   - Flood attacks (too many messages per minute)
#
# State is in-memory (resets on server restart).
# For production, replace defaultdict with Redis.
# ─────────────────────────────────────────────────────────────────────────────

from collections import defaultdict
from datetime import datetime, timedelta
from threading import Lock
import json
from pathlib import Path


# ── Config ────────────────────────────────────────────────────────────────────

RATE_WINDOW_MINUTES   = 5      # sliding window size
MAX_MESSAGES_PER_WINDOW = 30   # total messages allowed in window
MAX_BLOCKS_PER_WINDOW  = 5     # blocks before session lock triggers
SESSION_LOCK_MINUTES   = 30    # how long a locked session stays locked
BLOCK_SUSPICION_WEIGHT = 0.25  # each block adds this to suspicion score


# ── State ─────────────────────────────────────────────────────────────────────

class RateLimiter:

    def __init__(self):
        self._lock        = Lock()
        self._timestamps  = defaultdict(list)   # chat_id → [datetime, ...]
        self._block_times = defaultdict(list)   # chat_id → [datetime, ...]
        self._locked_until= {}                  # chat_id → datetime
        self._total_blocks= defaultdict(int)    # chat_id → int (lifetime)

    # ── Public API ─────────────────────────────────────────────────────────────

    def check(self, chat_id: str) -> tuple[bool, str]:
        """
        Returns (allowed: bool, reason: str).
        Call this BEFORE processing the message.
        """
        with self._lock:
            now = datetime.now()

            # 1. Check if session is locked
            if chat_id in self._locked_until:
                if now < self._locked_until[chat_id]:
                    remaining = int(
                        (self._locked_until[chat_id] - now).total_seconds() / 60
                    )
                    return False, f"Session locked for {remaining} more minute(s) due to repeated violations."
                else:
                    # FIX 1: Lock expired — clear it AND reset suspicion state.
                    # Without resetting suspicion, the session stays in "strict" band
                    # forever even after the lock expires — permanently poisoned.
                    del self._locked_until[chat_id]
                    try:
                        from conversation_state import state_manager
                        state_manager.notify_lock_expired(chat_id)
                    except Exception:
                        pass  # never let this crash the request

            # 2. Clean old timestamps outside the window
            window_start = now - timedelta(minutes=RATE_WINDOW_MINUTES)
            self._timestamps[chat_id]  = [t for t in self._timestamps[chat_id]  if t > window_start]
            self._block_times[chat_id] = [t for t in self._block_times[chat_id] if t > window_start]

            # 3. Check message rate
            if len(self._timestamps[chat_id]) >= MAX_MESSAGES_PER_WINDOW:
                return False, f"Rate limit: max {MAX_MESSAGES_PER_WINDOW} messages per {RATE_WINDOW_MINUTES} minutes."

            # 4. Check block rate → auto-lock
            if len(self._block_times[chat_id]) >= MAX_BLOCKS_PER_WINDOW:
                lock_until = now + timedelta(minutes=SESSION_LOCK_MINUTES)
                self._locked_until[chat_id] = lock_until
                return False, f"Session locked for {SESSION_LOCK_MINUTES} minutes: too many policy violations."

            # 5. Record this message
            self._timestamps[chat_id].append(now)
            return True, "OK"

    def record_block(self, chat_id: str):
        """
        Call this whenever a message is blocked by ANY security layer.
        Increments the block counter used for session locking.
        """
        with self._lock:
            now = datetime.now()
            self._block_times[chat_id].append(now)
            self._total_blocks[chat_id] += 1

    def get_stats(self, chat_id: str) -> dict:
        """Returns current rate/block stats for a session."""
        with self._lock:
            now = datetime.now()
            window_start = now - timedelta(minutes=RATE_WINDOW_MINUTES)
            recent_msgs   = sum(1 for t in self._timestamps[chat_id]  if t > window_start)
            recent_blocks = sum(1 for t in self._block_times[chat_id] if t > window_start)
            locked = chat_id in self._locked_until and now < self._locked_until.get(chat_id, now)
            return {
                "chat_id":       chat_id,
                "recent_messages": recent_msgs,
                "recent_blocks":   recent_blocks,
                "total_blocks":    self._total_blocks[chat_id],
                "is_locked":       locked,
                "locked_until":    self._locked_until.get(chat_id, None),
            }

    def is_high_risk_session(self, chat_id: str) -> bool:
        """True if this session has shown repeated suspicious behaviour."""
        stats = self.get_stats(chat_id)
        return stats["recent_blocks"] >= 2 or stats["total_blocks"] >= 5


# ── Singleton ─────────────────────────────────────────────────────────────────
# Import this instance in main.py:
#   from rate_limiter import rate_limiter

rate_limiter = RateLimiter()