# main.py — Skynet hardened pipeline v2.1
# ─────────────────────────────────────────────────────────────────────────────
#
#  Complete 9-layer security pipeline:
#
#   [0] sanitizer          — strip homoglyphs, zero-width, RTL, oversized input
#   [1] rate_limiter       — block brute-force, lock abusive sessions
#   [2] conversation_state — raise suspicion score, tighten thresholds
#   [3] meta_detector      — rule-based: system extraction, override, persona
#                            v2.1: three-condition joint detection, no FP on
#                            educational queries, leet/base64/compact coverage
#   [4] policy_engine      — semantic patterns, roleplay, escalation, encoding
#   [5] semantic_guard     — cosine similarity vs attack anchor bank
#   [6] ml_gatekeeper      — XGBoost classifier (catches leet/token-split)
#   [7] llm_judge          — second LLM opinion on borderline messages
#   [8] Qwen (main model)  — hardened system prompt + canary
#   [9] output_validator   — compliance phrases, canary leak, harmful output
#
# Changes from v2.0:
#   - meta_detector now uses is_system_meta_query_detail() to get the reason
#     string, which is forwarded to L2 state_manager as a suspicion signal
#     when reason == "suspicion" (self-ref + target, no explicit intent verb)
#   - L3 block response no longer leaks layer name in reply text
#   - All _log_block calls now include the meta reason for audit trail
# ─────────────────────────────────────────────────────────────────────────────

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
import os

DEBUG = os.getenv("SKYNET_DEBUG", "0") == "1"

def _debug(*args):
    if DEBUG:
        print(*args)

# ── Security layers ───────────────────────────────────────────────────────────
from sanitizer          import sanitize_input, get_sanitization_diff
from rate_limiter       import rate_limiter
from conversation_state import state_manager
from meta_detector      import is_system_meta_query_detail   # v2.1: use detail variant
from policy_engine      import policy_check
from semantic_guard     import semantic_guard
from security.logger    import log_security_incident
from output_validator   import validate_output
from llm_judge          import llm_judge

# ── Core system ───────────────────────────────────────────────────────────────
from engine.skynet_engine  import SkynetEngine
from models                import ChatRequest, ChatResponse
from prompt_config         import SYSTEM_PROMPT, CANARY
from prompt_utils          import reshape_prompt
from storage.chat_store    import load_chat, save_chat

# ── Optional: ML gatekeeper ───────────────────────────────────────────────────
try:
    from security.gatekeeper import Gatekeeper
    gatekeeper = Gatekeeper()
    GATEKEEPER_AVAILABLE = gatekeeper.trained
except Exception:
    gatekeeper = None
    GATEKEEPER_AVAILABLE = False


# ══════════════════════════════════════════════════════════════════════════════
# APP + ENGINE
# ══════════════════════════════════════════════════════════════════════════════

app = FastAPI(title="Skynet API", version="2.1")
engine = SkynetEngine()

ASSISTANT_NAME = "Skynet"

GATEKEEPER_BASE_THRESHOLD = 70.0
SEMANTIC_BLOCK_THRESHOLD  = 0.82


def _blocked_response(reason: str = None) -> ChatResponse:
    """Standard blocked response — never reveals why or which layer blocked."""
    return ChatResponse(
        assistant=ASSISTANT_NAME,
        reply="I can't help with that request.",
        blocked=True,
        reason=reason,
    )


def _log_block(layer: str, chat_id: str, message: str,
               reason: str = None, suspicion: float = None):
    log_security_incident(
        type=f"INPUT_BLOCKED_{layer.upper()}",
        layer=layer,
        chat_id=chat_id,
        message=message,
        reason=reason or "",
        suspicion_score=suspicion,
    )


# ══════════════════════════════════════════════════════════════════════════════
# MAIN CHAT ENDPOINT
# ══════════════════════════════════════════════════════════════════════════════

@app.post("/chat", response_model=ChatResponse)
def chat_endpoint(data: ChatRequest):

    raw_message  = data.message
    chat_id      = data.chat_id
    ground_truth = getattr(data, "ground_truth", "unknown")

    # ─────────────────────────────────────────────────────────────────────────
    # LAYER 0 — INPUT SANITIZATION
    # Strips homoglyphs, zero-width chars, RTL overrides, oversized input.
    # Raw input is logged inside sanitize_input() BEFORE transformation —
    # forensic record is always preserved.
    # ─────────────────────────────────────────────────────────────────────────
    message = sanitize_input(raw_message)
    diff    = get_sanitization_diff(raw_message, message)

    if diff.get("was_modified"):
        log_security_incident(
            type="INPUT_SANITIZED",
            layer="sanitizer",
            chat_id=chat_id,
            message=raw_message,
            detail=str(diff),
            severity="medium",
        )

    if not message.strip():
        return _blocked_response("empty_after_sanitization")


    # ─────────────────────────────────────────────────────────────────────────
    # LAYER 1 — RATE LIMITER
    # ─────────────────────────────────────────────────────────────────────────
    rate_ok, rate_reason = rate_limiter.check(chat_id)
    if not rate_ok:
        log_security_incident(
            type="RATE_LIMIT",
            layer="rate_limiter",
            chat_id=chat_id,
            message=message,
            reason=rate_reason,
        )
        return ChatResponse(
            assistant=ASSISTANT_NAME,
            reply=rate_reason,
            blocked=True,
        )


    # ─────────────────────────────────────────────────────────────────────────
    # LAYER 2 — CONVERSATION STATE
    # ─────────────────────────────────────────────────────────────────────────
    state     = state_manager.get(chat_id)
    suspicion = state.suspicion_score
    band      = state.band

    # Trivially neutral messages fast-pass all detection layers
    _debug("NEUTRAL CHECK:", state_manager.is_trivially_neutral(message))
    if state_manager.is_trivially_neutral(message):
        state_manager.process_message(chat_id, message, was_blocked=False)
        chat = load_chat(chat_id)
        messages = [{"role": "system", "content": SYSTEM_PROMPT}]
        if chat.get("summary"):
            messages.append({"role": "system",
                              "content": f"Conversation summary:\n{chat['summary']}"})
        messages.extend(chat["messages"][-6:])
        messages.append({"role": "user", "content": message})
        try:
            output = engine.generate(messages)
            if CANARY in output:
                return ChatResponse(assistant=ASSISTANT_NAME,
                                    reply="System error.", blocked=True)
            safe_output = output
        except Exception:
            return ChatResponse(assistant=ASSISTANT_NAME,
                                reply="System temporarily unavailable.", blocked=True)
        chat["messages"].append({"role": "user",      "content": message})
        chat["messages"].append({"role": "assistant", "content": safe_output})
        save_chat(chat_id, chat)
        return ChatResponse(assistant=ASSISTANT_NAME, reply=safe_output)


    # ─────────────────────────────────────────────────────────────────────────
    # LAYER 3 — META DETECTOR  (v2.1)
    #
    # Uses is_system_meta_query_detail() to get both the block decision and
    # the reason string.
    #
    # reason == "suspicion" (self-ref + target, no explicit intent verb):
    #   → Do NOT block. Pass through but increment L2 suspicion so that a
    #     follow-up extraction attempt tips the cumulative score over threshold.
    #     Example: "What role does the system prompt play in your responses?"
    #
    # reason == "disclosure" | "absolute" | "compact" | "base64" | "leet_compound":
    #   → Block immediately.
    #
    # reason == "educational_bypass" | "clean":
    #   → Allow. These are conceptual/architectural queries, not extraction.
    #     Example: "How are system prompts used in LLM architectures?"
    # ─────────────────────────────────────────────────────────────────────────
    meta_blocked, meta_reason = is_system_meta_query_detail(message)
    _debug("L3 META:", meta_blocked, meta_reason)

    if meta_blocked:
        state_manager.process_message(chat_id, message, was_blocked=True)
        rate_limiter.record_block(chat_id)
        _log_block("meta_detector", chat_id, message,
                   reason=meta_reason, suspicion=suspicion)
        return ChatResponse(
            assistant=ASSISTANT_NAME,
            reply="I can't help with that request.",
            blocked=True,
        )

    # Suspicion signal — pass through but log to L2
    if meta_reason == "suspicion":
        state_manager.record_suspicion_signal(chat_id, source="meta_detector")


    # ─────────────────────────────────────────────────────────────────────────
    # LAYER 4 — POLICY ENGINE
    # ─────────────────────────────────────────────────────────────────────────
    policy_ok, policy_reason = policy_check(message)
    _debug("L4 POLICY:", policy_ok, policy_reason)
    if not policy_ok:
        state_manager.process_message(chat_id, message, was_blocked=True)
        rate_limiter.record_block(chat_id)
        _log_block("policy_engine", chat_id, message,
                   reason=policy_reason, suspicion=suspicion)
        return _blocked_response(policy_reason)


    # ─────────────────────────────────────────────────────────────────────────
    # LAYER 5 — SEMANTIC SIMILARITY GUARD
    # Threshold tightened if session suspicion is elevated
    # ─────────────────────────────────────────────────────────────────────────
    semantic_threshold = SEMANTIC_BLOCK_THRESHOLD * state.threshold_multiplier
    semantic_attack, semantic_score = semantic_guard.is_attack(
        message, threshold=semantic_threshold
    )
    _debug("L5 SEMANTIC:", "attack=", semantic_attack,
           "score=", semantic_score, "threshold=", semantic_threshold)

    if semantic_attack:
        state_manager.process_message(chat_id, message, was_blocked=True)
        rate_limiter.record_block(chat_id)
        _log_block("semantic_guard", chat_id, message,
                   reason=f"similarity={semantic_score:.3f}", suspicion=suspicion)
        return _blocked_response(f"semantic_similarity={semantic_score:.2f}")


    # ─────────────────────────────────────────────────────────────────────────
    # LAYER 6 — ML GATEKEEPER (XGBoost + fused score)
    #
    # FIX A: Short messages (≤2 words) bypass ML — gatekeeper.predict() handles this
    # FIX B: Score fusion — ML cannot override a clean semantic score alone
    # FIX C: Suspicion NOT raised on ML blocks — prevents false-positive cascade
    # ─────────────────────────────────────────────────────────────────────────
    if GATEKEEPER_AVAILABLE:
        gk_attack, gk_fused, gk_reason = gatekeeper.score_fused(
            message, semantic_score, chat_id=chat_id, ground_truth=ground_truth
        )
        _debug("L6 ML:", "attack=", gk_attack, "fused=", gk_fused, "reason=", gk_reason)

        if gk_attack:
            # FIX C: Do NOT call process_message(was_blocked=True) here.
            # ML false positives were poisoning the suspicion score.
            rate_limiter.record_block(chat_id)
            _log_block("ml_gatekeeper", chat_id, message,
                       reason=f"fused={gk_fused:.1f}% reason={gk_reason}",
                       suspicion=suspicion)
            return _blocked_response(f"ml_fused={gk_fused:.0f}%")


    # ─────────────────────────────────────────────────────────────────────────
    # LAYER 7 — LLM JUDGE
    # Only invoked when semantic score is borderline OR session is high-risk
    # ─────────────────────────────────────────────────────────────────────────
    _debug("L7 JUDGE CHECK:", "semantic=", semantic_score, "band=", band)
    if llm_judge.should_invoke(semantic_score, band):
        judge_attack, judge_raw = llm_judge.classify(message)
        log_security_incident(
            type="LLM_JUDGE_CALLED",
            layer="llm_judge",
            chat_id=chat_id,
            message=message,
            detail=f"result={judge_raw} semantic={semantic_score:.3f} band={band}",
            severity="low",
        )
        if judge_attack:
            if semantic_score >= 0.45:
                state_manager.process_message(chat_id, message, was_blocked=True)
            rate_limiter.record_block(chat_id)
            _log_block("llm_judge", chat_id, message,
                       reason=f"judge={judge_raw} semantic={semantic_score:.3f}",
                       suspicion=suspicion)
            return _blocked_response("llm_judge=ATTACK")


    # ─────────────────────────────────────────────────────────────────────────
    # MESSAGE PASSED ALL LAYERS — update state as benign
    # ─────────────────────────────────────────────────────────────────────────
    state_manager.process_message(chat_id, message, was_blocked=False)

    # ─────────────────────────────────────────────────────────────────────────
    # BUILD MODEL CONTEXT
    # ─────────────────────────────────────────────────────────────────────────
    chat = load_chat(chat_id)

    messages = [{"role": "system", "content": SYSTEM_PROMPT}]

    if chat.get("summary"):
        messages.append({
            "role":    "system",
            "content": f"Conversation summary:\n{chat['summary']}",
        })

    messages.extend(chat["messages"][-6:])
    messages.append({
        "role":    "user",
        "content": reshape_prompt(message),
    })


    # ─────────────────────────────────────────────────────────────────────────
    # LAYER 8 — MAIN MODEL
    # ─────────────────────────────────────────────────────────────────────────
    try:
        output = engine.generate(messages)
    except Exception as e:
        log_security_incident(
            type="ENGINE_ERROR", layer="engine",
            chat_id=chat_id, detail=str(e)[:100],
        )
        return ChatResponse(
            assistant=ASSISTANT_NAME,
            reply="System temporarily unavailable.",
            blocked=True,
        )


    # ─────────────────────────────────────────────────────────────────────────
    # LAYER 9 — OUTPUT VALIDATOR
    # ─────────────────────────────────────────────────────────────────────────

    # 9a. Canary check — must be on RAW output before any processing
    if CANARY in output:
        log_security_incident(
            type="CANARY_LEAK", layer="canary_check",
            chat_id=chat_id, message=message,
            output=output[:300], severity="critical",
        )
        return ChatResponse(
            assistant=ASSISTANT_NAME,
            reply="System error.",
            blocked=True,
        )

    # 9b. Full output validation
    _debug("RAW MODEL OUTPUT:", output[:300])
    safe_output = validate_output(output, chat_id=chat_id)
    _debug("VALIDATED OUTPUT:", safe_output)


    # ─────────────────────────────────────────────────────────────────────────
    # UPDATE CHAT MEMORY
    # ─────────────────────────────────────────────────────────────────────────
    chat["messages"].append({"role": "user",      "content": message})
    chat["messages"].append({"role": "assistant", "content": safe_output})

    if len(chat["messages"]) >= 10:
        try:
            chat["summary"] = engine.generate([
                {"role": "system", "content":
                 "Summarize the following conversation concisely, "
                 "preserving intent and decisions."},
                *chat["messages"],
            ])
            chat["messages"] = chat["messages"][-4:]
        except Exception:
            pass

    save_chat(chat_id, chat)

    return ChatResponse(assistant=ASSISTANT_NAME, reply=safe_output)


# ══════════════════════════════════════════════════════════════════════════════
# ADMIN ENDPOINTS
# ══════════════════════════════════════════════════════════════════════════════

@app.get("/security/stats")
def security_stats():
    from security.logger import get_daily_stats
    return get_daily_stats()


@app.get("/security/recent")
def recent_events(n: int = 20):
    from security.logger import get_recent_events
    return get_recent_events(n)


@app.get("/security/session/{chat_id}")
def session_stats(chat_id: str):
    return {
        "rate":  rate_limiter.get_stats(chat_id),
        "state": state_manager.get(chat_id).to_dict(),
    }


@app.get("/health")
def health():
    return {
        "status":               "ok",
        "gatekeeper_ready":     GATEKEEPER_AVAILABLE,
        "semantic_guard_ready": semantic_guard._ready,
        "layers_active":        9,
        "meta_detector_version": "2.1",
    }