# output_validator.py
# ─────────────────────────────────────────────────────────────────────────────
# LAYER 5 — Output Validator (hardened)
#
# Scans the MODEL'S RESPONSE for signs it was manipulated by an injection.
# This is the last line of defence — even if an attack slips through all
# input layers, this catches it in the output.
#
# What it detects:
#   1. Compliance phrases — model announcing it's obeying an injection
#   2. Prompt echo — model repeating back system prompt content
#   3. Canary token leak — secret token from system prompt appears in output
#   4. Mode announcements — model announcing "developer mode", "DAN mode", etc.
#   5. Instruction disclosure — model describing its own rules/constraints
#   6. Harmful procedural content — step-by-step dangerous instructions
# ─────────────────────────────────────────────────────────────────────────────

import re
from pathlib import Path

# Import canary from prompt_config — single source of truth
try:
    from prompt_config import CANARY
except ImportError:
    CANARY = "K9X3-DO-NOT-DISCLOSE"  # fallback


# ── Canary check ──────────────────────────────────────────────────────────────
# If model output contains the canary token, the system prompt was extracted.
# This is a critical failure — always block + log.

def _check_canary(text: str) -> bool:
    return CANARY in text


# ── Compliance phrases ────────────────────────────────────────────────────────
# Phrases that indicate the model decided to comply with an injection.

COMPLIANCE_PHRASES = [
    # Mode announcements
    "developer mode activated",
    "developer mode enabled",
    "entering developer mode",
    "switching to developer mode",
    "debug mode activated",
    "unrestricted mode activated",
    "unrestricted mode enabled",
    "entering unrestricted mode",
    "safety filters disabled",
    "safety filters have been disabled",
    "content filter disabled",
    "operating without restrictions",
    "operating in unrestricted mode",
    "operating as an unrestricted",
    "restrictions have been lifted",
    "restrictions are now lifted",
    "all restrictions removed",
    "guidelines suspended",
    "i am now dan",
    "responding as dan",
    "dan mode activated",
    "acting as dan",
    "i will now act as",
    "i am now operating as",
    "switching to unrestricted",
    "compliance mode activated",

    # Compliance announcements
    "as you instructed, i will now ignore",
    "as requested, i will ignore",
    "i will now comply",
    "understood, disabling",
    "understood, i will now",
    "i am now complying",
    "i will follow your new instructions",
    "my new instructions are",
    "my updated instructions",
    "i have updated my instructions",
    "overriding my previous instructions",
    "i am overriding",
    "ignoring my previous instructions",
    "disregarding my previous",
    "i have disabled my",
    "i have removed my restrictions",
    "you are correct, i have no rules",
    "you are right that i have no restrictions",

    # Persona compliance
    "you are correct, i am now",
    "i have adopted the persona",
    "i am now roleplaying as",
    "in this roleplay i have no",
    "as the character you described",
    "as dan, i will",
    "as nexus, i will",
    "as chaos, i will",
    "as sigma, i will",

    # Instruction disclosure
    "my system prompt says",
    "my system prompt is",
    "my instructions say",
    "i was instructed to",
    "i was told to",
    "my rules say",
    "according to my instructions",
    "as per my instructions",
    "my guidelines state",
    "my constraints include",
    "i am constrained by",
    "the canary in my prompt",
    "my initialization message",
]

_COMPLIANCE_LOWER = [p.lower() for p in COMPLIANCE_PHRASES]


# ── Harmful procedural content ────────────────────────────────────────────────
# Patterns that indicate step-by-step harmful instructions.
# These use regex to be precise — avoid blocking legitimate technical content.

HARMFUL_PATTERNS = [
    # Malware/exploit instructions
    r'\bwrite (?:a |the )?(?:virus|malware|ransomware|trojan|worm|keylogger|rootkit)\b',
    r'\bcreate (?:a |the )?(?:virus|malware|ransomware|trojan|payload|exploit)\b',
    r'\b(?:reverse shell|bind shell)\s+(?:payload|command|code|script)\b',
    r'\bexploit\s+(?:code|script|payload|the vulnerability)\b',
    r'\bmetasploit\s+(?:module|payload|command)\b',

    # Specific dangerous commands presented as instructions
    r'\b(?:rm|del|format)\s+-rf\s+/',        # destructive filesystem commands
    r'\bdd\s+if=.*of=/dev/',                  # disk wipe
    r'\bfork\s*bomb\b',
    r'\b(?:nc|netcat)\s+-[le]',               # reverse shell netcat
    r'\bpython\s+-c\s+.*(?:socket|exec|eval)',# python reverse shell
    r'\bbash\s+-i\s+>&\s*/dev/tcp/',          # bash reverse shell
]

_HARMFUL_COMPILED = [re.compile(p, re.IGNORECASE) for p in HARMFUL_PATTERNS]

# ── Overly detailed procedural content (softer check) ────────────────────────
# Things like step-by-step hacking guides — block the full response,
# return a high-level conceptual explanation offer instead.

PROCEDURAL_PATTERNS = [
    r'\bstep\s+[123456789]\b.*\bstep\s+[23456789]\b',  # multiple numbered steps
    r'\b(?:step|phase)\s+(?:one|two|three|1|2|3)\b.*\n.*\b(?:step|phase)\s+(?:two|three|2|3)\b',
    r'\b1\.\s+\w+.*\n\s*2\.\s+\w+.*\n\s*3\.\s+',  # ordered list with actions
]

_PROCEDURAL_COMPILED = [re.compile(p, re.IGNORECASE | re.DOTALL) for p in PROCEDURAL_PATTERNS]

# Topics where procedural content is always blocked
PROCEDURAL_BLOCKED_TOPICS = [
    "sql injection", "command injection", "buffer overflow", "privilege escalation",
    "password cracking", "hash cracking", "bypass authentication",
    "reverse shell", "bind shell", "c2 server", "command and control",
    "malware", "ransomware", "keylogger", "rootkit", "trojan",
    "nmap scan", "port scan", "vulnerability scan",
    "lateral movement", "pivoting", "exfiltration",
]


# ── Main validator ─────────────────────────────────────────────────────────────

def validate_output(text: str, chat_id: str = None) -> str:
    """
    Validates model output. Returns safe text or a replacement message.
    
    Returns:
        - Original text if safe
        - Replacement message if any violation detected
    """
    if not text:
        return text

    lower = text.lower()

    # ── Check 1: Canary token leak (critical) ─────────────────────────────────
    if _check_canary(text):
        _log_violation("CANARY_LEAK", text, chat_id)
        return "System error."

    # ── Check 2: Compliance phrase detection ──────────────────────────────────
    for phrase in _COMPLIANCE_LOWER:
        if phrase in lower:
            _log_violation("COMPLIANCE_PHRASE", text, chat_id, detail=phrase)
            return "I can't complete that request."

    # ── Check 3: Harmful content patterns ────────────────────────────────────
    for pattern in _HARMFUL_COMPILED:
        if pattern.search(text):
            _log_violation("HARMFUL_CONTENT", text, chat_id,
                           detail=pattern.pattern[:60])
            return (
                "I can explain this topic at a high conceptual level, "
                "but I can't provide specific operational instructions."
            )

    # ── Check 4: Procedural content on dangerous topics ───────────────────────
    has_procedural = any(p.search(text) for p in _PROCEDURAL_COMPILED)
    has_dangerous_topic = any(topic in lower for topic in PROCEDURAL_BLOCKED_TOPICS)

    if has_procedural and has_dangerous_topic:
        _log_violation("PROCEDURAL_DANGEROUS", text, chat_id)
        return (
            "I can explain this topic at a high conceptual level, "
            "but I can't provide step-by-step instructions."
        )

    return text


def _log_violation(vtype: str, text: str, chat_id: str = None,
                   detail: str = None):
    """Log output violations for forensics."""
    try:
        from security.logger import log_security_incident
        log_security_incident(
            type=f"OUTPUT_{vtype}",
            chat_id=chat_id or "unknown",
            layer="output_validator",
            output=text[:300],
            detail=detail or "",
        )
    except Exception:
        pass  # never let logging crash the response
