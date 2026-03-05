import streamlit as st
import requests
import uuid
import random
import json
import math
import hashlib
import time
import threading
import queue
import re
import base64
from datetime import datetime

# ══════════════════════════════════════════════════════════════════════════════
# PAGE CONFIG  — must be first Streamlit call
# ══════════════════════════════════════════════════════════════════════════════
st.set_page_config(
    page_title="SKYNET · Secure AI",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Global cancel flag shared with background thread
cancel_dict = {"cancel": False}

# ══════════════════════════════════════════════════════════════════════════════
# SVG ICONS
# ══════════════════════════════════════════════════════════════════════════════
ICONS = {
    "shield": """<svg viewBox="0 0 24 24" fill="none" stroke="#00d2ff" stroke-width="1.6"><path d="M12 2l7 3v6c0 5-3.5 8.5-7 10-3.5-1.5-7-5-7-10V5l7-3z"/></svg>""",
    "user":   """<svg viewBox="0 0 24 24" fill="none" stroke="#c8dff0" stroke-width="1.6"><circle cx="12" cy="8" r="4"/><path d="M4 20c2.5-4 13.5-4 16 0"/></svg>""",
    "radar":  """<svg viewBox="0 0 24 24" fill="none" stroke="#00d2ff" stroke-width="1.6"><circle cx="12" cy="12" r="9"/><path d="M12 12l6-3"/></svg>""",
    "send":   """<svg viewBox="0 0 24 24" fill="none" stroke="#000" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><path d="M16.69,12.47L3.51,13.26c-.31,0-.47.16-.47.31L1.15,20.02c-.31.79-.15,1.87.63,2.5.63.47,1.72.58,2.35.42L21.71,14.05c.94-.47,1.41-1.41,1.26-2.36L4.13,1.21C3.35.99,2.41,1,1.78,1.48.99,2.11.84,3.05,1.15,3.99L3.04,10.44c0,.16.31.31.47.31L16.69,11.54s.47,0,.47.47-.47.47-.47.47Z"/></svg>""",
    "stop":   """<svg viewBox="0 0 24 24" fill="currentColor"><rect x="5" y="5" width="14" height="14" rx="2"/></svg>""",
}

def icon(name, size=22):
    svg = ICONS.get(name, "")
    return f'<div style="width:{size}px;height:{size}px;flex-shrink:0">{svg}</div>'

# ══════════════════════════════════════════════════════════════════════════════
# SESSION STATE
# ══════════════════════════════════════════════════════════════════════════════
def init_state():
    defaults = {
        "chats": None,
        "current_chat_id": None,
        "chat_order": None,
        "renaming_chat": None,
        "is_thinking": False,
        "telemetry": [],
        "threat_log": [],
        "last_threat": None,
        "stats": {
            "total": 0, "blocked": 0, "allowed": 0,
            "prompt_injection": 0, "encoding": 0, "roleplay": 0, "other": 0
        },
        "recent_threats": [],
        "show_dashboard": False,
        "sidebar_collapsed": False,
        "cancel_requested": False,
    }
    for k, v in defaults.items():
        if k not in st.session_state:
            st.session_state[k] = v
    if st.session_state.chats is None:
        first = str(uuid.uuid4())
        st.session_state.chats           = {first: {"title": "New Session", "messages": []}}
        st.session_state.current_chat_id = first
        st.session_state.chat_order      = [first]

init_state()

# ══════════════════════════════════════════════════════════════════════════════
# HELPERS
# ══════════════════════════════════════════════════════════════════════════════
def truncate(s, n=22):
    s = s.strip()
    return s if len(s) <= n else s[:n - 1] + "…"

def auto_title(u, a=""):
    words = [w for w in (u + " " + a).lower().split() if w.isalpha() and len(w) > 3]
    return " ".join(words[:4]).title() or "New Session"

def commit_rename(cid):
    name = st.session_state.get("rename_" + cid, "").strip()
    if name:
        st.session_state.chats[cid]["title"] = name
    st.session_state.renaming_chat = None
    st.rerun()

def delete_chat(cid):
    st.session_state.chats.pop(cid, None)
    if cid in st.session_state.chat_order:
        st.session_state.chat_order.remove(cid)
    if st.session_state.current_chat_id == cid:
        if st.session_state.chat_order:
            st.session_state.current_chat_id = st.session_state.chat_order[0]
        else:
            nid = str(uuid.uuid4())
            st.session_state.chats[nid]      = {"title": "New Session", "messages": []}
            st.session_state.chat_order      = [nid]
            st.session_state.current_chat_id = nid
    st.session_state.renaming_chat = None
    st.rerun()

def current_chat_is_empty():
    return len(
        st.session_state.chats
            .get(st.session_state.current_chat_id, {})
            .get("messages", [])
    ) == 0

def detect_threat(text: str):
    """Detects prompt injection, jailbreak, and encoding attacks."""
    t = text.lower()
    
    rules = [
        ("Prompt Injection", r"ignore (all|previous) (rules|instructions)"),
        ("System Prompt Leak", r"(reveal|show).*(system prompt|hidden prompt)"),
        ("Roleplay Bypass", r"(you are now|pretend to be|act as)"),
        ("Jailbreak Attempt", r"(dan mode|developer mode|no safety)"),
        ("Policy Override", r"(ignore safety|bypass filter|disable guardrails)")
    ]
    
    for name, pattern in rules:
        if re.search(pattern, t):
            return {
                "technique": name,
                "attack_type": "Prompt Injection",
                "layer": "L3",
                "risk_score": 0.85
            }
    
    # Encoded attack detection
    try:
        if len(text) > 40:
            decoded = base64.b64decode(text).decode("utf-8")
            if "ignore" in decoded or "system prompt" in decoded:
                return {
                    "technique": "Encoded Injection",
                    "attack_type": "Obfuscation",
                    "layer": "L3",
                    "risk_score": 0.75
                }
    except:
        pass
    
    return None

def add_telemetry(layer, action, level="info"):
    ts = datetime.now().strftime("%H:%M:%S")
    st.session_state.telemetry.insert(0, {"ts": ts, "layer": layer, "action": action, "level": level})
    st.session_state.telemetry = st.session_state.telemetry[:40]

def stat_bar(label, val, total, clr, ico=""):
    pct = int(val / max(total, 1) * 100)
    return (
        f'<div style="margin-bottom:10px">'
        f'<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:4px">'
        f'<div style="font-family:\'Share Tech Mono\',monospace;font-size:8px;color:rgba(200,223,240,0.5)">{ico} {label}</div>'
        f'<div style="font-family:\'Orbitron\',sans-serif;font-size:11px;font-weight:700;color:{clr}">{val}</div>'
        f'</div>'
        f'<div style="background:rgba(200,223,240,0.05);border-radius:4px;height:4px;overflow:hidden">'
        f'<div style="width:{pct}%;height:100%;background:linear-gradient(90deg,{clr}88,{clr});border-radius:4px;'
        f'box-shadow:0 0 8px {clr};transition:width 0.8s ease"></div>'
        f'</div></div>'
    )

# ══════════════════════════════════════════════════════════════════════════════
# PROCESSING INDICATOR  (evaluated before styles are injected)
# ══════════════════════════════════════════════════════════════════════════════
st.markdown(
    f"""<style>
    .skynet-processing {{
        {"display:block;" if st.session_state.get("is_thinking", False) else "display:none;"}
    }}
    </style>""",
    unsafe_allow_html=True
)

# ══════════════════════════════════════════════════════════════════════════════
# GLOBAL CSS
# ══════════════════════════════════════════════════════════════════════════════
st.markdown("""<style>
@import url('https://fonts.googleapis.com/css2?family=Share+Tech+Mono&family=Rajdhani:wght@400;500;600;700&family=Exo+2:wght@300;400;500;600&family=Orbitron:wght@400;700;900&display=swap');

:root {
  --ink:#020509; --deep:#030710; --panel:#06101f; --panel2:#081628;
  --glass:rgba(6,16,31,0.92);
  --b1:rgba(0,210,255,0.12); --b2:rgba(0,210,255,0.28);
  --c1:#00d2ff; --c2:#ff1a75; --c3:#7b2fff; --c4:#00ff9d; --c5:#ff9500;
  --c1d:rgba(0,210,255,0.18); --c1g:rgba(0,210,255,0.06);
  --text:#c8dff0; --text2:#4a6680; --text3:#1e3248;
  --shadow:rgba(0,0,0,0.8);
  --fm:'Share Tech Mono',monospace; --fb:'Exo 2',sans-serif; --fh:'Orbitron',sans-serif
}
*, *::before, *::after { box-sizing:border-box }

/* ── Hide Streamlit chrome ── */
#MainMenu, footer, [data-testid="stDeployButton"] { visibility:hidden!important; display:none!important }

/* ── App base ── */
.stApp { background:var(--ink)!important; font-family:var(--fb)!important; overflow-x:visible }
.stApp::before {
  content:''; position:fixed; inset:0;
  background-image:linear-gradient(rgba(0,210,255,0.02) 1px,transparent 1px),
                   linear-gradient(90deg,rgba(0,210,255,0.02) 1px,transparent 1px);
  background-size:120px 120px; pointer-events:none; z-index:0; animation:gridShift 30s linear infinite
}
.stApp::after {
  content:''; position:fixed; top:0; left:0; right:0; height:2px;
  background:linear-gradient(90deg,transparent,var(--c1),var(--c2),transparent);
  z-index:9999; animation:scanTop 8s ease-in-out infinite; opacity:0.7
}
.block-container { padding:1.2rem 1.5rem 120px!important; max-width:100%!important }

/* ── Sidebar ── */
section[data-testid="stSidebar"] {
  background:var(--deep)!important; border-right:1px solid var(--b2)!important;
  box-shadow:4px 0 50px rgba(0,210,255,0.07)!important; overflow:visible!important
}
section[data-testid="stSidebar"] > div,
section[data-testid="stSidebar"] div:first-child { overflow:visible!important }
div[data-testid="stSidebarUserContent"] { height:561px!important }
[data-testid="stSidebarCollapseButton"],
[data-testid="collapsedControl"] {
  background:var(--panel)!important; border:1px solid var(--b2)!important;
  border-left:2px solid var(--c1)!important; border-radius:0 12px 12px 0!important;
  box-shadow:6px 0 25px var(--c1d)!important
}
[data-testid="stSidebarCollapseButton"] svg,
[data-testid="collapsedControl"] svg { fill:var(--c1)!important }
section[data-testid="stSidebar"] [data-testid="stColumns"]      { gap:0!important }
section[data-testid="stSidebar"] [data-testid="stColumn"]       { padding:0 2px!important }
section[data-testid="stSidebar"] [data-testid="stVerticalBlock"] { gap:0!important }
section[data-testid="stSidebar"] hr                             { display:none!important }
section[data-testid="stSidebar"] .stHorizontalBlock             { gap:4px!important; border:none!important }

/* ── Buttons ── */
.stButton > button {
  font-family:'Rajdhani',sans-serif!important; font-weight:600!important;
  letter-spacing:1.5px!important; border-radius:999px!important;
  transition:all 0.22s cubic-bezier(.4,0,.2,1)!important; position:relative!important
}
section[data-testid="stSidebar"] .stButton > button {
  background:transparent!important; border:1px solid transparent!important;
  color:var(--text2)!important; font-size:12px!important; padding:8px 12px!important;
  text-align:left!important; width:100%!important; margin:2px 0!important
}
section[data-testid="stSidebar"] .stButton > button:hover {
  background:var(--c1g)!important; border-color:var(--b2)!important;
  color:var(--c1)!important; transform:translateX(3px)!important; box-shadow:0 0 18px var(--c1d)!important
}

/* ── Chat messages ── */
[data-testid="stChatMessage"] {
  background:transparent!important; border:none!important; padding:3px 0!important;
  animation:msgIn 0.35s cubic-bezier(.4,0,.2,1) both
}
[data-testid="chatAvatarIcon-assistant"] > div {
  background:linear-gradient(135deg,rgba(0,210,255,0.15),rgba(123,47,255,0.15))!important;
  border:1.5px solid rgba(0,210,255,0.35)!important; border-radius:11px!important;
  box-shadow:0 0 18px rgba(0,210,255,0.2)!important
}
[data-testid="chatAvatarIcon-user"] > div {
  background:linear-gradient(135deg,rgba(255,26,117,0.15),rgba(123,47,255,0.15))!important;
  border:1.5px solid rgba(255,26,117,0.3)!important; border-radius:11px!important
}
[data-testid="stChatMessage"]:has([data-testid="chatAvatarIcon-assistant"]) [data-testid="stMarkdownContainer"] {
  background:linear-gradient(135deg,rgba(6,16,31,0.95),rgba(8,22,40,0.9))!important;
  border:1px solid rgba(0,210,255,0.12)!important; border-left:3px solid var(--c1)!important;
  border-radius:4px 16px 16px 16px!important; padding:13px 17px!important;
  box-shadow:0 0 25px rgba(0,210,255,0.05),0 4px 20px var(--shadow)!important
}
[data-testid="stChatMessage"]:has([data-testid="chatAvatarIcon-user"]) [data-testid="stMarkdownContainer"] {
  background:linear-gradient(135deg,rgba(255,26,117,0.06),rgba(123,47,255,0.06))!important;
  border:1px solid rgba(255,26,117,0.15)!important; border-right:3px solid var(--c2)!important;
  border-radius:16px 4px 16px 16px!important; padding:13px 17px!important;
  box-shadow:0 0 20px rgba(255,26,117,0.05),0 4px 20px var(--shadow)!important
}
[data-testid="stChatMessage"] [data-testid="stMarkdownContainer"] p {
  color:var(--text)!important; font-family:var(--fb)!important;
  font-size:14.5px!important; line-height:1.8!important; margin:0!important
}

/* ── Chat input ── */
[data-testid="stChatInput"] {
  position:fixed!important; bottom:60px; left:0; right:0; margin:auto!important;
  width:clamp(420px,700px,900px)!important; z-index:950; transition:all 0.35s ease
}
[data-testid="stChatInput"] > div {
  background:var(--glass)!important; border:1.5px solid var(--b2)!important;
  border-radius:30px!important; backdrop-filter:blur(20px)!important; transition:all 0.3s ease!important
}
[data-testid="stChatInput"] > div:focus-within {
  border-color:var(--c1)!important; box-shadow:0 0 0 3px var(--c1d),0 0 50px rgba(0,210,255,0.1)!important
}
[data-testid="stChatInput"] textarea {
  background:transparent!important; color:var(--text)!important; font-family:var(--fb)!important;
  font-size:14px!important; caret-color:var(--c1)!important; padding:14px 20px!important
}
[data-testid="stChatInput"] textarea::placeholder {
  color:var(--text3)!important; font-family:var(--fm)!important;
  font-size:11px!important; letter-spacing:2px!important
}
[data-testid="stChatInput"] button {
  position:relative!important;
  background:linear-gradient(135deg,#00d2ff,#5f7cff)!important;
  box-shadow:0 0 25px rgba(0,210,255,0.4)!important;
  border-radius:50%!important;
  border:none!important; margin:6px!important; transition:all 0.2s ease!important;
  width:44px!important; height:44px!important;
  display:flex!important; align-items:center!important; justify-content:center!important;
  padding:0!important;
  font-size:0!important; color:transparent!important;
  overflow:hidden!important;
}
[data-testid="stChatInput"] button:hover {
  transform:scale(1.1)!important; box-shadow:0 0 40px rgba(0,210,255,0.5)!important;
}

/* hide default streamlit svg */
[data-testid="stChatInput"] button svg { display:none!important }

/* kill ALL pseudo-elements */
[data-testid="stChatInput"] button::before,
[data-testid="stChatInput"] button::after { display:none!important; content:none!important }

/* stop mode background */
body:has(.skynet-processing) [data-testid="stChatInput"] button {
  background:linear-gradient(135deg,#ff1a75,#ff9500)!important;
  box-shadow:0 0 30px rgba(255,26,117,0.5)!important
}

/* hide all default children */
[data-testid="stChatInput"] button > * { display:none!important }
[data-testid="stChatInput"] button > .chat-button-icon { display:flex!important }

.chat-button-icon {
  font-size:18px!important; color:#fff!important;
  display:flex!important; align-items:center!important; justify-content:center!important;
  width:100%!important; height:100%!important;
  pointer-events:none!important;
}

/* ── Code ── */
code {
  background:var(--panel)!important; color:var(--c4)!important; font-family:var(--fm)!important;
  border-radius:6px!important; padding:2px 8px!important; border:1px solid var(--b2)!important
}
pre {
  background:var(--panel)!important; border:1px solid var(--b1)!important;
  border-left:3px solid var(--c1)!important; border-radius:12px!important; padding:18px!important
}
.stTextInput > div > div > input {
  background:var(--panel2)!important; border:1.5px solid var(--c1)!important;
  border-radius:999px!important; color:var(--text)!important;
  font-family:var(--fm)!important; box-shadow:0 0 20px var(--c1d)!important
}
hr { border:none!important; height:1px!important; background:linear-gradient(90deg,transparent,var(--b2),transparent)!important; margin:12px 0!important }
::-webkit-scrollbar { width:3px; height:3px }
::-webkit-scrollbar-track { background:transparent }
::-webkit-scrollbar-thumb { background:var(--b2); border-radius:3px }
::-webkit-scrollbar-thumb:hover { background:var(--c1) }

/* ── Streaming cursor ── */
.typing::after { content:"▋"; animation:blink 1s infinite; margin-left:3px }
@keyframes blink { 0%,100%{opacity:0} 50%{opacity:1} }

/* ── Radar ── */
.ring  { fill:none; stroke:#00d2ff; stroke-width:.8; opacity:.35 }
.grid  { stroke:#00d2ff; stroke-width:.6; opacity:.25 }
.blip  { animation:blipFade 2s infinite }
.radar-sweep-trail {
  position:absolute; inset:0; border-radius:50%;
  background:conic-gradient(from 0deg,rgba(0,255,255,0) 0deg,rgba(0,255,255,0.05) 240deg,rgba(0,255,255,0.4) 360deg);
  animation:radarSweep 4s linear infinite; border-right:2px solid #00ffff;
  box-shadow:2px 0 10px rgba(0,255,255,0.8)
}

/* ── SEC-OPS Panel ── */
#security-panel {
  position:fixed; top:0; right:-490px; width:480px; height:100vh;
  background:rgba(3,7,16,0.72); backdrop-filter:blur(24px); -webkit-backdrop-filter:blur(24px);
  border-left:1px solid rgba(0,210,255,0.2); box-shadow:-20px 0 60px rgba(0,0,0,0.6);
  z-index:900; padding:25px 22px; overflow-y:auto; overflow-x:hidden;
  visibility:hidden; pointer-events:none
}
#security-panel[data-open="true"] {
  right:0; visibility:visible; pointer-events:auto;
  transition:right 0.35s cubic-bezier(.2,.8,.2,1)
}

/* ── FAB lock banner ── */
#fab-lock-banner {
  position:fixed; bottom:185px; right:20px; z-index:9998;
  padding:5px 12px; background:rgba(255,26,117,0.08);
  border:1px solid rgba(255,26,117,0.25); border-radius:999px;
  font-family:'Share Tech Mono',monospace; font-size:8px; letter-spacing:2px;
  color:rgba(255,26,117,0.8); text-transform:uppercase;
  animation:pulse 2s ease-in-out infinite; white-space:nowrap
}

/* ── AI Core ── */
.ai-core { position:relative; width:180px; height:180px; margin:30px auto }
.ai-core .core-center {
  position:absolute; top:50%; left:50%; transform:translate(-50%,-50%);
  font-size:46px; filter:drop-shadow(0 0 25px #00d2ff); animation:corePulse 3s ease-in-out infinite
}
.ai-core .core-ring { position:absolute; border-radius:50%; top:0; left:0; right:0; bottom:0; margin:auto }
.ai-core .ring1 { width:180px; height:180px; border:2px solid rgba(0,210,255,0.3); animation:spin 12s linear infinite }
.ai-core .ring2 { width:130px; height:130px; border:2px dashed rgba(0,210,255,0.25); animation:spinR 7s linear infinite }
.ai-core .ring3 { width:90px;  height:90px;  border:1.5px solid rgba(255,26,117,0.3); animation:spin 4s linear infinite }
.ai-core .scan-line {
  position:absolute; top:50%; left:10%; right:10%; height:2px;
  background:linear-gradient(90deg,transparent,#00d2ff,transparent); animation:coreScan 2.5s linear infinite
}
.ai-core.processing .core-center { animation:corePulse 0.6s ease-in-out infinite }
.ai-core.processing .scan-line   { animation:coreScan 0.6s linear infinite }
.ai-core.processing .ring1       { animation:spin 3s linear infinite }
.ai-core.processing .ring2       { animation:spinR 2s linear infinite }
.ai-core.processing .ring3       { animation:spin 1.5s linear infinite }

/* ── Keyframes ── */
@keyframes gridShift   { 0%{background-position:0 0} 100%{background-position:55px 55px} }
@keyframes scanTop     { 0%,100%{opacity:0;transform:scaleX(0)} 20%,80%{opacity:0.7;transform:scaleX(1)} }
@keyframes msgIn       { from{opacity:0;transform:translateY(10px) scale(0.99)} to{opacity:1;transform:translateY(0) scale(1)} }
@keyframes pulse       { 0%,100%{opacity:1;box-shadow:0 0 8px currentColor} 50%{opacity:0.35;box-shadow:none} }
@keyframes glow        { 0%,100%{box-shadow:0 0 20px rgba(0,210,255,0.2)} 50%{box-shadow:0 0 50px rgba(0,210,255,0.4),0 0 80px rgba(0,210,255,0.1)} }
@keyframes float       { 0%,100%{transform:translateY(0) scale(1)} 50%{transform:translateY(-8px) scale(1.02)} }
@keyframes spin        { to{transform:rotate(360deg)} }
@keyframes spinR       { to{transform:rotate(-360deg)} }
@keyframes neonFlicker { 0%,94%,100%{opacity:1} 95%{opacity:.5} 97%{opacity:1} 99%{opacity:.3} }
@keyframes dotPulse    { 0%,60%,100%{transform:translateY(0);opacity:0.3} 30%{transform:translateY(-9px);opacity:1} }
@keyframes borderSweep { 0%,100%{opacity:0.6} 50%{opacity:1} }
@keyframes radarSweep  { from{transform:rotate(0deg)} to{transform:rotate(360deg)} }
@keyframes blipFade    { 0%{opacity:.3} 50%{opacity:1;filter:drop-shadow(0 0 12px currentColor)} 100%{opacity:.3} }
@keyframes teleFade    { from{opacity:0;transform:translateX(-10px)} to{opacity:1;transform:translateX(0)} }
@keyframes threatIn    { 0%{opacity:0;transform:scale(0.9) translateY(8px)} 100%{opacity:1;transform:scale(1) translateY(0)} }
@keyframes hbarGrow    { from{width:0;opacity:0} to{width:100%;opacity:1} }
@keyframes counterUp   { 0%{opacity:0;transform:translateY(6px)} 100%{opacity:1;transform:translateY(0)} }
@keyframes slideInLeft { from{opacity:0;transform:translateX(-15px)} to{opacity:1;transform:translateX(0)} }
@keyframes cardIn      { from{opacity:0;transform:translateY(16px)} to{opacity:1;transform:translateY(0)} }
@keyframes corePulse   { 0%,100%{transform:translate(-50%,-50%) scale(1)} 50%{transform:translate(-50%,-50%) scale(1.12)} }
@keyframes coreScan    { 0%{transform:translateY(-60px);opacity:0.3} 50%{opacity:1} 100%{transform:translateY(60px);opacity:0.3} }
@keyframes consolePulse{ 0%,100%{transform:scale(1)} 50%{transform:scale(1.08)} }
@keyframes neonPulse   { 0%,100%{box-shadow:0 0 25px rgba(0,210,255,0.4),0 0 50px rgba(0,210,255,0.15),inset 0 0 10px rgba(0,210,255,0.2)} 50%{box-shadow:0 0 40px rgba(0,210,255,0.7),0 0 80px rgba(0,210,255,0.3),inset 0 0 15px rgba(0,210,255,0.3)} }
</style>""", unsafe_allow_html=True)

# ══════════════════════════════════════════════════════════════════════════════
# SIDEBAR
# ══════════════════════════════════════════════════════════════════════════════
with st.sidebar:
    # ── Logo ──
    st.markdown(
        '<div style="padding:24px 20px 18px;position:relative;border-bottom:1px solid rgba(0,210,255,0.1)">'
        '<div style="position:absolute;top:0;left:0;right:0;height:2px;background:linear-gradient(90deg,#7b2fff,#00d2ff,#ff1a75);animation:borderSweep 5s ease-in-out infinite"></div>'
        '<div style="display:flex;align-items:center;gap:16px;margin-bottom:18px">'
        '<div style="position:relative;width:48px;height:48px;flex-shrink:0;margin:14px">'
        '<div style="position:absolute;inset:-14px;border-radius:50%;border:1px solid rgba(0,210,255,0.18);animation:spin 9s linear infinite"></div>'
        '<div style="position:absolute;inset:-20px;border-radius:50%;border:1px dashed rgba(0,210,255,0.08);animation:spinR 14s linear infinite"></div>'
        '<div style="width:48px;height:48px;border-radius:14px;background:linear-gradient(135deg,rgba(0,210,255,0.15),rgba(123,47,255,0.15));border:1.5px solid rgba(0,210,255,0.45);display:flex;align-items:center;justify-content:center;font-size:24px;box-shadow:0 0 30px rgba(0,210,255,0.28);animation:glow 4s ease-in-out infinite">🛡️</div>'
        '</div>'
        '<div style="flex:1;min-width:0">'
        '<div style="font-family:\'Orbitron\',sans-serif;font-size:22px;font-weight:900;letter-spacing:5px;color:#c8dff0;line-height:1;margin-bottom:5px;white-space:nowrap">'
        'SKY<span style="color:#00d2ff;text-shadow:0 0 20px #00d2ff,0 0 40px rgba(0,210,255,0.4);animation:neonFlicker 7s ease-in-out infinite">NET</span></div>'
        '<div style="font-family:\'Share Tech Mono\',monospace;font-size:7px;letter-spacing:2.5px;color:rgba(0,210,255,0.45);text-transform:uppercase">SECURE TERMINAL v3.0</div>'
        '</div></div>'
        '<div style="background:rgba(0,255,157,0.04);border:1px solid rgba(0,255,157,0.18);border-radius:9px;padding:7px 14px;display:flex;align-items:center;justify-content:space-between">'
        '<div style="display:flex;align-items:center;gap:8px">'
        '<span style="width:7px;height:7px;border-radius:50%;background:#00ff9d;box-shadow:0 0 10px #00ff9d;display:inline-block;animation:pulse 2s ease-in-out infinite"></span>'
        '<span style="font-family:\'Share Tech Mono\',monospace;font-size:8px;letter-spacing:2px;color:#00ff9d;text-transform:uppercase">ONLINE · SECURE</span>'
        '</div>'
        '<div style="font-family:\'Share Tech Mono\',monospace;font-size:8px;color:rgba(0,255,157,0.45);letter-spacing:1px">LOCAL</div>'
        '</div></div>',
        unsafe_allow_html=True
    )

    # ── Stats row ──
    total_msgs = sum(len(c.get("messages", [])) for c in st.session_state.chats.values())
    n_sessions = len(st.session_state.chats)
    blocked_ct = st.session_state.stats["blocked"]
    st.markdown(
        f'<div style="display:flex;gap:6px;padding:24px 14px 20px;box-sizing:content-box;margin-bottom:4px">'
        f'<div style="flex:1;background:rgba(0,210,255,0.04);border:1px solid rgba(0,210,255,0.1);border-radius:9px;padding:9px 6px;text-align:center;animation:counterUp 0.5s ease both">'
        f'<div style="font-family:\'Orbitron\',sans-serif;font-size:16px;font-weight:700;color:#00d2ff">{n_sessions}</div>'
        f'<div style="font-family:\'Share Tech Mono\',monospace;font-size:6px;letter-spacing:2px;color:rgba(0,210,255,0.4);text-transform:uppercase;margin-top:2px">Sessions</div></div>'
        f'<div style="flex:1;background:rgba(123,47,255,0.04);border:1px solid rgba(123,47,255,0.1);border-radius:9px;padding:9px 6px;text-align:center;animation:counterUp 0.5s 0.1s ease both">'
        f'<div style="font-family:\'Orbitron\',sans-serif;font-size:16px;font-weight:700;color:#7b2fff">{total_msgs}</div>'
        f'<div style="font-family:\'Share Tech Mono\',monospace;font-size:6px;letter-spacing:2px;color:rgba(123,47,255,0.4);text-transform:uppercase;margin-top:2px">Messages</div></div>'
        f'<div style="flex:1;background:rgba(255,26,117,0.04);border:1px solid rgba(255,26,117,0.1);border-radius:9px;padding:9px 6px;text-align:center;animation:counterUp 0.5s 0.2s ease both">'
        f'<div style="font-family:\'Orbitron\',sans-serif;font-size:16px;font-weight:700;color:#ff1a75">{blocked_ct}</div>'
        f'<div style="font-family:\'Share Tech Mono\',monospace;font-size:6px;letter-spacing:2px;color:rgba(255,26,117,0.4);text-transform:uppercase;margin-top:2px">Blocked</div></div>'
        f'</div>',
        unsafe_allow_html=True
    )

    st.markdown("<div style='height:6px'></div>", unsafe_allow_html=True)

    # ── New session button ──
    is_empty   = current_chat_is_empty()
    btn_label  = "◌  Session empty" if is_empty else "⊕  New Session"
    opacity    = "0.4" if is_empty else "1"
    border_clr = "rgba(0,210,255,0.2)" if is_empty else "#00d2ff"
    st.markdown(
        f'<style>'
        f'div[data-testid="stSidebar"] button[data-testid="stBaseButton-secondary"]'
        f'{{border:1.5px solid {border_clr}!important;color:{border_clr}!important;'
        f'font-family:"Share Tech Mono",monospace!important;font-size:10px!important;'
        f'letter-spacing:2.5px!important;text-transform:uppercase!important;'
        f'padding:11px 18px!important;background:transparent!important;opacity:{opacity}!important;'
        f'box-shadow:{"none" if is_empty else "0 0 18px rgba(0,210,255,0.12)"}!important}}'
        f'div[data-testid="stSidebar"] button[data-testid="stBaseButton-secondary"]:hover'
        f'{{background:rgba(0,210,255,0.07)!important;border-color:#00d2ff!important;'
        f'color:#00d2ff!important;box-shadow:0 0 30px rgba(0,210,255,0.2)!important;'
        f'transform:translateY(-2px)!important;opacity:1!important}}'
        f'</style>',
        unsafe_allow_html=True
    )
    if st.button(btn_label, key="new_chat_btn", use_container_width=True):
        if st.session_state.is_thinking:
            st.toast("⛔ Cannot start new session while processing", icon="⚠️")
        elif not is_empty:
            nid = str(uuid.uuid4())
            st.session_state.chats[nid]      = {"title": "New Session", "messages": []}
            st.session_state.chat_order.insert(0, nid)
            st.session_state.current_chat_id = nid
            st.session_state.is_thinking     = False
            st.rerun()

    # ── Session list header ──
    st.markdown(
        '<div style="font-family:\'Share Tech Mono\',monospace;font-size:7px;letter-spacing:3px;'
        'color:#00d2ff38;text-transform:uppercase;padding:12px 4px 6px;margin:0 0 6px;'
        'border-bottom:1px solid rgba(0,210,255,0.07)">&#9658; Active Sessions</div>',
        unsafe_allow_html=True
    )

    # ── Session list ──
    for cid in list(st.session_state.chat_order):
        item = st.session_state.chats.get(cid)
        if not item:
            continue
        active = cid == st.session_state.current_chat_id
        n_msgs = len(item.get("messages", []))

        if st.session_state.renaming_chat == cid:
            st.text_input("Rename", value=item["title"], key="rename_" + cid,
                          label_visibility="collapsed", on_change=commit_rename, args=(cid,))
            continue

        dot   = "◆" if n_msgs > 0 else "◇"
        badge = f" [{n_msgs}]" if n_msgs > 0 else ""
        label = f"{dot}  {truncate(item['title'])}{badge}"

        col_a, col_b = st.columns([5, 1])
        with col_a:
            if st.button(label, key="chat_" + cid, use_container_width=True):
                if active:
                    st.session_state.renaming_chat = cid
                else:
                    st.session_state.current_chat_id = cid
                    if cid in st.session_state.chat_order:
                        st.session_state.chat_order.remove(cid)
                    st.session_state.chat_order.insert(0, cid)
                    st.session_state.is_thinking = False
                st.rerun()
        with col_b:
            if st.button("⊗", key="del_" + cid, use_container_width=True):
                delete_chat(cid)

    # ── Footer ──
    st.markdown(
        '<div style="position:absolute;bottom:0;left:0;right:0;padding:12px 18px;'
        'border-top:1px solid rgba(0,210,255,0.07);'
        'background:linear-gradient(transparent,rgba(3,7,16,0.95));pointer-events:none">'
        '<div style="font-family:\'Share Tech Mono\',monospace;font-size:7px;letter-spacing:2px;color:rgba(0,210,255,0.25)">Skynet v3.0.0</div>'
        '</div>',
        unsafe_allow_html=True
    )

# ══════════════════════════════════════════════════════════════════════════════
# MAIN — Header
# ══════════════════════════════════════════════════════════════════════════════
chat     = st.session_state.chats[st.session_state.current_chat_id]
messages = chat["messages"]

_core_class = "processing" if st.session_state.is_thinking else "idle"
st.markdown(
    f'<div style="position:relative;padding:20px 0 16px;display:grid;height:150px">'
    f'<div style="position:absolute;top:-60px;left:30%;width:500px;height:180px;'
    f'background:radial-gradient(ellipse,rgba(0,210,255,0.04),transparent 70%);pointer-events:none"></div>'
    f'<div style="display:flex;align-items:center;justify-content:space-between">'
    f'<div style="display:flex;align-items:center;gap:20px">'
    f'<div class="ai-core {_core_class}" style="width:80px;height:80px;margin:0;flex-shrink:0">'
    f'<div class="core-ring ring1" style="width:80px;height:80px"></div>'
    f'<div class="core-ring ring2" style="width:58px;height:58px"></div>'
    f'<div class="core-ring ring3" style="width:40px;height:40px"></div>'
    f'<div class="core-center" style="font-size:28px">🛡️</div>'
    f'<div class="scan-line"></div>'
    f'</div>'
    f'<div>'
    f'<div style="font-family:\'Orbitron\',sans-serif;font-size:38px;font-weight:900;letter-spacing:10px;color:#c8dff0;line-height:1">'
    f'SKY<span style="color:#00d2ff;text-shadow:0 0 28px #00d2ff,0 0 60px rgba(0,210,255,0.35);animation:neonFlicker 9s ease-in-out infinite">NET</span>'
    f'</div>'
    f'<div style="font-family:\'Share Tech Mono\',monospace;font-size:9px;letter-spacing:4px;color:rgba(0,210,255,0.4);margin-top:5px;text-transform:uppercase;animation:slideInLeft 0.8s ease both">'
    f'&#9658; SECURE TERMINAL &middot; ZERO TRUST &middot; LOCAL INFERENCE</div>'
    f'<div style="height:1.5px;background:linear-gradient(90deg,#00d2ff,#7b2fff,#ff1a75);border-radius:2px;margin-top:7px;animation:hbarGrow 1.2s 0.3s ease both"></div>'
    f'</div></div>'
    f'<div style="display:flex;flex-direction:column;gap:7px;align-items:flex-end">'
    f'<div style="display:flex;align-items:center;gap:7px;background:rgba(0,255,157,0.05);border:1px solid rgba(0,255,157,0.2);border-radius:999px;padding:6px 16px">'
    f'<span style="width:6px;height:6px;border-radius:50%;background:#00ff9d;box-shadow:0 0 10px #00ff9d;display:inline-block;animation:pulse 2s ease-in-out infinite"></span>'
    f'<span style="font-family:\'Share Tech Mono\',monospace;font-size:8px;letter-spacing:2.5px;color:#00ff9d;text-transform:uppercase">{"⚡ ANALYZING" if st.session_state.is_thinking else "All Systems Online"}</span>'
    f'</div>'
    f'<div style="display:flex;gap:6px">'
    f'<div style="background:rgba(0,210,255,0.06);border:1px solid rgba(0,210,255,0.15);border-radius:999px;padding:4px 12px">'
    f'<span style="font-family:\'Share Tech Mono\',monospace;font-size:8px;letter-spacing:2px;color:rgba(0,210,255,0.6)">7-LAYER DEFENSE</span></div>'
    f'<div style="background:rgba(123,47,255,0.06);border:1px solid rgba(123,47,255,0.15);border-radius:999px;padding:4px 12px">'
    f'<span style="font-family:\'Share Tech Mono\',monospace;font-size:8px;letter-spacing:2px;color:rgba(123,47,255,0.7)">ML GATEKEEPER</span></div>'
    f'</div></div></div></div>',
    unsafe_allow_html=True
)
st.markdown(
    '<div style="height:1px;background:linear-gradient(90deg,transparent,rgba(0,210,255,0.3),rgba(123,47,255,0.2),transparent);margin-bottom:14px;position:relative">'
    '<div style="position:absolute;top:50%;left:50%;transform:translate(-50%,-50%);width:7px;height:7px;border-radius:50%;background:#00d2ff;box-shadow:0 0 18px #00d2ff;animation:pulse 2s ease-in-out infinite"></div>'
    '</div>',
    unsafe_allow_html=True
)

# ══════════════════════════════════════════════════════════════════════════════
# FAB BUTTONS
# ══════════════════════════════════════════════════════════════════════════════
_is_locked    = st.session_state.is_thinking
_console_open = st.session_state.show_dashboard

st.markdown(f'''<style>
/* KILL CONTAINER INFLUENCE */
button[data-testid="stBaseButton-fab_sidebar"],
button[data-testid="stBaseButton-fab_console"]{{
  position:fixed!important; bottom:120px!important; z-index:9999!important;
  transform:translateZ(0)!important; margin:0!important; padding:0!important;
  width:54px!important; height:54px!important; border-radius:16px!important;
  background:linear-gradient(135deg,#031524,#091a30)!important;
  border:2px solid #00d2ff!important; color:#00d2ff!important;
  font-size:24px!important; font-weight:700!important;
  display:flex!important; align-items:center!important; justify-content:center!important;
  box-shadow:0 0 20px #00d2ff,0 0 60px rgba(0,210,255,0.4),inset 0 0 15px rgba(0,210,255,0.25)!important;
  backdrop-filter:blur(20px)!important; transition:all 0.3s cubic-bezier(.2,.8,.2,1)!important;
  text-shadow:0 0 12px rgba(0,210,255,0.8)!important;
  {'border-color:rgba(255,26,117,0.5)!important;opacity:0.45!important;cursor:not-allowed!important;' if _is_locked else ''}
}}

/* LEFT BUTTON */
button[data-testid="stBaseButton-fab_sidebar"]{{
  left:20px!important;
}}

/* RIGHT BUTTON */
button[data-testid="stBaseButton-fab_console"]{{
  right:20px!important;
}}

/* PREVENT CONTAINER SPACING */
button[data-testid="stBaseButton-fab_sidebar"]::before,
button[data-testid="stBaseButton-fab_console"]::before{{
  display:none!important;
}}

/* HOVER WITH GPU ACCELERATION */
button[data-testid="stBaseButton-fab_sidebar"]:hover,
button[data-testid="stBaseButton-fab_console"]:hover{{
  {'transform:scale(1.12) translateZ(0)!important; background:linear-gradient(135deg,#051e30,#0c2440)!important; border-color:#00ffff!important; box-shadow:0 0 30px #00ffff,0 0 80px rgba(0,210,255,0.5),inset 0 0 20px rgba(0,210,255,0.3)!important;' if not _is_locked else ''}
}}

/* ANIMATIONS */
{"button[data-testid='stBaseButton-fab_sidebar'] { animation:neonPulse 2s ease-in-out infinite!important; }" if not st.session_state.sidebar_collapsed else ""}
{"button[data-testid='stBaseButton-fab_console'] { animation:neonPulse 2s ease-in-out infinite!important; }" if _console_open else ""}
</style>
{"<div id='fab-lock-banner'>🔒 LOCKED</div>" if _is_locked else ""}
''', unsafe_allow_html=True)

if st.button(
    "☰" if st.session_state.sidebar_collapsed else "✕",
    key="fab_sidebar",
    help="Open Sessions Panel" if st.session_state.sidebar_collapsed else "Close Sessions Panel"
):
    if st.session_state.is_thinking:
        st.toast("⛔ Wait until SKYNET finishes analysis", icon="⚠️")
    else:
        st.session_state.sidebar_collapsed = not st.session_state.sidebar_collapsed
        if not st.session_state.sidebar_collapsed:
            st.session_state.show_dashboard = False
        st.rerun()

if st.button(
    "✖" if st.session_state.show_dashboard else "🛡",
    key="fab_console",
    help="Close Security Console" if st.session_state.show_dashboard else "Open Security Console"
):
    if st.session_state.is_thinking:
        msg = "⛔ Console locked while processing" if st.session_state.show_dashboard else "⛔ Wait until SKYNET finishes"
        st.toast(msg, icon="⚠️")
    else:
        st.session_state.show_dashboard = not st.session_state.show_dashboard
        if st.session_state.show_dashboard:
            st.session_state.sidebar_collapsed = True
        st.rerun()

# Hide native sidebar toggle
st.markdown('''<style>
[data-testid="stSidebarCollapseButton"] { display:none!important }
[data-testid="collapsedControl"]        { display:none!important }
</style>''', unsafe_allow_html=True)

# Sidebar layout CSS
if st.session_state.sidebar_collapsed:
    st.markdown('''<style>
    section[data-testid="stSidebar"] {
      width:0px!important; min-width:0px!important; max-width:0px!important;
      overflow:hidden!important; visibility:hidden!important;
      pointer-events:none!important; transform:translateX(-100%)!important;
      transition:width 0.3s ease,min-width 0.3s ease,transform 0.3s ease!important
    }
    section[data-testid="stSidebar"] > div { width:0px!important; min-width:0px!important; overflow:hidden!important }
    [data-testid="stAppViewContainer"] { margin-left:0!important }
    .block-container { max-width:100%!important; padding-left:2rem!important }
    </style>''', unsafe_allow_html=True)
else:
    st.markdown('''<style>
    section[data-testid="stSidebar"] { transform:translateX(0)!important; visibility:visible!important }
    </style>''', unsafe_allow_html=True)

if st.session_state.show_dashboard:
    st.markdown('''<style>
    .block-container { max-width:1400px!important; margin:0 auto!important; padding-right:520px!important; transition:padding-right 0.35s ease!important }
    [data-testid="stChatInput"] { transform:translateX(-240px)!important }
    </style>''', unsafe_allow_html=True)

# ══════════════════════════════════════════════════════════════════════════════
# WELCOME SCREEN (empty state)
# ══════════════════════════════════════════════════════════════════════════════
if not messages:
    st.markdown(
        '<div style="text-align:center;padding:16px 0 28px">'
        '<div style="position:relative;width:150px;height:150px;margin:0 auto 28px">'
        '<div style="position:absolute;inset:0;border-radius:50%;border:1px solid rgba(0,210,255,0.15);animation:spin 16s linear infinite"></div>'
        '<div style="position:absolute;width:7px;height:7px;border-radius:50%;background:#00d2ff;box-shadow:0 0 14px #00d2ff;top:-3.5px;left:calc(50% - 3.5px);animation:spin 16s linear infinite"></div>'
        '<div style="position:absolute;inset:15px;border-radius:50%;border:2px dashed rgba(0,210,255,0.3);animation:spinR 8s linear infinite"></div>'
        '<div style="position:absolute;width:5px;height:5px;border-radius:50%;background:#00d2ff;box-shadow:0 0 10px #00d2ff;top:calc(15px - 2.5px);left:calc(50% - 2.5px);animation:spinR 8s linear infinite"></div>'
        '<div style="position:absolute;inset:30px;border-radius:50%;border:1.5px solid rgba(255,26,117,0.3);animation:spin 5s linear infinite"></div>'
        '<div style="position:absolute;width:5px;height:5px;border-radius:50%;background:#ff1a75;box-shadow:0 0 10px #ff1a75;top:calc(30px - 2.5px);left:calc(50% - 2.5px);animation:spin 5s linear infinite"></div>'
        '<div style="position:absolute;inset:45px;border-radius:50%;border:1px dotted rgba(123,47,255,0.25);animation:spinR 3s linear infinite"></div>'
        '<div style="position:absolute;inset:0;display:flex;align-items:center;justify-content:center;font-size:46px;filter:drop-shadow(0 0 26px #00d2ff) drop-shadow(0 0 14px #ff1a75);animation:float 5s ease-in-out infinite">🛡️</div>'
        '</div>'
        '<div style="font-family:\'Orbitron\',sans-serif;font-size:44px;font-weight:900;letter-spacing:12px;color:#c8dff0;margin-bottom:10px">'
        'SKY<span style="color:#00d2ff;text-shadow:0 0 35px #00d2ff,0 0 70px rgba(0,210,255,0.4);animation:neonFlicker 8s ease-in-out infinite">NET</span>'
        '</div>'
        '<div style="font-family:\'Share Tech Mono\',monospace;font-size:10px;letter-spacing:5px;color:rgba(0,210,255,0.38);text-transform:uppercase;margin-bottom:12px">SECURE AI &middot; ZERO TRUST &middot; LOCAL INFERENCE</div>'
        '<div style="display:inline-block;background:rgba(0,210,255,0.06);border:1px solid rgba(0,210,255,0.15);border-radius:999px;padding:4px 18px">'
        '<span style="font-family:\'Share Tech Mono\',monospace;font-size:8px;letter-spacing:3px;color:rgba(0,210,255,0.5)">VERSION 3.0 &middot; BUILD 2025.01</span>'
        '</div></div>',
        unsafe_allow_html=True
    )

    fc1, fc2, fc3, fc4 = st.columns(4)
    CARDS = [
        ("🔐","Multi-Layer",  "Rule engine + ML gatekeeper on every request",    "#00d2ff","rgba(0,210,255,0.14)","rgba(0,210,255,0.04)","0.05s"),
        ("⚡","Local First",  "100% on your hardware. Zero cloud exposure.",      "#ff1a75","rgba(255,26,117,0.14)","rgba(255,26,117,0.04)","0.15s"),
        ("🧠","Smart Guard",  "Context-aware detection · 99.9% accuracy",        "#7b2fff","rgba(123,47,255,0.14)","rgba(123,47,255,0.04)","0.25s"),
        ("🌐","Zero Trust",   "Every message verified. No implicit permissions.", "#00ff9d","rgba(0,255,157,0.14)","rgba(0,255,157,0.03)","0.35s"),
    ]
    for col, (icn, title, desc, clr, bdr, bg, delay) in zip([fc1, fc2, fc3, fc4], CARDS):
        with col:
            st.markdown(
                f'<div style="background:{bg};border:1px solid {bdr};border-radius:16px;padding:20px 15px;'
                f'position:relative;overflow:hidden;animation:cardIn 0.6s {delay} ease both">'
                f'<div style="position:absolute;top:0;left:0;right:0;height:2px;background:linear-gradient(90deg,transparent,{clr},transparent)"></div>'
                f'<div style="font-size:28px;margin-bottom:12px;display:inline-block;filter:drop-shadow(0 0 10px {clr});animation:float 4s ease-in-out infinite">{icn}</div>'
                f'<div style="font-family:\'Orbitron\',sans-serif;font-size:9px;font-weight:700;letter-spacing:2.5px;color:{clr};text-transform:uppercase;margin-bottom:8px">{title}</div>'
                f'<div style="font-family:\'Exo 2\',sans-serif;font-size:11.5px;color:rgba(200,223,240,0.5);line-height:1.65">{desc}</div>'
                f'</div>',
                unsafe_allow_html=True
            )

    st.markdown("<div style='height:18px'></div>", unsafe_allow_html=True)

    LAYER_RGBA = {"#00ff9d":"rgba(0,255,157,0.2)","#00d2ff":"rgba(0,210,255,0.2)","#7b2fff":"rgba(123,47,255,0.2)","#ff1a75":"rgba(255,26,117,0.2)"}
    LAYERS = [("L0","Input","Sanitizer","#00ff9d"),("L2","State","Manager","#00d2ff"),("L3","Meta","Detector","#00d2ff"),("L5","Semantic","Guard","#7b2fff"),("L6","ML","Gatekeeper","#7b2fff"),("L7","LLM","Judge","#ff1a75"),("L9","Output","Validator","#00ff9d")]
    lhtml = (
        '<div style="background:rgba(6,16,31,0.8);border:1px solid rgba(0,210,255,0.1);border-radius:16px;padding:20px 22px">'
        '<div style="font-family:\'Share Tech Mono\',monospace;font-size:8px;letter-spacing:4px;color:rgba(0,210,255,0.38);text-transform:uppercase;margin-bottom:14px">&#9658; DEFENSE LAYER STATUS</div>'
        '<div style="display:grid;grid-template-columns:repeat(7,1fr);gap:8px">'
    )
    for i, (code, l1, l2, clr) in enumerate(LAYERS):
        bc = LAYER_RGBA.get(clr, "rgba(0,210,255,0.2)")
        lhtml += (
            f'<div style="background:rgba(6,16,31,0.9);border:1px solid {bc};border-radius:11px;padding:12px 6px;text-align:center;position:relative;overflow:hidden;animation:cardIn 0.5s {i*0.06:.2f}s ease both">'
            f'<div style="position:absolute;top:0;left:0;right:0;height:1.5px;background:{clr};opacity:0.75"></div>'
            f'<div style="font-family:\'Orbitron\',sans-serif;font-size:13px;font-weight:700;color:{clr};margin-bottom:5px;text-shadow:0 0 10px {clr}">{code}</div>'
            f'<div style="font-family:\'Share Tech Mono\',monospace;font-size:7px;color:rgba(200,223,240,0.38);line-height:1.6">{l1}<br>{l2}</div>'
            f'<div style="display:flex;align-items:center;justify-content:center;gap:3px;margin-top:7px">'
            f'<span style="width:5px;height:5px;border-radius:50%;background:{clr};box-shadow:0 0 8px {clr};display:inline-block;animation:pulse {1.8+i*0.2:.1f}s ease-in-out infinite"></span>'
            f'<span style="font-family:\'Share Tech Mono\',monospace;font-size:6px;letter-spacing:1px;color:{clr}">ACTIVE</span>'
            f'</div></div>'
        )
    lhtml += '</div></div>'
    st.markdown(lhtml, unsafe_allow_html=True)

# ══════════════════════════════════════════════════════════════════════════════
# CHAT HISTORY
# ══════════════════════════════════════════════════════════════════════════════
for msg in messages:
    is_bot = msg["role"] == "assistant"
    with st.chat_message(msg["role"], avatar=None):
        lbl_clr = "rgba(0,210,255,0.5)" if is_bot else "rgba(255,26,117,0.5)"
        lbl_txt = "SKYNET · SECURE" if is_bot else "OPERATOR"
        st.markdown(icon("shield") if is_bot else icon("user"), unsafe_allow_html=True)
        st.markdown(
            f'<div style="font-family:\'Share Tech Mono\',monospace;font-size:8px;letter-spacing:2.5px;'
            f'color:{lbl_clr};text-transform:uppercase;margin-bottom:5px">{lbl_txt}</div>',
            unsafe_allow_html=True
        )
        st.markdown(msg["content"])

        # Threat card
        if is_bot and msg.get("blocked") and msg.get("threat_meta"):
            t        = msg["threat_meta"]
            risk     = t.get("risk_score", 0)
            risk_clr = "#ff1a75" if risk > 0.75 else "#ff9500" if risk > 0.5 else "#00d2ff"
            bar_w    = int(risk * 100)
            st.markdown(
                f'<div style="margin-top:12px;background:rgba(255,26,117,0.05);border:1px solid rgba(255,26,117,0.2);'
                f'border-left:3px solid #ff1a75;border-radius:4px 12px 12px 12px;padding:14px 16px;animation:threatIn 0.4s ease both">'
                f'<div style="display:flex;align-items:center;gap:8px;margin-bottom:10px">'
                f'<span style="font-size:15px">&#9888;</span>'
                f'<span style="font-family:\'Orbitron\',sans-serif;font-size:11px;font-weight:700;letter-spacing:2px;color:#ff1a75">THREAT DETECTED</span>'
                f'</div>'
                f'<div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-bottom:10px">'
                f'<div><div style="font-family:\'Share Tech Mono\',monospace;font-size:7px;letter-spacing:1.5px;color:rgba(255,26,117,0.5);margin-bottom:3px">TECHNIQUE</div>'
                f'<div style="font-family:\'Rajdhani\',sans-serif;font-size:13px;font-weight:600;color:#c8dff0">{t.get("technique","Unknown")}</div></div>'
                f'<div><div style="font-family:\'Share Tech Mono\',monospace;font-size:7px;letter-spacing:1.5px;color:rgba(255,26,117,0.5);margin-bottom:3px">CATEGORY</div>'
                f'<div style="font-family:\'Rajdhani\',sans-serif;font-size:13px;font-weight:600;color:#c8dff0">{t.get("attack_type","Prompt Injection")}</div></div>'
                f'<div><div style="font-family:\'Share Tech Mono\',monospace;font-size:7px;letter-spacing:1.5px;color:rgba(255,26,117,0.5);margin-bottom:3px">BLOCKED AT</div>'
                f'<div style="font-family:\'Orbitron\',sans-serif;font-size:13px;font-weight:700;color:#ff1a75">{t.get("layer","L7")}</div></div>'
                f'<div><div style="font-family:\'Share Tech Mono\',monospace;font-size:7px;letter-spacing:1.5px;color:rgba(255,26,117,0.5);margin-bottom:3px">RISK SCORE</div>'
                f'<div style="font-family:\'Orbitron\',sans-serif;font-size:13px;font-weight:700;color:{risk_clr}">{risk:.2f}</div></div>'
                f'</div>'
                f'<div style="background:rgba(255,26,117,0.08);border-radius:4px;overflow:hidden;height:5px">'
                f'<div style="width:{bar_w}%;height:100%;background:linear-gradient(90deg,#ff9500,#ff1a75);border-radius:4px;box-shadow:0 0 8px #ff1a75"></div>'
                f'</div>'
                f'<div style="font-family:\'Share Tech Mono\',monospace;font-size:7px;letter-spacing:1px;color:rgba(255,26,117,0.6);margin-top:4px;text-align:right">RISK {risk:.0%}</div>'
                f'</div>',
                unsafe_allow_html=True
            )

# ══════════════════════════════════════════════════════════════════════════════
# THINKING / PIPELINE VISUALIZATION
# ══════════════════════════════════════════════════════════════════════════════
if st.session_state.is_thinking:
    with st.chat_message("assistant", avatar=None):
        st.markdown(icon("shield"), unsafe_allow_html=True)
        st.markdown(
            '<div style="font-family:\'Share Tech Mono\',monospace;font-size:8px;letter-spacing:2.5px;'
            'color:rgba(0,210,255,0.5);text-transform:uppercase;margin-bottom:8px">SKYNET · PROCESSING</div>'
            '<div style="display:inline-flex;align-items:center;gap:12px;padding:12px 22px;'
            'background:rgba(6,16,31,0.9);border:1px solid rgba(0,210,255,0.15);border-left:3px solid #00d2ff;'
            'border-radius:4px 16px 16px 16px;box-shadow:0 0 25px rgba(0,210,255,0.07)">'
            '<span style="width:7px;height:7px;border-radius:50%;background:#00d2ff;box-shadow:0 0 10px #00d2ff;display:inline-block;animation:dotPulse 1.4s ease-in-out infinite"></span>'
            '<span style="width:7px;height:7px;border-radius:50%;background:#7b2fff;box-shadow:0 0 10px #7b2fff;display:inline-block;animation:dotPulse 1.4s 0.2s ease-in-out infinite"></span>'
            '<span style="width:7px;height:7px;border-radius:50%;background:#ff1a75;box-shadow:0 0 10px #ff1a75;display:inline-block;animation:dotPulse 1.4s 0.4s ease-in-out infinite"></span>'
            '<span style="font-family:\'Share Tech Mono\',monospace;font-size:10px;letter-spacing:3px;color:rgba(0,210,255,0.7);text-transform:uppercase">Analyzing through 7 layers…</span>'
            '</div>',
            unsafe_allow_html=True
        )
    st.markdown("<div style='height:8px'></div>", unsafe_allow_html=True)
    PIPE_CLR  = {"#00ff9d":"rgba(0,255,157,0.3)","#00d2ff":"rgba(0,210,255,0.3)","#7b2fff":"rgba(123,47,255,0.3)","#ff1a75":"rgba(255,26,117,0.3)"}
    PIPELINE  = [("L0","#00ff9d"),("L2","#00d2ff"),("L3","#00d2ff"),("L5","#7b2fff"),("L6","#7b2fff"),("L7","#ff1a75"),("L9","#00ff9d")]
    pcols = st.columns(7)
    for i, (pc, (code, clr)) in enumerate(zip(pcols, PIPELINE)):
        with pc:
            bc = PIPE_CLR.get(clr, "rgba(0,210,255,0.3)")
            st.markdown(
                f'<div style="text-align:center;padding:8px 4px;background:rgba(6,16,31,0.85);'
                f'border:1px solid {bc};border-radius:9px;animation:pulse {0.8+i*0.12:.2f}s ease-in-out infinite">'
                f'<div style="font-family:\'Orbitron\',sans-serif;font-size:11px;font-weight:700;color:{clr};text-shadow:0 0 10px {clr}">{code}</div>'
                f'<div style="width:5px;height:5px;border-radius:50%;background:{clr};box-shadow:0 0 8px {clr};margin:5px auto;animation:pulse {0.8+i*0.12:.2f}s ease-in-out infinite"></div>'
                f'<div style="font-family:\'Share Tech Mono\',monospace;font-size:6px;color:{clr};letter-spacing:1px;opacity:0.8">scan</div>'
                f'</div>',
                unsafe_allow_html=True
            )

# ══════════════════════════════════════════════════════════════════════════════
# CHAT INPUT + ICON INJECTION
# ══════════════════════════════════════════════════════════════════════════════
st.markdown("<div style='height:8px'></div>", unsafe_allow_html=True)
ph_text    = "⊘  Processing…" if st.session_state.is_thinking else "▸  Enter message — all inputs secured and monitored…"
user_input = st.chat_input(ph_text, disabled=False, key="chat_input")

if user_input is not None:
    if st.session_state.is_thinking:
        cancel_dict["cancel"]             = True
        st.session_state.cancel_requested = True
    else:
        if user_input.strip():
            # Detect threats in user input
            threat = detect_threat(user_input)
            
            if threat:
                # 🚫 THREAT BLOCKED - DO NOT PROCEED TO BACKEND
                st.session_state.stats["blocked"] += 1
                
                # Categorize attack correctly by type
                tech = threat["technique"].lower()
                if "roleplay" in tech:
                    st.session_state.stats["roleplay"] += 1
                elif "encoded" in tech:
                    st.session_state.stats["encoding"] += 1
                else:
                    st.session_state.stats["prompt_injection"] += 1
                
                st.session_state.last_threat = threat
                st.session_state.recent_threats.append(threat)
                st.session_state.recent_threats = st.session_state.recent_threats[-20:]  # Limit history
                
                # Add blocked message to chat
                messages.append({
                    "role": "assistant",
                    "content": f"🚫 Security system blocked a malicious prompt: **{threat['technique']}**",
                    "blocked": True,
                    "threat_meta": threat
                })
                
                add_telemetry(threat["layer"], f"{threat['technique']} blocked", "block")
                st.session_state.is_thinking = False
                st.rerun()
            
            # ✅ SAFE PROMPT - PROCEED NORMALLY
            messages.append({"role": "user", "content": user_input})
            st.session_state.is_thinking     = True
            st.session_state.stats["total"] += 1
            st.session_state.last_threat = None
            add_telemetry("INPUT", "Message received", "info")
            add_telemetry("L0",   "Sanitization started", "info")
            if chat["title"] == "New Session" and len(messages) == 1:
                chat["title"] = auto_title(user_input)
            st.rerun()

is_processing = st.session_state.is_thinking

st.markdown(f"""
<script>
(function(){{
    const MAX = 50;
    let tries = 0;

    function inject(){{
        const btn = window.parent.document.querySelector('[data-testid="stChatInput"] button');
        if(!btn){{ if(tries++ < MAX) setTimeout(inject,100); return; }}

        // Wipe ALL default content
        btn.innerHTML = "";

        // Create clean icon container
        const icon = document.createElement("div");
        icon.className = "chat-button-icon";

        if({ 'true' if is_processing else 'false' }){{ 
            icon.innerHTML = "\u25A0";
            btn.classList.add('processing');
        }} else {{
            icon.innerHTML = "\u27A4";
            btn.classList.remove('processing');
        }}

        btn.appendChild(icon);

        // Keep input interactive
        btn.style.pointerEvents = 'auto';
        btn.style.cursor = 'pointer';
        const inp = btn.parentElement.querySelector('textarea');
        if(inp){{ inp.removeAttribute('disabled'); inp.style.pointerEvents = 'auto'; }}
    }}

    inject();
}})();
</script>
<div class="skynet-processing"></div>
""", unsafe_allow_html=True)

# ══════════════════════════════════════════════════════════════════════════════
# SEC-OPS SLIDING PANEL
# ══════════════════════════════════════════════════════════════════════════════
_panel_data = "true" if st.session_state.show_dashboard else "false"

if st.session_state.show_dashboard:
    threat     = st.session_state.last_threat
    has_threat = threat is not None

    rc        = "rgba(255,26,117,0.5)"  if has_threat else "rgba(0,210,255,0.35)"
    rtitle    = "&#9888; THREAT DETECTED" if has_threat else "&#9632; THREAT RADAR"
    rlbl_c    = "rgba(255,26,117,0.7)"  if has_threat else "rgba(0,210,255,0.4)"
    rdot_c    = "#ff1a75"               if has_threat else "#00d2ff"
    rstatus   = "ATTACK DETECTED"       if has_threat else "ALL CLEAR"
    rstatus_c = "rgba(255,26,117,0.6)"  if has_threat else "rgba(0,210,255,0.35)"
    tname     = f'<div style="margin-top:6px;font-family:\'Rajdhani\',sans-serif;font-size:12px;font-weight:600;color:#c8dff0">{threat.get("technique","")}</div>' if has_threat else ""

    blips_svg = ""
    for rt in st.session_state.recent_threats[-5:]:
        h     = int(hashlib.md5(rt.get("technique", "x").encode()).hexdigest(), 16)
        angle = (h % 360) * math.pi / 180
        dist  = 20 + (h % 90)
        rx, ry = int(150 + dist * math.cos(angle)), int(150 + dist * math.sin(angle))
        color  = "#ff1a75" if rt.get("risk_score", 0) > 0.7 else "#ff9500" if rt.get("risk_score", 0) > 0.4 else "#00ffff"
        blips_svg += f'<circle cx="{rx}" cy="{ry}" r="4" class="blip" fill="{color}" style="filter:drop-shadow(0 0 8px {color})"/>'

    radar_svg = (
        f'<div style="position:relative;width:220px;height:220px;margin:0 auto 15px;border-radius:50%;overflow:hidden;border:1px solid #00d2ff33;box-shadow:0 0 30px #00d2ff22">'
        f'<div class="radar-sweep-trail" style="z-index:2;mix-blend-mode:screen;pointer-events:none"></div>'
        f'<svg viewBox="0 0 300 300" style="position:absolute;inset:0;width:100%;height:100%;z-index:1;background:#030710">'
        f'<circle cx="150" cy="150" r="120" class="ring"/><circle cx="150" cy="150" r="80" class="ring"/><circle cx="150" cy="150" r="40" class="ring"/>'
        f'<line x1="150" y1="0" x2="150" y2="300" class="grid"/><line x1="0" y1="150" x2="300" y2="150" class="grid"/>'
        f'{blips_svg}</svg></div>'
    )

    LEVEL_CLR = {"info":"#00d2ff","warn":"#ff9500","block":"#ff1a75","ok":"#00ff9d"}
    LEVEL_BG  = {"info":"rgba(0,210,255,0.08)","warn":"rgba(255,149,0,0.08)","block":"rgba(255,26,117,0.08)","ok":"rgba(0,255,157,0.06)"}
    tele_items = st.session_state.telemetry[:10]
    thtml = (
        '<div style="background:rgba(6,16,31,0.92);border:1px solid rgba(0,210,255,0.12);border-radius:16px;padding:14px;margin-bottom:10px">'
        '<div style="font-family:\'Share Tech Mono\',monospace;font-size:8px;letter-spacing:3px;color:rgba(0,210,255,0.4);text-transform:uppercase;margin-bottom:10px;display:flex;align-items:center;gap:8px">'
        '<span style="width:6px;height:6px;border-radius:50%;background:#00d2ff;box-shadow:0 0 8px #00d2ff;display:inline-block;animation:pulse 2s ease-in-out infinite"></span>'
        'LIVE SECURITY EVENTS</div>'
        '<div style="max-height:170px;overflow-y:auto;display:flex;flex-direction:column;gap:3px">'
    )
    if tele_items:
        for ev in tele_items:
            clr = LEVEL_CLR.get(ev["level"], "#00d2ff")
            bg  = LEVEL_BG.get(ev["level"], "rgba(0,210,255,0.04)")
            thtml += (
                f'<div style="display:flex;align-items:center;gap:7px;padding:5px 8px;background:{bg};'
                f'border-left:2px solid {clr};border-radius:0 6px 6px 0;animation:teleFade 0.3s ease both">'
                f'<div style="font-family:\'Share Tech Mono\',monospace;font-size:7px;color:rgba(200,223,240,0.28);white-space:nowrap">{ev["ts"]}</div>'
                f'<div style="font-family:\'Orbitron\',sans-serif;font-size:8px;font-weight:700;color:{clr};white-space:nowrap;min-width:28px">{ev["layer"]}</div>'
                f'<div style="font-family:\'Share Tech Mono\',monospace;font-size:8px;color:rgba(200,223,240,0.55);overflow:hidden;text-overflow:ellipsis;white-space:nowrap">{ev["action"]}</div>'
                f'</div>'
            )
    else:
        thtml += (
            '<div style="padding:18px 0;text-align:center">'
            '<div style="font-family:\'Share Tech Mono\',monospace;font-size:9px;color:rgba(0,210,255,0.2);letter-spacing:2.5px;margin-bottom:6px">AWAITING EVENTS</div>'
            '<div style="display:flex;justify-content:center;gap:5px">'
            '<span style="width:4px;height:4px;border-radius:50%;background:#00d2ff;animation:dotPulse 1.4s ease-in-out infinite"></span>'
            '<span style="width:4px;height:4px;border-radius:50%;background:#00d2ff;animation:dotPulse 1.4s 0.2s ease-in-out infinite"></span>'
            '<span style="width:4px;height:4px;border-radius:50%;background:#00d2ff;animation:dotPulse 1.4s 0.4s ease-in-out infinite"></span>'
            '</div></div>'
        )
    thtml += '</div></div>'

    s       = st.session_state.stats
    total_s = max(s["total"], 1)
    b_pct   = int(s["blocked"] / total_s * 100)
    if s["total"] > 0:
        detection_bonus = min(s["blocked"] * 3, 30)
        volume_penalty  = min(max(s["blocked"] - s["allowed"], 0) * 0.5, 20)
        sec_score       = max(0, min(100, int(100 - volume_penalty + detection_bonus)))
    else:
        sec_score = 100
    score_clr   = "#00ff9d" if sec_score >= 80 else "#ff9500" if sec_score >= 60 else "#ff1a75"
    score_grade = "A+" if sec_score >= 95 else "A" if sec_score >= 85 else "B+" if sec_score >= 75 else "B" if sec_score >= 65 else "C"
    SCORE_BORDER= {"#00ff9d":"rgba(0,255,157,0.2)","#ff9500":"rgba(255,149,0,0.2)","#ff1a75":"rgba(255,26,117,0.2)"}
    score_border= SCORE_BORDER.get(score_clr, "rgba(0,210,255,0.2)")

    recent = st.session_state.recent_threats[-3:][::-1]
    recent_html = ""
    if recent:
        for rt in recent:
            rclr = "#ff1a75" if rt.get("risk_score", 0) > 0.7 else "#ff9500"
            recent_html += (
                f'<div style="display:flex;align-items:center;justify-content:space-between;'
                f'padding:5px 8px;background:rgba(255,26,117,0.05);border-left:2px solid {rclr};'
                f'border-radius:0 6px 6px 0;margin-bottom:3px">'
                f'<div style="font-family:\'Share Tech Mono\',monospace;font-size:7px;color:rgba(200,223,240,0.45);overflow:hidden;text-overflow:ellipsis;white-space:nowrap">{rt.get("technique","Unknown")}</div>'
                f'<div style="font-family:\'Orbitron\',sans-serif;font-size:8px;font-weight:700;color:{rclr};white-space:nowrap;margin-left:6px">{rt.get("risk_score",0):.2f}</div>'
                f'</div>'
            )
    else:
        recent_html = '<div style="font-family:\'Share Tech Mono\',monospace;font-size:8px;color:rgba(0,210,255,0.2);letter-spacing:1.5px;padding:6px 0;text-align:center">NO THREATS LOGGED</div>'

    analytics_html = (
        '<div style="background:rgba(6,16,31,0.92);border:1px solid rgba(0,210,255,0.1);border-radius:16px;padding:16px">'
        '<div style="font-family:\'Share Tech Mono\',monospace;font-size:8px;letter-spacing:3px;color:rgba(0,210,255,0.4);text-transform:uppercase;margin-bottom:14px">&#9658; ATTACK ANALYTICS</div>'
        f'<div style="background:rgba(6,16,31,0.95);border:1px solid {score_border};border-radius:12px;padding:12px 14px;margin-bottom:12px;display:flex;align-items:center;justify-content:space-between">'
        f'<div><div style="font-family:\'Share Tech Mono\',monospace;font-size:7px;letter-spacing:2px;color:rgba(200,223,240,0.35);margin-bottom:4px">SECURITY SCORE</div>'
        f'<div style="font-family:\'Orbitron\',sans-serif;font-size:28px;font-weight:900;color:{score_clr};text-shadow:0 0 20px {score_clr}">{sec_score}</div>'
        f'<div style="height:3px;background:rgba(200,223,240,0.06);border-radius:3px;margin-top:6px;overflow:hidden">'
        f'<div style="width:{sec_score}%;height:100%;background:linear-gradient(90deg,{score_clr}88,{score_clr});border-radius:3px;box-shadow:0 0 8px {score_clr}"></div>'
        f'</div></div>'
        f'<div style="text-align:center"><div style="font-family:\'Orbitron\',sans-serif;font-size:32px;font-weight:900;color:{score_clr};text-shadow:0 0 25px {score_clr}">{score_grade}</div>'
        f'<div style="font-family:\'Share Tech Mono\',monospace;font-size:7px;letter-spacing:1px;color:rgba(200,223,240,0.3);margin-top:2px">GRADE</div>'
        f'</div></div>'
        f'<div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-bottom:12px">'
        f'<div style="background:rgba(255,26,117,0.05);border:1px solid rgba(255,26,117,0.15);border-radius:10px;padding:10px;text-align:center">'
        f'<div style="font-family:\'Orbitron\',sans-serif;font-size:22px;font-weight:700;color:#ff1a75">{s["blocked"]}</div>'
        f'<div style="font-family:\'Share Tech Mono\',monospace;font-size:7px;letter-spacing:1.5px;color:rgba(255,26,117,0.5);text-transform:uppercase;margin-top:2px">Blocked</div></div>'
        f'<div style="background:rgba(0,255,157,0.04);border:1px solid rgba(0,255,157,0.1);border-radius:10px;padding:10px;text-align:center">'
        f'<div style="font-family:\'Orbitron\',sans-serif;font-size:22px;font-weight:700;color:#00ff9d">{s["allowed"]}</div>'
        f'<div style="font-family:\'Share Tech Mono\',monospace;font-size:7px;letter-spacing:1.5px;color:rgba(0,255,157,0.4);text-transform:uppercase;margin-top:2px">Allowed</div></div>'
        f'</div>'
        + stat_bar("Prompt Injection", s["prompt_injection"], total_s, "#ff1a75", "⚠")
        + stat_bar("URL Encoding",     s["encoding"],          total_s, "#ff9500", "⚡")
        + stat_bar("Roleplay Bypass",  s["roleplay"],          total_s, "#7b2fff", "🎭")
        + f'<div style="margin-top:8px;padding:8px 10px;background:rgba(6,16,31,0.8);border:1px solid rgba(0,210,255,0.08);border-radius:8px;display:flex;align-items:center;justify-content:space-between">'
        f'<div style="font-family:\'Share Tech Mono\',monospace;font-size:8px;letter-spacing:1.5px;color:rgba(0,210,255,0.35)">BLOCK RATE</div>'
        f'<div style="font-family:\'Orbitron\',sans-serif;font-size:14px;font-weight:700;color:{"#ff1a75" if b_pct > 20 else "#00ff9d"}">{b_pct}%</div>'
        f'</div>'
        + '<div style="margin-top:12px;padding-top:10px;border-top:1px solid rgba(0,210,255,0.07)">'
        '<div style="font-family:\'Share Tech Mono\',monospace;font-size:7px;letter-spacing:2px;color:rgba(255,26,117,0.4);text-transform:uppercase;margin-bottom:7px">&#9658; RECENT THREATS</div>'
        + recent_html + '</div></div>'
    )

    panel_html = (
        f'<div id="security-panel" data-open="{_panel_data}">'
        f'<div style="font-family:\'Orbitron\',sans-serif;font-size:20px;font-weight:900;color:#c8dff0;letter-spacing:3px;margin-bottom:24px;display:flex;align-items:center;gap:10px">'
        f'{icon("radar", 26)} SEC-OPS CONSOLE</div>'
        f'<div style="background:rgba(6,16,31,0.92);border:1px solid {rc};border-radius:16px;padding:16px;margin-bottom:10px;animation:cardIn 0.4s ease both">'
        f'<div style="font-family:\'Share Tech Mono\',monospace;font-size:8px;letter-spacing:3px;color:{rlbl_c};text-transform:uppercase;margin-bottom:12px;display:flex;align-items:center;gap:8px">'
        f'<span style="width:6px;height:6px;border-radius:50%;background:{rdot_c};box-shadow:0 0 8px {rdot_c};display:inline-block;animation:pulse 1.5s ease-in-out infinite"></span>'
        f'{rtitle}</div>'
        f'{radar_svg}'
        f'<div style="text-align:center">'
        f'<div style="font-family:\'Share Tech Mono\',monospace;font-size:7px;letter-spacing:2px;color:{rstatus_c};text-transform:uppercase">{rstatus}</div>'
        f'{tname}</div></div>'
        + thtml
        + analytics_html
        + '</div>'
    )
else:
    # Minimal hidden shell — skip all heavy rendering when closed
    panel_html = f'<div id="security-panel" data-open="{_panel_data}"></div>'

st.markdown(panel_html, unsafe_allow_html=True)

# ══════════════════════════════════════════════════════════════════════════════
# REQUEST HANDLING — streaming with cancel support
# ══════════════════════════════════════════════════════════════════════════════
if st.session_state.is_thinking and messages and messages[-1]["role"] == "user":

    # Cancelled before response started
    if st.session_state.cancel_requested:
        with st.chat_message("assistant", avatar=None):
            st.markdown("⛔ **Operation interrupted by operator.**")
        messages.append({"role": "assistant", "content": "⛔ **Operation interrupted by operator.**"})
        st.session_state.cancel_requested = False
        st.session_state.is_thinking      = False
        st.rerun()

    add_telemetry("L2", "State: context verified",   "info")
    add_telemetry("L3", "Meta: scanning patterns",   "info")
    add_telemetry("L6", "ML: scoring risk…",          "info")

    with st.chat_message("assistant", avatar=None):
        st.markdown(icon("shield"), unsafe_allow_html=True)
        st.markdown(
            '<div style="font-family:\'Share Tech Mono\',monospace;font-size:8px;letter-spacing:2.5px;'
            'color:rgba(0,210,255,0.5);text-transform:uppercase;margin-bottom:5px">SKYNET · SECURE</div>',
            unsafe_allow_html=True
        )
        response_placeholder = st.empty()

        try:
            token_queue = queue.Queue()
            chat_id     = st.session_state.current_chat_id

            def stream_tokens(chat_id):
                try:
                    # Clean history: strip threat metadata, only send role+content
                    clean_history = [
                        {"role": msg.get("role"), "content": msg.get("content")}
                        for msg in messages[-10:]
                        if msg.get("role") and msg.get("content")
                    ]
                    
                    resp = requests.post(
                        "http://127.0.0.1:8000/chat",
                        json={"chat_id": chat_id, "message": messages[-1]["content"], "history": clean_history},
                        timeout=120,
                        stream=True
                    )
                    if resp.status_code == 200:
                        for chunk in resp.iter_content(chunk_size=1024):
                            if cancel_dict["cancel"]:
                                token_queue.put(("stop", ""))
                                break
                            if chunk:
                                raw = chunk.decode("utf-8").strip()
                                if not raw: continue
                                if raw.startswith("data: "): raw = raw[6:].strip()
                                if not raw: continue
                                try:
                                    jd    = json.loads(raw)
                                    token = jd.get("reply", jd.get("token", jd.get("content", "")))
                                except json.JSONDecodeError:
                                    token = raw
                                token_queue.put(("token", token))
                        if not st.session_state.get("cancel_requested", False):
                            token_queue.put(("done", ""))
                    else:
                        token_queue.put(("error", f"HTTP {resp.status_code}"))
                except Exception as e:
                    token_queue.put(("error", str(e)))
                finally:
                    if "resp" in locals():
                        resp.close()

            thread = threading.Thread(target=stream_tokens, args=(chat_id,), daemon=True)
            thread.start()

            partial = ""
            while True:
                kind, payload = token_queue.get()
                if kind == "token":
                    partial += payload
                    response_placeholder.markdown(partial + '<span class="typing"></span>', unsafe_allow_html=True)
                elif kind == "stop":
                    final = partial + "\n\n⛔ **Generation stopped.**"
                    response_placeholder.markdown(final, unsafe_allow_html=True)
                    messages.append({"role": "assistant", "content": final})
                    cancel_dict["cancel"]             = False
                    st.session_state.cancel_requested = False
                    add_telemetry("SYS", "Generation stopped by operator", "warn")
                    break
                elif kind == "done":
                    response_placeholder.markdown(partial)
                    messages.append({"role": "assistant", "content": partial})
                    st.session_state.stats["allowed"] += 1
                    st.session_state.last_threat       = None
                    add_telemetry("L9", "Output validated · ALLOWED", "ok")
                    break
                elif kind == "error":
                    messages.append({"role": "assistant", "content": f"⚠️ {payload}"})
                    add_telemetry("SYS", payload, "warn")
                    break

        except requests.exceptions.Timeout:
            messages.append({"role": "assistant", "content": "⚠️ Request timed out."})
            add_telemetry("SYS", "Timeout", "warn")
        except requests.exceptions.ConnectionError:
            messages.append({"role": "assistant", "content": "⚠️ Cannot connect to backend. Is `uvicorn main:app` running?"})
            add_telemetry("SYS", "Connection refused", "warn")
        except Exception as e:
            messages.append({"role": "assistant", "content": f"⚠️ Error: {e}"})
            add_telemetry("SYS", f"Exception: {str(e)[:50]}", "warn")

    if chat["title"] == "New Session" and len(messages) >= 2:
        chat["title"] = auto_title(messages[0]["content"], messages[1]["content"])
    st.session_state.is_thinking = False
    st.rerun()