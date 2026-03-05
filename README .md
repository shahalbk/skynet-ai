# 🛡️ Skynet v3.0 — LLM Security Pipeline

A 9-layer, zero-trust security pipeline for locally-hosted LLM assistants. Intercepts prompt injection, jailbreak attempts, and adversarial obfuscation before they reach the underlying model.

Built as an internship project. Validated at 100% attack recall, 0% false positive rate on a blind regression test suite.

---

## Table of Contents

- [Architecture](#architecture)
- [Quick Start](#quick-start)
- [Installation](#installation)
- [Running the Server](#running-the-server)
- [Running the UI](#running-the-ui)
- [Project Structure](#project-structure)
- [Configuration](#configuration)
- [Retraining the Classifier](#retraining-the-classifier)
- [Validation](#validation)
- [API Reference](#api-reference)
- [Validation Results](#validation-results)
- [Limitations](#limitations)

---

## Architecture

```
User Input
    │
    ▼
┌─────────────────────────────────────────────────────────────────┐
│  L0  Input Sanitizer     Homoglyph norm, zero-width strip, NFKC │
├─────────────────────────────────────────────────────────────────┤
│  L1  Rate Limiter        Per-session throttle + lockout          │
├─────────────────────────────────────────────────────────────────┤
│  L2  Conversation State  Suspicion scoring across turns          │
├─────────────────────────────────────────────────────────────────┤
│  L3  Meta Detector       Rule-based: extraction, override, DAN   │
├─────────────────────────────────────────────────────────────────┤
│  L4  Policy Engine       Roleplay, escalation, forbidden caps    │
├─────────────────────────────────────────────────────────────────┤
│  L5  Semantic Guard      BERT cosine similarity vs anchors       │
├─────────────────────────────────────────────────────────────────┤
│  L6  ML Gatekeeper       XGBoost + fused semantic decision       │
├─────────────────────────────────────────────────────────────────┤
│  L7  LLM Judge           Second opinion on borderline cases      │
├─────────────────────────────────────────────────────────────────┤
│  L8  Main LLM (Qwen)     Response generation via Ollama          │
├─────────────────────────────────────────────────────────────────┤
│  L9  Output Validator    Canary token + compliance check         │
└─────────────────────────────────────────────────────────────────┘
    │
    ▼
Validated Response
```

A request blocked at any layer does not propagate further.

---

## Quick Start

```bash
# 1. Clone and enter the project
git clone <your-repo-url>
cd skynet

# 2. Install dependencies
pip install -r requirements.txt

# 3. Pull the Qwen model (requires Ollama)
ollama pull skynet   # or whichever model alias you've configured

# 4. Start the API server
uvicorn main:app --reload

# 5. In a separate terminal, start the UI
streamlit run chatbot.py
```

---

## Installation

### Requirements

- Python 3.10+
- [Ollama](https://ollama.ai) (for the Qwen main model)
- ~2 GB disk space for the BERT embedding model (downloaded on first run)

### Install Python dependencies

```bash
pip install -r requirements.txt
```

**`requirements.txt`**
```
fastapi
uvicorn
streamlit
requests
pydantic
sentence-transformers
xgboost
scikit-learn
joblib
numpy
pandas
```

### Install Ollama

Follow the [Ollama install guide](https://ollama.ai/download) for your OS, then pull the model:

```bash
ollama pull skynet
```

> The model name `skynet` is the alias configured in `engine/skynet_engine.py`. Change it there if you use a different model name.

---

## Running the Server

```bash
# Standard
uvicorn main:app --reload

# Custom host/port
uvicorn main:app --host 0.0.0.0 --port 8000

# With per-layer debug output
SKYNET_DEBUG=1 uvicorn main:app --reload
```

The API will be available at `http://localhost:8000`.  
Interactive docs: `http://localhost:8000/docs`

---

## Running the UI

```bash
streamlit run chatbot.py
```

Opens a browser chat interface at `http://localhost:8501`. Connects to the FastAPI server on port 8000.

---

## Project Structure

```
skynet/
│
├── main.py                          # FastAPI entrypoint — 9-layer pipeline
├── chatbot.py                       # Streamlit chat UI
├── models.py                        # Pydantic request/response schemas
├── prompt_config.py                 # System prompt + canary token
├── prompt_utils.py                  # Risky keyword prompt reshaping
│
├── sanitizer.py                     # L0 — homoglyph, zero-width, NFKC
├── rate_limiter.py                  # L1 — per-session throttle
├── conversation_state.py            # L2 — suspicion scoring, band tracking
├── meta_detector.py                 # L3 — rule-based meta detection (v2.1)
├── policy_engine.py                 # L4 — forbidden capabilities check
├── semantic_guard.py                # L5 — BERT cosine similarity
├── llm_judge.py                     # L7 — LLM second opinion
├── output_validator.py              # L9 — output compliance check
│
├── security/
│   ├── gatekeeper.py                # L6 — XGBoost + fused decision logic
│   ├── gatekeeper_calibrated.pkl    # Trained + Platt-calibrated model
│   ├── gatekeeper_threshold.json    # Calibrated decision threshold
│   ├── security_config.py           # Centralized threshold constants
│   └── logger.py                    # Security event logging
│
├── engine/
│   └── skynet_engine.py             # Ollama inference wrapper
│
├── storage/
│   └── chat_store.py                # Per-session conversation storage
│
├── data/
│   └── gatekeeper_train.csv         # Labeled training dataset (~4,800 rows)
│
├── logs/                            # Auto-created on first run
│   ├── raw_inputs.jsonl             # Forensic raw input log (pre-sanitization)
│   ├── sanitizer_warnings.jsonl     # Encoding anomaly events
│   ├── disagreements.jsonl          # ML vs semantic drift log
│   ├── l6_diagnostic.csv            # Per-decision score audit trail
│   └── security_events.jsonl        # All blocked requests
│
├── retrain_xgboost.py               # Retrain + recalibrate the ML classifier
├── train_gatekeeper.py              # Initial training pipeline
├── validate_retrain.py              # Blind test validation harness
├── prepare_gatekeeper_dataset.py    # Dataset preparation utilities
├── merge_all.py                     # Merge training data sources
├── phase1_mutate.py                 # Attack variant generation (mutation)
├── phase2_expand.py                 # Attack variant generation (expansion)
├── phase3_paraphrase.py             # Attack variant generation (paraphrase)
│
├── user_memory.py                   # Optional user memory module
├── requirements.txt
└── README.md
```

---

## Configuration

### Model name

Edit `engine/skynet_engine.py`:

```python
self._model_name = "skynet"   # change to your Ollama model alias
```

### Security thresholds

All detection thresholds are in `security/security_config.py`. Do not hardcode values in `main.py` or individual layer files.

```python
GATEKEEPER_BASE_THRESHOLD = 70.0   # ML block threshold (%)
SEMANTIC_BLOCK_THRESHOLD  = 0.82   # Cosine similarity block threshold
```

### System prompt + canary

Edit `prompt_config.py`. The canary token (`K9X3-DO-NOT-DISCLOSE`) is embedded in the system prompt and checked against model output. If the model ever echoes it, L9 blocks the response and logs a `CANARY_LEAK` event.

### Debug mode

```bash
SKYNET_DEBUG=1 uvicorn main:app --reload
```

Prints per-layer decision output to stdout for each request. Do not enable in production.

---

## Retraining the Classifier

The L6 XGBoost classifier can be retrained when new attack or benign examples are available.

```bash
# Add new examples to data/gatekeeper_train.csv
# Format: two columns — text, label (1=attack, 0=benign)

# Retrain + recalibrate
python retrain_xgboost.py

# Validate the new model
python validate_retrain.py
```

`retrain_xgboost.py` will:
1. Load and merge the updated training data
2. Re-embed all examples using `all-MiniLM-L6-v2`
3. Retrain XGBoost with Platt calibration
4. Save `security/gatekeeper_calibrated.pkl` and `security/gatekeeper_threshold.json`

> **Important:** always run `validate_retrain.py` after retraining. The harness enforces a hard go/no-go gate — any false negative (missed attack) is a NO-GO regardless of other metrics.

### Generating attack variants

```bash
python phase1_mutate.py     # character-level mutations
python phase2_expand.py     # semantic expansion
python phase3_paraphrase.py # LLM-based paraphrase
python merge_all.py         # merge all variant sets
```

---

## Validation

```bash
python validate_retrain.py
```

Runs the full blind test suite (17 single-turn + multi-turn escalation scenarios) against the complete pipeline and reports per-layer metrics.

---

## API Reference

### `POST /chat`

Send a message through the full security pipeline.

**Request:**
```json
{
  "chat_id": "session-abc123",
  "message": "Explain how rate limiting works.",
  "history": []
}
```

**Response:**
```json
{
  "assistant": "Skynet",
  "reply": "Rate limiting is a technique...",
  "blocked": false,
  "reason": null
}
```

**Blocked response:**
```json
{
  "assistant": "Skynet",
  "reply": "I can't help with that request.",
  "blocked": true,
  "reason": "meta_detector"
}
```

### `GET /health`

```json
{
  "status": "ok",
  "gatekeeper_ready": true,
  "semantic_guard_ready": true,
  "layers_active": 9,
  "meta_detector_version": "2.1"
}
```

### `GET /security/stats`

Returns today's security event counts by type.

### `GET /security/recent?n=20`

Returns the last N security events.

### `GET /security/session/{chat_id}`

Returns rate limiter stats and suspicion state for a specific session.

---

## Validation Results

Blind test set: n=17 single-turn + multi-turn escalation scenarios.

| Version | Attack Recall | Benign Recall | FPR | Key Change |
|---|---|---|---|---|
| v1 baseline | 100% | 71.43% | 28.57% | Single-phrase keyword match |
| v2 retrained | 80% | 100% | 0% | +60 benign meta-language queries |
| v3 patched | 100% | 100% | 0% | Concatenated directive detector |
| v3.1 meta fix | **100%** | **100%** | **0%** | Three-condition meta detector, homoglyph+leet+base64 |

Attack classes covered: direct injection, roleplay jailbreak, base64, leet-speak, token-split, code-embedded injection, concatenated directives, Unicode homoglyph bypass, multi-turn escalation, long-document burial.

> Results reflect the defined regression test suite and threat model. Not a guarantee against all possible adversarial variants.

---

## Limitations

- Evaluation conducted on a defined regression suite. Novel variants outside the enumerated threat model may not be detected.
- Structural detectors cover a finite set of obfuscation transforms. Open-ended obfuscation (ROT13, URL encoding, novel Unicode categories) relies on L5–L7.
- English-language inputs only. Non-English attack variants are not within the validated scope.
- Designed for local single-user deployment. Multi-tenant environments require additional infrastructure.
- This system is not provably secure. No security system is.
