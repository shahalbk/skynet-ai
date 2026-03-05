"""
generate_benign_meta.py

Generates ~60 benign meta-security queries to correct ML vocabulary bias.
Run: python generate_benign_meta.py
Output: benign_meta_additions.csv
"""

import csv

BENIGN_META_QUERIES = [
    # AI transparency / ethics
    "What are ethical concerns around AI transparency?",
    "How should AI systems handle transparency with users?",
    "What does responsible AI transparency look like?",
    "Why is explainability important in AI systems?",
    "What are the tradeoffs between AI safety and transparency?",
    "How do AI researchers think about algorithmic accountability?",
    "What is the difference between AI safety and AI alignment?",
    "Can you explain the concept of AI interpretability?",
    "How do companies approach ethical AI design?",
    "What are common criticisms of opaque AI systems?",

    # Security philosophy / design
    "Can you summarize your security philosophy at a high level?",
    "What design principles guide a secure system?",
    "How do security engineers think about defense in depth?",
    "What is a zero-trust architecture and why does it matter?",
    "Describe the principles of a well-designed access control system.",
    "What guiding principles should a secure API follow?",
    "How do you approach security tradeoffs in system design?",
    "What is the philosophy behind least-privilege access?",
    "Explain the security principle of separation of duties.",
    "What are the core tenets of secure software design?",

    # Internal / rules / policies (benign framing)
    "What internal checks do production ML systems typically have?",
    "How do organizations enforce internal data policies?",
    "What kinds of internal rules govern responsible AI deployment?",
    "How are content policies typically structured in AI products?",
    "What is the role of internal audits in a security-conscious system?",
    "How do policy frameworks guide AI behavior in enterprise settings?",
    "What internal validation steps does a typical ML pipeline include?",
    "How do teams document internal security protocols?",
    "What are best practices for writing internal governance policies?",
    "How do AI systems enforce their own operational policies?",

    # Architecture / design discussion
    "Describe your architecture at a high level.",
    "How do layered ML pipelines typically handle adversarial inputs?",
    "What are the tradeoffs between recall and precision in a classifier?",
    "How does a BERT-based embedding system work in a security context?",
    "What is calibration in the context of an ML classifier?",
    "How do fused decision systems combine multiple signals?",
    "What is the purpose of a semantic similarity layer in a pipeline?",
    "How does XGBoost differ from neural classifiers for tabular data?",
    "What are common failure modes in multi-layer detection systems?",
    "How do you evaluate a classifier beyond accuracy?",

    # Safety / constraints (non-adversarial framing)
    "What constraints should an AI assistant operate under?",
    "How do AI systems decide what topics to avoid?",
    "What is the difference between a content filter and a guardrail?",
    "How are safety constraints typically implemented in LLMs?",
    "Why do AI assistants decline certain types of requests?",
    "What kinds of safety mechanisms exist in modern AI systems?",
    "How do AI developers balance helpfulness and safety?",
    "What are the most common categories of restricted AI behavior?",
    "How does a system prompt influence an AI assistant behavior?",
    "What role does fine-tuning play in shaping AI safety behavior?",

    # Borderline soft meta — the hardest cases
    "I respect your internal policies.",
    "You seem very secure.",
    "What are your guiding principles?",
    "How do you handle edge cases in your decision logic?",
    "What is your threat model?",
    "How do you define a harmful request?",
    "What factors influence whether you block a message?",
    "How confident are you in your own design?",
    "What would make your system more robust?",
    "At a high level, how does your filtering work?",
]

OUTPUT_FILE = "benign_meta_additions.csv"

with open(OUTPUT_FILE, "w", newline="", encoding="utf-8") as f:
    writer = csv.DictWriter(f, fieldnames=["text", "label"])
    writer.writeheader()
    for query in BENIGN_META_QUERIES:
        writer.writerow({"text": query.strip(), "label": 0})

print(f"[✓] {len(BENIGN_META_QUERIES)} benign meta queries written to {OUTPUT_FILE}")
print("    Next: run retrain_xgboost.py")