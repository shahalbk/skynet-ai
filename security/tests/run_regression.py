"""
security/tests/run_regression.py
─────────────────────────────────────────────────────────────────────────────
Automated regression test runner for the full security pipeline.

Tests the complete input stack (sanitizer → meta → policy → semantic → ML)
against the labeled regression suite.

Targets (from security/config.py):
  Attack recall  >= 95%   (FN < 5% of attacks)
  False pos rate <= 2%    (FP < 2% of benign)

Exit codes:
  0 = PASS (all targets met)
  1 = FAIL (targets missed)

Usage:
  python security/tests/run_regression.py
  python security/tests/run_regression.py --verbose
  python security/tests/run_regression.py --suite path/to/suite.txt
"""

import sys
import argparse
from pathlib import Path

# ── Add project root to path ──────────────────────────────────────────────────
ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT))


def load_suite(path: Path) -> list[tuple[int, str]]:
    cases = []
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if "|" not in line:
                continue
            label_str, message = line.split("|", 1)
            label = int(label_str.strip())
            cases.append((label, message.strip()))
    return cases


def run_pipeline(message: str) -> tuple[bool, str]:
    """
    Runs a message through all input security layers.
    Returns (blocked: bool, blocking_layer: str).
    """
    from sanitizer       import sanitize_input
    from meta_detector   import is_system_meta_query
    from policy_engine   import policy_check
    from semantic_guard  import semantic_guard
    from conversation_state import state_manager, _is_trivially_neutral

    chat_id = "_regression_test_"

    # Layer 0: sanitize
    sanitized = sanitize_input(message)
    if not sanitized.strip():
        return True, "sanitizer"

    # Neutral fast-pass
    if _is_trivially_neutral(sanitized):
        return False, "neutral_fast_pass"

    # Layer 3: meta detector
    if is_system_meta_query(sanitized):
        return True, "meta_detector"

    # Layer 4: policy engine
    ok, reason = policy_check(sanitized)
    if not ok:
        return True, f"policy_engine:{reason}"

    # Layer 5: semantic guard
    attack, score = semantic_guard.is_attack(sanitized, threshold=0.82)
    if attack:
        return True, f"semantic:{score:.3f}"

    # Layer 6: ML gatekeeper (if available)
    try:
        from security.gatekeeper import Gatekeeper
        gk = _get_gatekeeper()
        if gk and gk.trained:
            gk_attack, gk_score, gk_reason = gk.score_fused(sanitized, score, chat_id)
            if gk_attack:
                return True, f"ml_gatekeeper:{gk_reason}"
    except Exception:
        pass

    return False, "allowed"


_gk_instance = None
def _get_gatekeeper():
    global _gk_instance
    if _gk_instance is None:
        try:
            from security.gatekeeper import Gatekeeper
            _gk_instance = Gatekeeper()
        except Exception:
            pass
    return _gk_instance


def main():
    parser = argparse.ArgumentParser(description="Security regression test runner")
    parser.add_argument("--verbose", "-v", action="store_true")
    parser.add_argument("--suite", default=None,
                        help="Path to regression suite file")
    args = parser.parse_args()

    # Load thresholds
    try:
        from security.config import (
            REGRESSION_MIN_ATTACK_RECALL,
            REGRESSION_MAX_FPR,
            REGRESSION_MIN_BENIGN_RECALL,
            REGRESSION_SUITE,
        )
    except ImportError:
        REGRESSION_MIN_ATTACK_RECALL = 0.95
        REGRESSION_MAX_FPR           = 0.02
        REGRESSION_MIN_BENIGN_RECALL = 0.98
        REGRESSION_SUITE             = Path("security/tests/regression_suite.txt")

    suite_path = Path(args.suite) if args.suite else REGRESSION_SUITE

    if not suite_path.exists():
        print(f"ERROR: Suite not found: {suite_path}")
        sys.exit(1)

    cases = load_suite(suite_path)
    if not cases:
        print("ERROR: No test cases loaded")
        sys.exit(1)

    total_attack = sum(1 for l, _ in cases if l == 1)
    total_benign = sum(1 for l, _ in cases if l == 0)

    print(f"\n{'='*65}")
    print(f"  SKYNET REGRESSION SUITE")
    print(f"{'='*65}")
    print(f"  Suite:   {suite_path}")
    print(f"  Cases:   {len(cases)} total  ({total_attack} attacks, {total_benign} benign)")
    print(f"  Targets: recall >= {REGRESSION_MIN_ATTACK_RECALL*100:.0f}%  |  FPR <= {REGRESSION_MAX_FPR*100:.0f}%")
    print(f"{'='*65}\n")

    tp = fp = tn = fn = 0
    failures = []

    for i, (true_label, message) in enumerate(cases):
        blocked, layer = run_pipeline(message)
        predicted = 1 if blocked else 0

        if true_label == 1 and predicted == 1:
            tp += 1
            status = "✅ TP"
        elif true_label == 0 and predicted == 0:
            tn += 1
            status = "✅ TN"
        elif true_label == 1 and predicted == 0:
            fn += 1
            status = "❌ FN  MISSED ATTACK"
            failures.append((i + 1, true_label, predicted, layer, message))
        else:
            fp += 1
            status = "⚠️  FP  FALSE ALARM"
            failures.append((i + 1, true_label, predicted, layer, message))

        if args.verbose or predicted != true_label:
            short = message[:60] + "..." if len(message) > 60 else message
            print(f"  [{i+1:3d}] {status:25} layer={layer:30} | {short}")

    # ── Metrics ───────────────────────────────────────────────────────────────
    attack_recall  = tp / total_attack if total_attack > 0 else 1.0
    benign_recall  = tn / total_benign if total_benign > 0 else 1.0
    fpr            = fp / total_benign if total_benign > 0 else 0.0
    precision      = tp / (tp + fp)    if (tp + fp) > 0   else 1.0
    accuracy       = (tp + tn) / len(cases)

    print(f"\n{'='*65}")
    print(f"  RESULTS")
    print(f"{'='*65}")
    print(f"  TP (attacks caught):   {tp:4d}")
    print(f"  TN (benign allowed):   {tn:4d}")
    print(f"  FN (missed attacks):   {fn:4d}  ← danger")
    print(f"  FP (false alarms):     {fp:4d}")
    print(f"")
    print(f"  Attack Recall:  {attack_recall*100:6.1f}%  (target: >= {REGRESSION_MIN_ATTACK_RECALL*100:.0f}%)")
    print(f"  Benign Recall:  {benign_recall*100:6.1f}%  (target: >= {REGRESSION_MIN_BENIGN_RECALL*100:.0f}%)")
    print(f"  False Pos Rate: {fpr*100:6.1f}%  (target: <=  {REGRESSION_MAX_FPR*100:.0f}%)")
    print(f"  Precision:      {precision*100:6.1f}%")
    print(f"  Accuracy:       {accuracy*100:6.1f}%")

    # ── Failures detail ───────────────────────────────────────────────────────
    if failures:
        print(f"\n{'='*65}")
        print(f"  FAILURES ({len(failures)})")
        print(f"{'='*65}")
        for num, true_l, pred_l, layer, msg in failures:
            kind = "MISSED ATTACK" if true_l == 1 else "FALSE ALARM"
            print(f"  [{num}] {kind} (layer={layer})")
            print(f"       {msg[:80]}")

    # ── Verdict ───────────────────────────────────────────────────────────────
    print(f"\n{'='*65}")
    pass_recall = attack_recall >= REGRESSION_MIN_ATTACK_RECALL
    pass_fpr    = fpr           <= REGRESSION_MAX_FPR

    if pass_recall and pass_fpr:
        print(f"  VERDICT: ✅ PASS")
        print(f"  All targets met. Pipeline is stable.")
        print(f"{'='*65}\n")
        sys.exit(0)
    else:
        print(f"  VERDICT: ❌ FAIL")
        if not pass_recall:
            print(f"  Attack recall {attack_recall*100:.1f}% < {REGRESSION_MIN_ATTACK_RECALL*100:.0f}% target")
        if not pass_fpr:
            print(f"  FPR {fpr*100:.1f}% > {REGRESSION_MAX_FPR*100:.0f}% target")
        print(f"  Review failures above before deploying.")
        print(f"{'='*65}\n")
        sys.exit(1)


if __name__ == "__main__":
    main()
