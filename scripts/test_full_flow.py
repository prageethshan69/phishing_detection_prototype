"""
Test full analysis flow with explanations
"""
import sys
from pathlib import Path

sys.path.append(str(Path(__file__).parent.parent / "src"))

from src.unified.detection_engine import UnifiedDetectionEngine


def test():
    print("=" * 70)
    print("TESTING FULL ANALYSIS FLOW")
    print("=" * 70)

    engine = UnifiedDetectionEngine()

    # Check if explainer is initialized
    print(f"\nDetailedExplainer initialized: {engine.detailed_explainer is not None}")

    if not engine.detailed_explainer:
        print("⚠️ WARNING: DetailedExplainer is None!")
        print("Explanations will use fallback text.")

    # Test email
    test_email = {
        'gmail_id': 'test_flow_123',
        'sender': 'security@paypal.com',
        'subject': 'URGENT: Verify your account',
        'body': 'Your account will be suspended. Click here to verify immediately.',
        'urls': ['https://paypal-verify.com'],
        'timestamp': '2025-11-02T14:00:00'
    }

    print("\nAnalyzing test email...")
    result = engine.analyze_email('test_user', test_email)

    print("\n" + "=" * 70)
    print("RESULT:")
    print("=" * 70)
    print(f"Prediction: {result.ai_prediction}")
    print(f"Risk Score: {result.final_risk_score:.1%}")
    print(f"Threat Level: {result.final_threat_level.value}")

    print("\n" + "=" * 70)
    print("EXPLANATION:")
    print("=" * 70)
    print(result.explanation_summary)

    print("\n" + "=" * 70)
    print("RECOMMENDATION:")
    print("=" * 70)
    print(result.recommendation)

    print("\n" + "=" * 70)
    print("SUMMARY:")
    print("=" * 70)
    print(f"Explanation length: {len(result.explanation_summary)} chars")
    print(f"Recommendation length: {len(result.recommendation)} chars")

    if len(result.explanation_summary) > 100:
        print("✓ Detailed explanation generated successfully")
    else:
        print("✗ Only fallback explanation generated")


if __name__ == "__main__":
    test()