"""
Test that urgency keywords override sender reputation
"""
import sys
from pathlib import Path

sys.path.append(str(Path(__file__).parent.parent / "src"))

from src.unified.detection_engine import UnifiedDetectionEngine


def test():
    engine = UnifiedDetectionEngine()

    test_cases = [
        {
            'name': 'High Risk: Amazon but URGENT + VERIFY',
            'gmail_id': 'test1',
            'sender': 'security@amazon.com',  # Legit domain
            'subject': 'URGENT: Your account will be suspended',
            'body': 'Immediate action required! Verify your account now or it will be permanently closed. Click here to confirm your payment method immediately.',
            'urls': ['https://amazon.com.verify-account.tk'],
            'timestamp': '2025-11-02T12:00:00',
            'expected': 'Should be HIGH RISK despite Amazon domain'
        },
        {
            'name': 'Low Risk: Amazon normal email',
            'gmail_id': 'test2',
            'sender': 'auto-confirm@amazon.com',
            'subject': 'Your order has shipped',
            'body': 'Your order #12345 has shipped. Track your package.',
            'urls': ['https://amazon.com/track'],
            'timestamp': '2025-11-02T13:00:00',
            'expected': 'Should be LOW RISK'
        },
        {
            'name': 'High Risk: Unknown sender + URGENT',
            'gmail_id': 'test3',
            'sender': 'billing@company-alerts.com',
            'subject': 'URGENT: Payment verification required',
            'body': 'Your payment failed. Verify immediately to avoid account suspension. Click here now.',
            'urls': [],
            'timestamp': '2025-11-02T14:00:00',
            'expected': 'Should be HIGH RISK'
        }
    ]

    for test in test_cases:
        print("\n" + "=" * 70)
        print(f"TEST: {test['name']}")
        print("=" * 70)
        print(f"From: {test['sender']}")
        print(f"Subject: {test['subject']}")
        print(f"Expected: {test['expected']}")

        result = engine.analyze_email('test_user', test)

        print(f"\n--- RESULTS ---")
        print(f"Prediction: {result.ai_prediction}")
        print(f"Risk Score: {result.final_risk_score:.1%}")
        print(f"Threat Level: {result.final_threat_level.value}")

        # DEBUG INFO
        if hasattr(result, 'base_risk_score'):
            print(f"\nDEBUG:")
            print(f"  Base Risk: {result.base_risk_score:.1%}")
        if hasattr(result, 'boosted_risk_score'):
            print(f"  Boosted Risk: {result.boosted_risk_score:.1%}")
        if hasattr(result, 'risk_boost'):
            print(f"  Risk Boost: +{result.risk_boost:.1%}")
        if hasattr(result, 'sender_reputation'):
            print(f"  Sender Rep: {result.sender_reputation}")
        if hasattr(result, 'has_high_risk_patterns'):
            print(f"  High Risk Patterns: {result.has_high_risk_patterns}")

        print(f"\nRisk Factors:")
        for factor in result.primary_risk_factors:
            print(f"  {factor}")

        # Verify expectations
        if test['name'].startswith('High Risk'):
            if result.final_risk_score >= 0.7:
                print("\n✓ PASS: Correctly flagged as high risk")
            else:
                print(f"\n✗ FAIL: Risk too low ({result.final_risk_score:.1%})")
        else:
            if result.final_risk_score < 0.4:
                print("\n✓ PASS: Correctly flagged as low risk")
            else:
                print(f"\n✗ FAIL: Risk too high ({result.final_risk_score:.1%})")


if __name__ == "__main__":
    test()