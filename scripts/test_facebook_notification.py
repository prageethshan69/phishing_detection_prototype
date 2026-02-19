"""
Test Facebook notification classification
"""
import sys
from pathlib import Path

sys.path.append(str(Path(__file__).parent.parent / "src"))

from src.unified.detection_engine import UnifiedDetectionEngine


def test():
    engine = UnifiedDetectionEngine()

    # Your actual Facebook email
    test_email = {
        'gmail_id': 'test_fb',
        'sender': 'notification@facebookmail.com',
        'subject': "Lastest Movies2.0's post in අපි බැලූ චිත්‍රපට.... needs approval",
        'body': """View Post
        https://www.facebook.com/groups/...
        Hi Prageeth,
        Lastest Movies2.0's post in අපි බැලූ චිත්‍රපට.... needs approval.
        Thanks,
        The Facebook team""",
        'urls': ['https://www.facebook.com/groups/...'],
        'timestamp': '2025-11-02T15:00:00'
    }

    print("=" * 70)
    print("TESTING FACEBOOK GROUP NOTIFICATION")
    print("=" * 70)
    print(f"From: {test_email['sender']}")
    print(f"Subject: {test_email['subject']}")

    result = engine.analyze_email('test_user', test_email)

    print(f"\n--- RESULTS ---")
    print(f"Prediction: {result.ai_prediction}")
    print(f"Risk Score: {result.final_risk_score:.1%}")
    print(f"Threat Level: {result.final_threat_level.value}")

    if hasattr(result, 'sender_reputation'):
        print(f"Sender Reputation: {result.sender_reputation}")

    print(f"\nRisk Factors:")
    for factor in result.primary_risk_factors[:5]:
        print(f"  {factor}")

    print(f"\n{'=' * 70}")
    if result.final_risk_score < 0.3:
        print("✓ PASS: Correctly classified as low risk")
    else:
        print(f"✗ FAIL: Risk too high ({result.final_risk_score:.1%})")
    print(f"{'=' * 70}")


if __name__ == "__main__":
    test()