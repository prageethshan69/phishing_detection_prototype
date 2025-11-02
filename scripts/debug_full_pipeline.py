"""
Debug full detection pipeline with adjustments
"""
import sys
from pathlib import Path

sys.path.append(str(Path(__file__).parent.parent / "src"))

from src.unified.detection_engine import UnifiedDetectionEngine


def debug():
    engine = UnifiedDetectionEngine()

    test_emails = [
        {
            'name': 'Phishing (.tk domain)',
            'gmail_id': 'test1',
            'sender': 'security@paypal-verify.tk',
            'subject': 'URGENT: Verify Account',
            'body': 'Click here to verify your account immediately or it will be suspended.',
            'urls': ['http://fake-paypal.tk'],
            'timestamp': '2025-11-01T12:00:00'
        },
        {
            'name': 'Legitimate (Amazon)',
            'gmail_id': 'test2',
            'sender': 'auto-confirm@amazon.com',
            'subject': 'Your order has shipped',
            'body': 'Your order #12345 has been shipped. Track it here.',
            'urls': ['https://amazon.com/track'],
            'timestamp': '2025-11-01T13:00:00'
        },
        {
            'name': 'Legitimate (Facebook)',
            'gmail_id': 'test3',
            'sender': 'groupupdates@facebookmail.com',
            'subject': 'New post in your group',
            'body': 'Someone posted in your Facebook group. View the post now.',
            'urls': ['https://facebook.com/groups/123'],
            'timestamp': '2025-11-01T14:00:00'
        }
    ]

    for email in test_emails:
        print("\n" + "=" * 70)
        print(f"Testing: {email['name']}")
        print("=" * 70)
        print(f"From: {email['sender']}")
        print(f"Subject: {email['subject']}")

        # Run full analysis
        result = engine.analyze_email('test_user', email)

        print(f"\n--- RESULTS ---")
        print(f"AI Prediction: {result.ai_prediction}")
        print(f"AI Confidence: {result.ai_confidence:.2%}")
        print(f"Final Risk Score: {result.final_risk_score:.2%}")
        print(f"Threat Level: {result.final_threat_level.value}")

        if hasattr(result, 'base_risk_score'):
            print(f"\nBase Risk (before adjustment): {result.base_risk_score:.2%}")
            print(f"Final Risk (after adjustment): {result.final_risk_score:.2%}")

        print(f"\nRisk Factors:")
        for factor in result.primary_risk_factors[:5]:
            print(f"  • {factor}")


if __name__ == "__main__":
    debug()