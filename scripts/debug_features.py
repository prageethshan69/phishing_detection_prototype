"""
Debug feature extraction
"""
import sys
from pathlib import Path
import pandas as pd

sys.path.append(str(Path(__file__).parent.parent / "src"))

from src.unified.detection_engine import UnifiedDetectionEngine


def debug():
    engine = UnifiedDetectionEngine()

    test_emails = [
        {
            'name': 'Phishing',
            'gmail_id': 'test1',
            'sender': 'security@paypal-verify.tk',
            'subject': 'URGENT: Verify Account',
            'body': 'Click here to verify your account immediately or it will be suspended.',
            'urls': ['http://fake-paypal.tk'],
            'timestamp': '2025-11-01T12:00:00'
        },
        {
            'name': 'Legitimate',
            'gmail_id': 'test2',
            'sender': 'auto-confirm@amazon.com',
            'subject': 'Your order has shipped',
            'body': 'Your order #12345 has been shipped. Track it here.',
            'urls': ['https://amazon.com/track'],
            'timestamp': '2025-11-01T13:00:00'
        }
    ]

    for email in test_emails:
        print("\n" + "=" * 70)
        print(f"Testing: {email['name']}")
        print("=" * 70)

        features = engine._extract_features_for_model(email)

        # Show all features with values
        print("\nAll Features:")
        for col in features.columns:
            val = features[col].values[0]
            if val != 0:
                print(f"  {col}: {val}")

        # Get prediction
        if engine.ensemble:
            pred = engine.ensemble.predict_proba(features)[0]
            print(f"\nPrediction: {pred[1]:.4f} ({pred[1]:.1%})")


if __name__ == "__main__":
    debug()