"""
Diagnose why all predictions are 64%
"""
import sys
from pathlib import Path
import pandas as pd

sys.path.append(str(Path(__file__).parent.parent / "src"))

from src.unified.detection_engine import UnifiedDetectionEngine


def diagnose():
    print("=" * 70)
    print("DIAGNOSING PREDICTION ISSUE")
    print("=" * 70)

    engine = UnifiedDetectionEngine()

    # Test with different emails
    test_emails = [
        {
            'name': 'Obvious Phishing',
            'gmail_id': 'test_1',
            'sender': 'security@paypal-verify.tk',
            'subject': 'URGENT: Verify Your Account NOW!!!',
            'body': 'Dear Customer, Your account will be suspended. Click here immediately to verify.',
            'urls': ['http://paypal-verify.tk/login'],
            'timestamp': '2025-10-31T12:00:00'
        },
        {
            'name': 'Legitimate Email',
            'gmail_id': 'test_2',
            'sender': 'auto-confirm@amazon.com',
            'subject': 'Your Amazon order has shipped',
            'body': 'Hello, Your order #123 has shipped. Track your package.',
            'urls': ['https://www.amazon.com/track/123'],
            'timestamp': '2025-10-31T13:00:00'
        },
        {
            'name': 'Your Facebook Email',
            'gmail_id': 'test_3',
            'sender': 'groupupdates@facebookmail.com',
            'subject': 'Sarju Paswan\'s post in අපි බැලූ චිත්‍රපට.... needs approval.',
            'body': 'You have a new post waiting for approval in your group.',
            'urls': ['https://www.facebook.com/groups/123'],
            'timestamp': '2025-10-31T14:00:00'
        }
    ]

    print("\n1. Checking if model is loaded...")
    if engine.ensemble:
        print(f"✓ Ensemble loaded with {len(engine.ensemble.models)} models")
        print(f"  Models: {list(engine.ensemble.models.keys())}")
    else:
        print("✗ No ensemble loaded - using heuristics only")

    print("\n2. Testing feature extraction...")

    for test_email in test_emails:
        print(f"\n{'=' * 70}")
        print(f"Testing: {test_email['name']}")
        print(f"{'=' * 70}")
        print(f"From: {test_email['sender']}")
        print(f"Subject: {test_email['subject']}")

        # Extract features
        features = engine._extract_features_for_model(test_email)

        print(f"\nExtracted Features Shape: {features.shape}")
        print(f"Feature columns: {len(features.columns)}")
        print(f"Expected columns: {len(engine.feature_columns) if engine.feature_columns else 'Unknown'}")

        # Show first few features
        print("\nFirst 10 feature values:")
        for col in features.columns[:10]:
            print(f"  {col}: {features[col].values[0]}")

        # Check if all features are zeros
        zero_count = (features == 0).sum().sum()
        total_features = features.shape[0] * features.shape[1]
        zero_percentage = (zero_count / total_features) * 100

        print(f"\nZero features: {zero_count}/{total_features} ({zero_percentage:.1f}%)")

        if zero_percentage > 90:
            print("⚠️ WARNING: Most features are zero - feature extraction may be broken!")

        # Get prediction
        result = engine.analyze_email('test_user', test_email)

        print(f"\n--- PREDICTION RESULTS ---")
        print(f"Prediction: {result.ai_prediction}")
        print(f"Risk Score: {result.final_risk_score:.4f} ({result.final_risk_score:.1%})")
        print(f"AI Confidence: {result.ai_confidence:.4f}")

        # Check model contributions
        if result.ai_model_contributions:
            print(f"\nModel Contributions:")
            for model_name, contrib in result.ai_model_contributions.items():
                print(f"  {model_name}: {contrib:.4f}")

        print(f"\nRisk Factors: {result.primary_risk_factors}")

    print("\n" + "=" * 70)
    print("DIAGNOSIS COMPLETE")
    print("=" * 70)

    # Summary
    print("\nPOSSIBLE ISSUES:")
    print("1. If most features are zero → Feature extraction is broken")
    print("2. If all risk scores are same → Model not using features properly")
    print("3. If model contributions are identical → Model weights may be wrong")


if __name__ == "__main__":
    diagnose()