"""
Test the integration of trained models with the detection engine
"""
import sys
from pathlib import Path

sys.path.append(str(Path(__file__).parent.parent / "src"))

from src.unified.detection_engine import UnifiedDetectionEngine


def test_integration():
    """Test trained model integration"""

    print("=== Testing Trained Model Integration ===\n")

    # Initialize engine (will load trained models)
    print("1. Initializing detection engine...")
    engine = UnifiedDetectionEngine()

    if engine.ensemble:
        print("✓ Trained ensemble loaded successfully")
        print(f"  Models: {list(engine.ensemble.models.keys())}")
    else:
        print("⚠️ Using heuristic fallback")

    # Test emails
    test_emails = [
        {
            'name': 'Classic PayPal Phishing',
            'gmail_id': 'test_001',
            'sender': 'security@paypal-verify.com',
            'subject': 'URGENT: Verify Your Account Within 24 Hours',
            'body': 'Dear Customer, We have detected unusual activity. Verify immediately or account will be suspended.',
            'urls': ['http://paypal-verify.com/login'],
            'timestamp': '2025-10-31T12:00:00'
        },
        {
            'name': 'Legitimate Amazon Order',
            'gmail_id': 'test_002',
            'sender': 'auto-confirm@amazon.com',
            'subject': 'Your Amazon.com order has shipped',
            'body': 'Hello, Your order #123-456 has shipped. Track your package using the link below.',
            'urls': ['https://www.amazon.com/track/123456'],
            'timestamp': '2025-10-31T13:00:00'
        }
    ]

    print("\n2. Testing email analysis...\n")

    for email in test_emails:
        print(f"{'=' * 70}")
        print(f"Testing: {email['name']}")
        print(f"{'=' * 70}")

        result = engine.analyze_email('test_user', email)

        print(f"From: {email['sender']}")
        print(f"Subject: {email['subject']}")
        print(f"\nPrediction: {result.ai_prediction.upper()}")
        print(f"Risk Score: {result.final_risk_score:.1%}")
        print(f"Confidence: {result.ai_confidence:.1%}")
        print(f"Threat Level: {result.final_threat_level.value}")

        if result.ai_model_contributions:
            print(f"\nModel Contributions:")
            for model, score in result.ai_model_contributions.items():
                print(f"  {model}: {score:.3f}")

        print(f"\nProcessing Time: {result.processing_time:.3f}s")
        print()

    print("=" * 70)
    print("✅ Integration test complete!")
    print("=" * 70)


if __name__ == "__main__":
    test_integration()