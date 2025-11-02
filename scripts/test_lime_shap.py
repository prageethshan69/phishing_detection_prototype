"""
Test LIME and SHAP explanations
"""
import sys
from pathlib import Path

sys.path.append(str(Path(__file__).parent.parent / "src"))

from src.unified.detection_engine import UnifiedDetectionEngine


def test_explanations():
    """Test LIME and SHAP explanations"""

    print("=== Testing LIME and SHAP Explanations ===\n")

    # Initialize engine
    engine = UnifiedDetectionEngine()

    # Check if explainability is available
    if engine.explainability_integrator and engine.explainability_integrator.model_explainer:
        print("✓ LIME/SHAP explainability available\n")
    else:
        print("❌ Explainability not initialized")
        print("Make sure trained models and training data exist")
        return

    # Test email
    test_email = {
        'gmail_id': 'test_lime_shap',
        'sender': 'security@paypal-verify.com',
        'subject': 'URGENT: Verify Your Account',
        'body': 'Dear Customer, Verify your account immediately to avoid suspension.',
        'urls': ['http://paypal-verify.com/login'],
        'timestamp': '2025-10-31T12:00:00'
    }

    print("Analyzing test email...")
    result = engine.analyze_email('test_user', test_email)

    print(f"\nPrediction: {result.ai_prediction}")
    print(f"Risk Score: {result.final_risk_score:.1%}\n")

    # Get features
    features = engine._extract_features_for_model(test_email)

    # Get ML explanations
    print("=" * 70)
    print("GENERATING ML EXPLANATIONS")
    print("=" * 70)

    explanations = engine.get_ml_explanation(features, method='both')

    # Display LIME
    if 'lime' in explanations and explanations['lime'].get('available'):
        print("\n" + "=" * 70)
        print("LIME EXPLANATION")
        print("=" * 70)
        print(explanations['lime']['explanation_text'])

    # Display SHAP
    if 'shap' in explanations and explanations['shap'].get('available'):
        print("\n" + "=" * 70)
        print("SHAP EXPLANATION")
        print("=" * 70)
        print(explanations['shap']['explanation_text'])

    print("\n" + "=" * 70)
    print("✅ Testing complete!")
    print("=" * 70)


if __name__ == "__main__":
    test_explanations()