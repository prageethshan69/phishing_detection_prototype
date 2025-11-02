"""
Test explanation generation
"""
import sys
from pathlib import Path

sys.path.append(str(Path(__file__).parent.parent / "src"))

from src.explainability.detailed_explainer import DetailedExplainer


def test():
    explainer = DetailedExplainer()

    # Test email data
    email_data = {
        'gmail_id': 'test123',
        'sender': 'security@paypal-verify.tk',
        'subject': 'URGENT: Verify Your Account',
        'body': 'Your account will be suspended. Click here immediately.',
        'urls': ['http://fake-paypal.tk']
    }

    # Test analysis result
    analysis_result = {
        'ai_prediction': 'phishing',
        'ai_confidence': 0.96,
        'final_risk_score': 0.87,
        'sender_reputation': 0.1,
        'has_high_risk_patterns': True,
        'risk_factors': [
            '🚨 URGENT: Contains 3 urgency keywords',
            '🚨 FINANCIAL: Contains 4 financial terms',
            '🚨 CRITICAL: Urgency + Financial combination',
            '🚨 Suspicious sender domain'
        ],
        'model_contributions': {
            'random_forest': 0.32,
            'gradient_boosting': 0.35,
            'logistic_regression': 0.31
        },
        'behavioral_anomalies': ['New sender'],
        'behavioral_risk_score': 0.4,
        'base_risk_score': 0.67,
        'risk_boost': 0.50
    }

    print("=" * 70)
    print("TESTING EXPLANATION GENERATION")
    print("=" * 70)

    # Generate explanation
    explanation = explainer.generate_detailed_explanation(email_data, analysis_result)

    print("\n💡 DETAILED ANALYSIS:")
    print(explanation)

    print("\n" + "=" * 70)

    # Generate recommendation
    recommendation = explainer.generate_recommendation(email_data, analysis_result)

    print("\n⚠️ RECOMMENDED ACTION:")
    print(recommendation)

    print("\n" + "=" * 70)


if __name__ == "__main__":
    test()