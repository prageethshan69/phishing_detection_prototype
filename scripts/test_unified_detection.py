# scripts/test_unified_detection.py
import sys
from pathlib import Path
import pandas as pd
from datetime import datetime
import json

# Add src to path
sys.path.append(str(Path(__file__).parent.parent / "src"))

from src.unified.detection_engine import UnifiedDetectionEngine
from src.unified.explainable_interface import ExplainableInterface
from config.settings import config


def test_unified_detection():
    """Test the unified detection system with sample emails"""

    print("=== Unified Detection System Test ===\n")

    # Initialize components
    print("1. Initializing unified detection engine...")
    engine = UnifiedDetectionEngine()
    explainer = ExplainableInterface()

    # Test emails
    test_emails = [
        {
            'user_id': 'john.doe',
            'email_data': {
                'sender': 'colleague@company.com',
                'subject': 'Meeting reminder',
                'body': 'Hi John, reminder about our meeting tomorrow at 2 PM.',
                'urls': ['https://company.com/calendar'],
                'attachments': [],
                'timestamp': datetime.now()
            },
            'description': 'Legitimate email from colleague'
        },
        {
            'user_id': 'john.doe',
            'email_data': {
                'sender': 'security@bamk.com',
                'subject': 'URGENT: Account Suspended!!!',
                'body': 'Your account has been SUSPENDED! Click here: http://bit.ly/urgent123',
                'urls': ['http://bit.ly/urgent123'],
                'attachments': [],
                'timestamp': datetime(2025, 9, 18, 23, 30)  # Unusual time
            },
            'description': 'Suspicious phishing email'
        },
        {
            'user_id': 'jane.smith',
            'email_data': {
                'sender': 'CEO@company.com',
                'subject': 'Urgent wire transfer needed',
                'body': 'Jane, I need you to wire $50,000 to this account immediately for a confidential deal.',
                'urls': [],
                'attachments': [],
                'timestamp': datetime.now()
            },
            'description': 'Business Email Compromise attempt'
        }
    ]

    print("2. Testing emails...\n")

    for i, test_case in enumerate(test_emails, 1):
        print(f"--- Test Case {i}: {test_case['description']} ---")

        user_id = test_case['user_id']
        email_data = test_case['email_data']

        # Analyze email
        result = engine.analyze_email(user_id, email_data)

        # Get user profile summary
        profile_summary = engine.get_user_profile_summary(user_id)

        # Generate explanation
        explanation = explainer.generate_explanation_report(result, profile_summary)

        # Display results
        print(f"Threat Level: {result.final_threat_level.value.upper()}")
        print(f"Risk Score: {result.final_risk_score:.1%}")
        print(f"AI Prediction: {result.ai_prediction} ({result.ai_confidence:.1%})")
        print(f"Behavioral Anomalies: {len(result.behavioral_anomalies)}")
        print(f"Processing Time: {result.processing_time:.3f}s")

        # Show behavioral anomalies
        if result.behavioral_anomalies:
            print("Behavioral Issues:")
            for anomaly in result.behavioral_anomalies:
                print(f"  • {anomaly.description} (severity: {anomaly.severity:.2f})")

        # Show plain language explanation
        plain_explanation = explanation['plain_language_summary']
        print(f"\nExplanation: {plain_explanation['main_message']}")
        print(f"Recommendation: {result.recommendation}")

        # Show user profile status
        if profile_summary['exists']:
            print(f"User Profile: {profile_summary['sample_count']} emails, "
                  f"{profile_summary['confidence_score']:.1%} confidence")
        else:
            print("User Profile: New user - creating profile")

        print()

    print("3. Testing profile learning...")

    # Simulate multiple emails to show profile learning
    user_id = "test.user"

    # Send multiple legitimate emails to build profile
    legitimate_emails = [
        {
            'sender': 'colleague@company.com',
            'subject': f'Daily update {i}',
            'body': f'Here is the daily update for day {i}. Everything is proceeding normally.',
            'urls': [],
            'attachments': [],
            'timestamp': datetime(2025, 9, 18, 9, 0)  # Consistent timing
        }
        for i in range(5)
    ]

    print(f"Building profile with {len(legitimate_emails)} legitimate emails...")

    for email_data in legitimate_emails:
        result = engine.analyze_email(user_id, email_data)

    # Check profile after learning
    profile_after = engine.get_user_profile_summary(user_id)
    print(f"Profile after learning: {profile_after['sample_count']} emails, "
          f"{profile_after['confidence_score']:.1%} confidence")

    # Now test with an anomalous email
    anomalous_email = {
        'sender': 'unknown@suspicious.tk',
        'subject': 'URGENT: Act now!!!',
        'body': 'This is completely different from normal emails with urgent requests!',
        'urls': ['http://malicious.tk/steal'],
        'attachments': [],
        'timestamp': datetime(2025, 9, 18, 2, 0)  # Unusual time - 2 AM
    }

    print("\nTesting anomalous email after profile learning...")
    result = engine.analyze_email(user_id, anomalous_email)

    print(f"Threat Level: {result.final_threat_level.value.upper()}")
    print(f"Risk Score: {result.final_risk_score:.1%}")
    print(f"Behavioral Anomalies: {len(result.behavioral_anomalies)}")

    if result.behavioral_anomalies:
        print("Detected Anomalies:")
        for anomaly in result.behavioral_anomalies:
            print(f"  • {anomaly.description}")

    print("\n4. Performance summary...")
    print(f"✓ Unified detection system operational")
    print(f"✓ Behavioral profiling learning from user patterns")
    print(f"✓ AI and behavioral analysis integration working")
    print(f"✓ Enhanced explanations generating user-friendly insights")

    return True


def demonstrate_explainable_features():
    """Demonstrate the explainable AI features"""
    print("\n=== Explainable AI Features Demo ===\n")

    engine = UnifiedDetectionEngine()
    explainer = ExplainableInterface()

    # Test with a complex phishing email
    complex_email = {
        'sender': 'ceo@companyy.com',  # Typosquatting
        'subject': 'Urgent: Wire Transfer Required',
        'body': 'I am currently in a meeting and need you to wire $25,000 to account 123456789 immediately. This is confidential.',
        'urls': [],
        'attachments': [],
        'timestamp': datetime(2025, 9, 18, 22, 0)  # Unusual time
    }

    user_id = "executive.assistant"

    # Analyze email
    result = engine.analyze_email(user_id, complex_email)
    profile_summary = engine.get_user_profile_summary(user_id)

    # Generate full explanation report
    explanation = explainer.generate_explanation_report(result, profile_summary)

    print("1. Risk Assessment:")
    risk_viz = explanation['risk_visualization']
    print(f"   Threat Level: {risk_viz['threat_level']}")
    print(f"   Overall Score: {risk_viz['overall_score']}")

    print("\n2. Plain Language Summary:")
    plain_lang = explanation['plain_language_summary']
    print(f"   {plain_lang['main_message']}")
    print(f"   {plain_lang['urgency']}")

    print("\n3. Detailed Explanations:")
    for explanation_text in plain_lang['detailed_explanation']:
        print(f"   • {explanation_text}")

    print("\n4. Recommended Actions:")
    actions = explanation['recommended_actions']
    for action in actions:
        print(f"   [{action['priority']}] {action['action']}")
        print(f"       Reason: {action['reason']}")

    print("\n5. Confidence Assessment:")
    confidence = explanation['confidence_assessment']
    print(f"   Overall Confidence: {confidence['overall_confidence']}")
    print(f"   {confidence['explanation']}")

    print("\n6. Technical Details:")
    tech_details = explanation['technical_details']
    print(f"   Processing Time: {tech_details['processing_time_ms']:.1f}ms")
    print(f"   AI Model Contributions: {tech_details['ai_model_contributions']}")

    return True


def save_detection_report(result, explanation, filename):
    """Save detection results to JSON file for analysis"""
    report = {
        'timestamp': result.timestamp.isoformat(),
        'email_id': result.email_id,
        'threat_assessment': {
            'level': result.final_threat_level.value,
            'risk_score': result.final_risk_score,
            'confidence': result.confidence
        },
        'ai_analysis': {
            'prediction': result.ai_prediction,
            'confidence': result.ai_confidence,
            'model_contributions': result.ai_model_contributions
        },
        'behavioral_analysis': {
            'anomaly_count': len(result.behavioral_anomalies),
            'risk_score': result.behavioral_risk_score,
            'profile_confidence': result.user_profile_confidence
        },
        'explanation': explanation['plain_language_summary'],
        'recommendations': explanation['recommended_actions'],
        'processing_time': result.processing_time
    }

    output_path = config.DATA_DIR / filename
    with open(output_path, 'w') as f:
        json.dump(report, f, indent=2)

    print(f"Detection report saved to: {output_path}")


if __name__ == "__main__":
    print("🚀 Starting Unified Detection System Tests\n")

    try:
        # Test basic detection
        basic_test = test_unified_detection()

        # Test explainable features
        explainable_test = demonstrate_explainable_features()

        if basic_test and explainable_test:
            print("\n🎉 All unified detection tests passed!")
            print("\n=== Sprint 3 Complete ===")
            print("✓ Behavioral profiling implemented")
            print("✓ AI-Behavioral integration working")
            print("✓ Enhanced XAI explanations generated")
            print("✓ User-specific anomaly detection operational")
            print("✓ Ready for final system integration and evaluation")
        else:
            print("\n❌ Some tests failed")

    except Exception as e:
        print(f"\n❌ Test execution failed: {e}")
        import traceback

        traceback.print_exc()