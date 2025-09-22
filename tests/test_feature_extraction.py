# tests/test_feature_extraction.py
import sys
from pathlib import Path
import pandas as pd

# Add src to path
sys.path.append(str(Path(__file__).parent.parent / "src"))

from src.email_processor.parser import EmailParser, EmailContent
from src.email_processor.feature_extractor import FeatureExtractor
from src.email_processor.pipeline import EmailProcessingPipeline
from config.settings import config


def test_feature_extraction():
    """Test feature extraction functionality"""
    print("=== Feature Extraction Test ===\n")

    # Create test emails
    legitimate_email = """From: colleague@company.com
To: you@company.com
Subject: Meeting reminder
Date: Wed, 06 Sep 2025 10:00:00 +0000

Hi there, just a reminder about our meeting tomorrow at 2 PM in conference room A.
Best regards,
John
"""

    phishing_email = """From: security@bamk.com
To: victim@company.com
Subject: URGENT: Account Suspended!!!
Date: Wed, 06 Sep 2025 10:00:00 +0000

Your account has been SUSPENDED due to suspicious activity!
Click here immediately to verify: http://bit.ly/urgent123
This link expires in 1 HOUR! Update your banking information NOW!
"""

    # Initialize components
    parser = EmailParser()
    extractor = FeatureExtractor()

    print("1. Testing legitimate email features...")
    email1 = parser.parse_email_string(legitimate_email)
    features1 = extractor.extract_features(email1)

    print(f"   Content length: {features1.content_length}")
    print(f"   Word count: {features1.word_count}")
    print(f"   URL count: {features1.url_count}")
    print(f"   Urgency keywords: {features1.urgency_keywords}")
    print(f"   Financial keywords: {features1.financial_keywords}")
    print(f"   Sender reputation: {features1.sender_reputation_score:.2f}")

    print("\n2. Testing phishing email features...")
    email2 = parser.parse_email_string(phishing_email)
    features2 = extractor.extract_features(email2)

    print(f"   Content length: {features2.content_length}")
    print(f"   Word count: {features2.word_count}")
    print(f"   URL count: {features2.url_count}")
    print(f"   Shortened URLs: {features2.shortened_urls}")
    print(f"   Urgency keywords: {features2.urgency_keywords}")
    print(f"   Financial keywords: {features2.financial_keywords}")
    print(f"   Social engineering keywords: {features2.social_engineering_keywords}")
    print(f"   Subject exclamations: {features2.subject_exclamation_count}")
    print(f"   Capital ratio: {features2.capital_ratio:.2f}")
    print(f"   Sender reputation: {features2.sender_reputation_score:.2f}")

    print("\n3. Testing feature differences...")
    print(f"   Urgency keywords difference: {features2.urgency_keywords - features1.urgency_keywords}")
    print(f"   URL count difference: {features2.url_count - features1.url_count}")
    print(f"   Capital ratio difference: {features2.capital_ratio - features1.capital_ratio:.2f}")

    # Expected patterns for phishing vs legitimate
    assert features2.urgency_keywords > features1.urgency_keywords, "Phishing should have more urgency keywords"
    assert features2.subject_exclamation_count > features1.subject_exclamation_count, "Phishing should have more exclamations"
    assert features2.capital_ratio > features1.capital_ratio, "Phishing should have higher capital ratio"

    print("\n✓ Feature extraction working correctly!")
    print("✓ Phishing indicators detected successfully!")
    return True


def test_pipeline_processing():
    """Test complete pipeline processing"""
    print("\n=== Pipeline Processing Test ===\n")

    pipeline = EmailProcessingPipeline()

    # Test with sample data
    sample_file = config.RAW_DATA_DIR / "sample_emails.csv"
    if not sample_file.exists():
        print("❌ Sample data not found. Run create_sample_data.py first")
        return False

    print("1. Processing CSV data...")
    features_df = pipeline.process_from_csv(sample_file)

    print(f"   Processed {len(features_df)} emails")
    print(f"   Features extracted: {len(features_df.columns)}")
    print(f"   Feature columns: {list(features_df.columns)}")

    # Save processed features
    output_path = config.PROCESSED_DATA_DIR / "extracted_features.csv"
    pipeline.save_features(features_df, output_path)
    print(f"   Saved features to: {output_path}")

    print("\n2. Analyzing feature statistics...")
    if 'label' in features_df.columns:
        legitimate = features_df[features_df['label'] == 'legitimate']
        phishing = features_df[features_df['label'] == 'phishing']

        print(f"   Legitimate emails: {len(legitimate)}")
        print(f"   Phishing emails: {len(phishing)}")

        if len(legitimate) > 0 and len(phishing) > 0:
            print(f"   Avg urgency keywords - Legitimate: {legitimate['urgency_keywords'].mean():.1f}")
            print(f"   Avg urgency keywords - Phishing: {phishing['urgency_keywords'].mean():.1f}")
            print(f"   Avg URL count - Legitimate: {legitimate['url_count'].mean():.1f}")
            print(f"   Avg URL count - Phishing: {phishing['url_count'].mean():.1f}")

    print("\n✓ Pipeline processing successful!")
    return True


if __name__ == "__main__":
    print("=== Feature Extraction Module Test ===\n")

    success1 = test_feature_extraction()
    success2 = test_pipeline_processing()

    if success1 and success2:
        print("\n🎉 Feature Extraction Module implemented successfully!")
        print("Ready for Sprint 2: AI Detection Module")
    else:
        print("\n❌ Feature extraction issues detected.")