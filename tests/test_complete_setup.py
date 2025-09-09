# tests/test_complete_setup.py
import sys
from pathlib import Path
import pandas as pd

# Add src to path
sys.path.append(str(Path(__file__).parent.parent / "src"))

from src.email_processor.parser import EmailParser
from config.settings import config


def test_complete_pipeline():
    """Test the complete email processing pipeline"""

    print("=== Complete Setup Test ===\n")

    # 1. Test configuration
    print("1. Testing configuration...")
    assert config.BASE_DIR.exists(), "Base directory not found"
    assert config.RAW_DATA_DIR.exists(), "Raw data directory not found"
    print("✓ Configuration working")

    # 2. Test sample data
    print("\n2. Testing sample data...")
    sample_file = config.RAW_DATA_DIR / "sample_emails.csv"
    if sample_file.exists():
        df = pd.read_csv(sample_file)
        print(f"✓ Sample data loaded: {len(df)} emails")
    else:
        print("❌ Sample data not found. Run create_sample_data.py first")
        return False

    # 3. Test email parsing
    print("\n3. Testing email parsing...")
    parser = EmailParser()

    test_email = """From: test@example.com
To: recipient@example.com
Subject: Complete Test Email
Date: Wed, 06 Sep 2025 10:00:00 +0000

This is a complete test with URLs: https://example.com and http://test.org
It also has some URGENT keywords and financial terms like bank account.
"""

    result = parser.parse_email_string(test_email)
    print(f"✓ Email parsing successful")
    print(f"  Subject: {result.subject}")
    print(f"  URLs found: {len(result.urls)}")
    print(f"  Sender: {result.sender}")

    print("\n🎉 Complete setup test PASSED!")
    print("Ready to start Sprint 1 development!")
    return True


if __name__ == "__main__":
    test_complete_pipeline()