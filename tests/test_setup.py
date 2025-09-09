# tests/test_setup.py
import sys
import os
from pathlib import Path

# Add src to path for imports
sys.path.append(str(Path(__file__).parent.parent / "src"))


def test_imports():
    """Test that all required packages can be imported"""
    try:
        import pandas as pd
        print(f"✓ pandas {pd.__version__}")

        import numpy as np
        print(f"✓ numpy {np.__version__}")

        import sklearn
        print(f"✓ scikit-learn {sklearn.__version__}")

        import nltk
        print(f"✓ nltk {nltk.__version__}")

        import email
        print("✓ email (built-in)")

        from src.email_processor.parser import EmailParser
        print("✓ Custom EmailParser")

        print("\n✓ All imports successful!")
        return True

    except ImportError as e:
        print(f"✗ Import error: {e}")
        return False


def test_email_parsing():
    """Test basic email parsing functionality"""
    from src.email_processor.parser import EmailParser

    parser = EmailParser()

    test_email = """From: test@example.com
To: recipient@example.com
Subject: Test Email
Date: Wed, 06 Sep 2025 10:00:00 +0000

This is a test email with a URL: https://example.com
"""

    try:
        result = parser.parse_email_string(test_email)
        print(f"✓ Email parsed successfully")
        print(f"  Subject: {result.subject}")
        print(f"  Sender: {result.sender}")
        print(f"  URLs found: {len(result.urls)}")
        print(f"  Recipients: {result.recipients}")
        return True
    except Exception as e:
        print(f"✗ Email parsing error: {e}")
        return False


if __name__ == "__main__":
    print("=== Setup Verification ===\n")

    print("1. Testing imports...")
    imports_ok = test_imports()

    print("\n2. Testing email parsing...")
    parsing_ok = test_email_parsing()

    if imports_ok and parsing_ok:
        print("\n🎉 Setup verification complete! Ready to continue development.")
    else:
        print("\n❌ Setup issues detected. Please review the errors above.")