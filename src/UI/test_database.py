from src.database.email_database import EmailDatabase
from datetime import datetime


def test_database():
    """Test database functionality"""
    print("=== Testing Email Database ===\n")

    # Initialize database
    db = EmailDatabase(db_path="data/test_emails.db")

    # Test adding email (create mock data)
    print("1. Testing email storage...")

    # Create mock email data
    mock_email = {
        'gmail_id': 'test_123',
        'sender': 'test@example.com',
        'subject': 'Test Email',
        'body': 'This is a test email body',
        'timestamp': datetime.now()
    }

    # Create mock analysis result
    class MockAnalysis:
        def __init__(self):
            from src.unified.detection_engine import ThreatLevel
            self.final_threat_level = ThreatLevel.LOW
            self.final_risk_score = 0.2
            self.ai_prediction = 'legitimate'
            self.ai_confidence = 0.85
            self.behavioral_risk_score = 0.1
            self.explanation_summary = "Test explanation"
            self.recommendation = "Test recommendation"

    mock_analysis = MockAnalysis()

    # Add to database
    if db.add_analyzed_email(mock_email, mock_analysis):
        print("✓ Email added to database\n")
    else:
        print("✗ Failed to add email")
        return False

    # Test retrieval
    print("2. Testing email retrieval...")
    emails = db.get_all_emails(limit=10)

    if emails:
        print(f"✓ Retrieved {len(emails)} emails\n")

        # Display first email
        if len(emails) > 0:
            email = emails[0]
            print("First email in database:")
            print(f"  Subject: {email['subject']}")
            print(f"  Sender: {email['sender']}")
            print(f"  Threat Level: {email['threat_level']}")
            print(f"  Risk Score: {email['risk_score']:.2%}")
            print()
    else:
        print("✗ No emails retrieved")
        return False

    # Test statistics
    print("3. Testing statistics...")
    stats = db.get_statistics()
    print(f"  Total emails: {stats['total_emails']}")
    print(f"  Phishing: {stats['phishing_emails']}")
    print(f"  Legitimate: {stats['legitimate_emails']}")
    print()

    print("✓ Database test passed!")
    return True


if __name__ == "__main__":
    test_database()