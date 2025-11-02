from src.gmail_integration.gmail_service import GmailService


def test_connection():
    """Test Gmail API connection"""
    print("=== Testing Gmail Connection ===\n")

    # Initialize service
    gmail = GmailService(credentials_file='credentials.json')

    # Authenticate
    print("1. Attempting authentication...")
    if gmail.authenticate():
        print("✓ Authentication successful!\n")
    else:
        print("✗ Authentication failed!")
        return False

    # Fetch recent emails
    print("2. Fetching recent emails...")
    emails = gmail.get_recent_emails(max_results=5)

    if emails:
        print(f"✓ Successfully retrieved {len(emails)} emails\n")

        # Display email details
        for i, email in enumerate(emails, 1):
            print(f"Email {i}:")
            print(f"  Subject: {email['subject']}")
            print(f"  From: {email['sender']}")
            print(f"  Date: {email['date_string']}")
            print(f"  URLs found: {len(email['urls'])}")
            print()
    else:
        print("✗ No emails retrieved")
        return False

    print("✓ Gmail connection test passed!")
    return True


if __name__ == "__main__":
    test_connection()