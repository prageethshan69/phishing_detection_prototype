"""
Debug sender reputation detection
"""
import sys
from pathlib import Path

# Set up paths
project_root = Path(__file__).parent.parent
sys.path.insert(0, str(project_root / "src"))

from src.gmail_integration.gmail_service import GmailService

def debug():
    # Initialize with correct credentials path
    credentials_path = project_root / 'credentials.json'

    print(f"Looking for credentials at: {credentials_path}")

    if not credentials_path.exists():
        print(f"❌ Credentials not found at {credentials_path}")
        print("\nChecking other common locations...")

        # Try other locations
        possible_paths = [
            project_root / 'src' / 'credentials.json',
            project_root / 'src' / 'UI' / 'credentials.json',
            Path.cwd() / 'credentials.json'
        ]

        for path in possible_paths:
            if path.exists():
                print(f"✓ Found at: {path}")
                credentials_path = path
                break
        else:
            print("Could not find credentials.json anywhere")
            return

    gmail = GmailService()

    if not gmail.ensure_authenticated():
        print("❌ Authentication failed")
        return

    print("\n" + "="*70)
    print("Fetching recent emails to check senders...")
    print("="*70)

    emails = gmail.get_recent_emails(max_results=15, query='')

    print(f"\nFound {len(emails)} emails\n")
    print("="*70)
    print("SENDER ADDRESSES IN YOUR INBOX:")
    print("="*70)

    for i, email in enumerate(emails, 1):
        sender = email.get('sender', 'Unknown')
        subject = email.get('subject', 'No subject')[:50]

        print(f"\n{i}. {subject}")
        print(f"   Raw sender: {sender}")

        # Extract domain using the same logic as feature extractor
        import re

        sender_clean = sender.strip()
        sender_domain = ''

        try:
            if '<' in sender_clean and '>' in sender_clean:
                email_match = re.search(r'<([^>]+)>', sender_clean)
                if email_match:
                    sender_clean = email_match.group(1)

            if '@' in sender_clean:
                sender_domain = sender_clean.split('@')[-1].lower().strip()

            if sender_domain:
                print(f"   Extracted domain: {sender_domain}")

                # Check what would be detected
                suspicious_tlds = ['.tk', '.ml', '.ga', '.cf', '.gq', '.xyz', '.top', '.club']
                legit_domains = ['amazon.com', 'google.com', 'facebook.com', 'facebookmail.com',
                                'microsoft.com', 'briscoes.co.nz', 'youtube.com']
                free_emails = ['gmail.com', 'yahoo.com', 'hotmail.com', 'outlook.com']

                if any(tld in sender_domain for tld in suspicious_tlds):
                    print(f"   Detection: SUSPICIOUS (0.1)")
                elif any(legit in sender_domain for legit in legit_domains):
                    print(f"   Detection: LEGITIMATE (0.9)")
                elif any(free in sender_domain for free in free_emails):
                    print(f"   Detection: FREE EMAIL (0.6)")
                else:
                    print(f"   Detection: UNKNOWN/NEUTRAL (0.5)")
            else:
                print(f"   Could not extract domain")

        except Exception as e:
            print(f"   Error: {e}")

    print("\n" + "="*70)
    print("SUMMARY")
    print("="*70)

    # Count domains
    from collections import Counter
    domains = []

    for email in emails:
        sender = email.get('sender', '')
        import re

        sender_clean = sender.strip()
        if '<' in sender_clean and '>' in sender_clean:
            email_match = re.search(r'<([^>]+)>', sender_clean)
            if email_match:
                sender_clean = email_match.group(1)

        if '@' in sender_clean:
            domain = sender_clean.split('@')[-1].lower().strip()
            domains.append(domain)

    print("\nMost common domains:")
    for domain, count in Counter(domains).most_common(10):
        print(f"  {domain}: {count} emails")

if __name__ == "__main__":
    debug()