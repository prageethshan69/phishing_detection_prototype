from src.database.email_database import EmailDatabase
import pandas as pd

db = EmailDatabase()

# Get all phishing detections
phishing_emails = db.get_phishing_emails(limit=100)

print("=== Analyzing Phishing Detections ===\n")
print(f"Total flagged as phishing: {len(phishing_emails)}\n")

# Show details for manual review
for i, email in enumerate(phishing_emails, 1):
    print(f"\n{'=' * 60}")
    print(f"Email {i}")
    print(f"{'=' * 60}")
    print(f"From: {email['sender']}")
    print(f"Subject: {email['subject']}")
    print(f"Risk Score: {email['risk_score']:.2%}")
    print(f"AI Confidence: {email['ai_confidence']:.2%}")
    print(f"Behavioral Risk: {email['behavioral_risk_score']:.2%}")
    print(f"Threat Level: {email['threat_level']}")
    print(f"\nExplanation: {email['explanation']}")
    print(f"\nBody Preview: {email['body'][:200]}...")

    # Ask for manual classification
    response = input("\n👉 Is this ACTUALLY phishing? (y/n/skip): ").lower()
    if response == 'y':
        print("✓ Correctly identified")
    elif response == 'n':
        print("✗ FALSE POSITIVE - Should be legitimate")
        # Log for analysis
        with open('false_positives.txt', 'a', encoding='utf-8') as f:
            f.write(f"\n{'=' * 60}\n")
            f.write(f"Sender: {email['sender']}\n")
            f.write(f"Subject: {email['subject']}\n")
            f.write(f"Risk: {email['risk_score']:.2%}\n")
            f.write(f"Explanation: {email['explanation']}\n")