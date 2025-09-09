# scripts/create_sample_data.py
import pandas as pd
from pathlib import Path
import sys

# Add src to path
sys.path.append(str(Path(__file__).parent.parent / "src"))

from config.settings import config


def create_sample_emails():
    """Create sample email data for testing"""

    sample_emails = [
        {
            'subject': 'Meeting reminder for tomorrow',
            'sender': 'colleague@company.com',
            'body': 'Hi there, just a reminder about our meeting tomorrow at 2 PM.',
            'urls': 'https://company.com/calendar',
            'label': 'legitimate'
        },
        {
            'subject': 'URGENT: Account Suspended!!!',
            'sender': 'security@bamk.com',
            'body': 'Your account has been SUSPENDED! Click here: http://bit.ly/urgent123',
            'urls': 'http://bit.ly/urgent123,http://suspicious.tk/verify',
            'label': 'phishing'
        },
        {
            'subject': 'Weekly report attached',
            'sender': 'manager@company.com',
            'body': 'Please find the weekly report attached. Let me know if you have questions.',
            'urls': '',
            'label': 'legitimate'
        }
    ]

    df = pd.DataFrame(sample_emails)
    output_path = config.RAW_DATA_DIR / "sample_emails.csv"
    df.to_csv(output_path, index=False)

    print(f"✓ Created sample data: {output_path}")
    print(f"  Total emails: {len(df)}")
    print(f"  Legitimate: {sum(df['label'] == 'legitimate')}")
    print(f"  Phishing: {sum(df['label'] == 'phishing')}")


if __name__ == "__main__":
    create_sample_emails()