# scripts/process_spamassassin.py
import sys
from pathlib import Path
import pandas as pd
import email
import os
from typing import List, Dict
import logging

# Add src to path
sys.path.append(str(Path(__file__).parent.parent / "src"))

from config.settings import config
from src.email_processor.pipeline import EmailProcessingPipeline

# Set up logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


class SpamAssassinProcessor:
    """Process SpamAssassin emails into feature format"""

    def __init__(self):
        self.pipeline = EmailProcessingPipeline()
        self.extracted_dir = config.RAW_DATA_DIR / "spamassassin" / "extracted"
        self.processed_dir = config.PROCESSED_DATA_DIR

    def read_email_file(self, file_path: Path) -> Dict:
        """Read and parse a single email file"""
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()

            # Parse email
            msg = email.message_from_string(content)

            # Extract basic info
            subject = msg.get('Subject', '').strip()
            sender = msg.get('From', '').strip()

            # Get body content
            body = ""
            if msg.is_multipart():
                for part in msg.walk():
                    if part.get_content_type() == "text/plain":
                        try:
                            body += part.get_payload(decode=True).decode('utf-8', errors='ignore')
                        except:
                            body += str(part.get_payload())
            else:
                try:
                    body = msg.get_payload(decode=True).decode('utf-8', errors='ignore')
                except:
                    body = str(msg.get_payload())

            return {
                'subject': subject,
                'sender': sender,
                'body': body,
                'file_path': str(file_path)
            }

        except Exception as e:
            logger.warning(f"Error reading email file {file_path}: {e}")
            return None

    def process_directory(self, dir_path: Path, label: str, max_emails: int = 1000) -> List[Dict]:
        """Process all emails in a directory"""
        emails = []
        processed_count = 0

        print(f"Processing {label} emails from {dir_path}")

        # Find all email files (SpamAssassin uses numbers as filenames)
        email_files = []
        for root, dirs, files in os.walk(dir_path):
            for file in files:
                file_path = Path(root) / file
                # SpamAssassin email files are typically just numbers or have no extension
                if file.isdigit() or ('.' not in file and file != 'cmds'):
                    email_files.append(file_path)

        print(f"  Found {len(email_files)} potential email files")

        for file_path in email_files[:max_emails]:  # Limit for testing
            email_data = self.read_email_file(file_path)
            if email_data:
                email_data['label'] = label
                emails.append(email_data)
                processed_count += 1

                if processed_count % 100 == 0:
                    print(f"  Processed {processed_count} emails...")

        print(f"  Successfully processed {processed_count} {label} emails")
        return emails

    def process_all_datasets(self, max_per_category: int = 1000) -> pd.DataFrame:
        """Process all SpamAssassin datasets"""
        print("=== Processing SpamAssassin Emails ===\n")

        all_emails = []

        # Process legitimate emails
        legitimate_dirs = [
            self.extracted_dir / "legitimate" / "20021010_easy_ham",
            self.extracted_dir / "legitimate" / "20021010_hard_ham",
            self.extracted_dir / "legitimate" / "20030228_easy_ham"
        ]

        for dir_path in legitimate_dirs:
            if dir_path.exists():
                emails = self.process_directory(dir_path, "legitimate", max_per_category // 3)
                all_emails.extend(emails)

        # Process spam/phishing emails
        spam_dirs = [
            self.extracted_dir / "phishing" / "20021010_spam",
            self.extracted_dir / "phishing" / "20030228_spam"
        ]

        for dir_path in spam_dirs:
            if dir_path.exists():
                emails = self.process_directory(dir_path, "phishing", max_per_category // 2)
                all_emails.extend(emails)

        # Convert to DataFrame
        if all_emails:
            df = pd.DataFrame(all_emails)
            print(f"\n=== Processing Summary ===")
            print(f"Total emails processed: {len(df)}")
            print(f"Label distribution:")
            print(df['label'].value_counts())
            return df
        else:
            print("❌ No emails processed successfully")
            return pd.DataFrame()

    def extract_features(self, df: pd.DataFrame) -> pd.DataFrame:
        """Extract features from processed emails"""
        print("\n=== Extracting Features ===")

        email_strings = []
        labels = []

        for _, row in df.iterrows():
            # Create email string format for pipeline
            email_string = f"""From: {row['sender']}
To: recipient@example.com
Subject: {row['subject']}
Date: Wed, 06 Sep 2025 10:00:00 +0000

{row['body']}
"""
            email_strings.append(email_string)
            labels.append(row['label'])

        print(f"Processing {len(email_strings)} emails through feature extraction pipeline...")

        # Process through pipeline
        features_df = self.pipeline.process_batch(email_strings)

        # Add labels
        if len(features_df) > 0:
            features_df['label'] = labels[:len(features_df)]

        return features_df

    def save_processed_data(self, features_df: pd.DataFrame) -> Path:
        """Save processed features to file"""
        output_path = self.processed_dir / "spamassassin_features.csv"
        features_df.to_csv(output_path, index=False)

        print(f"\n✓ Saved features to: {output_path}")
        print(f"  Shape: {features_df.shape}")
        print(f"  Features: {len(features_df.columns) - 1}")  # -1 for label column

        return output_path


def main():
    """Main processing function"""
    processor = SpamAssassinProcessor()

    # Check if datasets are downloaded
    if not processor.extracted_dir.exists():
        print("❌ SpamAssassin datasets not found.")
        print("Run 'python scripts/download_spamassassin.py' first.")
        return False

    # Process emails
    emails_df = processor.process_all_datasets(max_per_category=2000)  # 2000 each

    if emails_df.empty:
        print("❌ No emails processed. Check dataset extraction.")
        return False

    # Extract features
    features_df = processor.extract_features(emails_df)

    if features_df.empty:
        print("❌ Feature extraction failed.")
        return False

    # Save processed data
    output_path = processor.save_processed_data(features_df)

    print(f"\n🎉 SpamAssassin dataset processed successfully!")
    print(f"Ready for training with {len(features_df)} samples")

    return True


if __name__ == "__main__":
    success = main()
    if not success:
        sys.exit(1)