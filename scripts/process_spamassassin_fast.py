# scripts/process_spamassassin_final.py
import sys
from pathlib import Path
import pandas as pd
import os
from typing import List, Dict
import logging

# Add src to path
sys.path.append(str(Path(__file__).parent.parent / "src"))

from config.settings import config
from src.email_processor.pipeline import EmailProcessingPipeline

# Set up logging
logging.basicConfig(level=logging.WARNING)  # Reduced logging
logger = logging.getLogger(__name__)


class SpamAssassinProcessorFinal:
    """Process extracted SpamAssassin emails with error resilience"""

    def __init__(self):
        self.pipeline = EmailProcessingPipeline()
        self.extracted_dir = config.RAW_DATA_DIR / "spamassassin" / "extracted"
        self.processed_dir = config.PROCESSED_DATA_DIR

    def read_email_file(self, file_path: Path) -> Dict:
        """Read and parse a single email file"""
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                content = f.read()

            # Parse email headers and body
            lines = content.split('\n')

            # Find where headers end (first empty line)
            body_start = 0
            subject = ""
            sender = ""

            for i, line in enumerate(lines):
                if line.strip() == "":
                    body_start = i + 1
                    break
                elif line.lower().startswith('subject:'):
                    subject = line[8:].strip()
                elif line.lower().startswith('from:'):
                    sender = line[5:].strip()

            # Get body (everything after headers)
            body = '\n'.join(lines[body_start:]).strip()

            return {
                'subject': subject,
                'sender': sender,
                'body': body,
                'file_path': str(file_path)
            }

        except Exception as e:
            logger.warning(f"Error reading email file {file_path}: {e}")
            return None

    def process_label_directory(self, label: str, max_emails: int = 1000) -> List[Dict]:
        """Process all emails for a specific label"""
        emails = []
        label_dir = self.extracted_dir / label

        if not label_dir.exists():
            print(f"  Directory not found: {label_dir}")
            return emails

        print(f"Processing {label} emails from {label_dir}")

        # Find all .txt email files in subdirectories
        email_files = []
        for subdir in label_dir.iterdir():
            if subdir.is_dir():
                email_files.extend(list(subdir.glob("email_*.txt")))

        print(f"  Found {len(email_files)} email files")

        processed_count = 0
        error_count = 0

        for file_path in email_files[:max_emails]:
            try:
                email_data = self.read_email_file(file_path)
                if email_data and email_data['body']:  # Ensure email has content
                    email_data['label'] = label
                    emails.append(email_data)
                    processed_count += 1

                    if processed_count % 100 == 0:
                        print(f"  Processed {processed_count} emails...")
                else:
                    error_count += 1

            except Exception as e:
                error_count += 1
                if error_count % 50 == 0:  # Report errors periodically
                    logger.warning(f"Skipped {error_count} problematic emails so far")
                continue  # Skip this email and continue

        print(f"  Successfully processed {processed_count} {label} emails")
        if error_count > 0:
            print(f"  Skipped {error_count} problematic emails")

        return emails

    def process_all_emails(self, max_per_label: int = 1500) -> pd.DataFrame:
        """Process all SpamAssassin emails"""
        print("=== Processing SpamAssassin Emails ===\n")

        all_emails = []

        # Process each label
        for label in ["legitimate", "phishing"]:
            emails = self.process_label_directory(label, max_per_label)
            all_emails.extend(emails)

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

    def extract_features_robust(self, df: pd.DataFrame) -> pd.DataFrame:
        """Extract features with robust error handling"""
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

        print(f"Processing {len(email_strings)} emails through feature extraction...")

        # Process in smaller batches with error handling
        batch_size = 100  # Smaller batches for better error isolation
        all_features = []

        for i in range(0, len(email_strings), batch_size):
            batch_end = min(i + batch_size, len(email_strings))
            batch_emails = email_strings[i:batch_end]
            batch_labels = labels[i:batch_end]

            print(f"  Processing batch {i // batch_size + 1}: emails {i + 1}-{batch_end}")

            try:
                # Process batch with error handling for individual emails
                batch_features = self._process_batch_safe(batch_emails)

                if len(batch_features) > 0:
                    # Add labels for successfully processed emails
                    batch_features['label'] = batch_labels[:len(batch_features)]
                    all_features.append(batch_features)
                    print(f"    ✓ Extracted features for {len(batch_features)} emails")
                else:
                    print(f"    ⚠️ No emails processed in this batch")

            except Exception as e:
                print(f"    ❌ Batch {i // batch_size + 1} failed: {e}")
                continue

        if all_features:
            combined_features = pd.concat(all_features, ignore_index=True)
            print(f"✓ Feature extraction completed: {len(combined_features)} emails")
            return combined_features
        else:
            print("❌ Feature extraction failed for all batches")
            return pd.DataFrame()

    def _process_batch_safe(self, email_strings: List[str]) -> pd.DataFrame:
        """Process a batch of emails with individual error handling"""
        successful_results = []

        for i, email_string in enumerate(email_strings):
            try:
                result = self.pipeline.process_single_email(email_string)
                if result['processing_status'] == 'success' and result['features']:
                    # Convert features to dictionary
                    feature_dict = self.pipeline.feature_extractor.features_to_dict(result['features'])
                    successful_results.append(feature_dict)
            except Exception as e:
                # Skip this email and continue
                logger.warning(f"Skipping email {i + 1} in batch due to error: {e}")
                continue

        return pd.DataFrame(successful_results) if successful_results else pd.DataFrame()

    def save_processed_data(self, features_df: pd.DataFrame) -> Path:
        """Save processed features to file"""
        output_path = self.processed_dir / "spamassassin_features.csv"
        features_df.to_csv(output_path, index=False)

        print(f"\n✓ Saved features to: {output_path}")
        print(f"  Shape: {features_df.shape}")
        print(f"  Features: {len(features_df.columns) - 1}")

        return output_path


def main():
    """Main processing function"""
    processor = SpamAssassinProcessorFinal()

    # Check if datasets are extracted
    if not processor.extracted_dir.exists():
        print("❌ SpamAssassin datasets not found.")
        print("Run 'python scripts/extract_spamassassin_correct.py' first.")
        return False

    # Process emails
    emails_df = processor.process_all_emails(max_per_label=1500)

    if emails_df.empty:
        print("❌ No emails processed. Check extraction.")
        return False

    # Extract features with robust error handling
    features_df = processor.extract_features_robust(emails_df)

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