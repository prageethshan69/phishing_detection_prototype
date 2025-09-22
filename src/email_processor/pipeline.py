# src/email_processor/pipeline.py
from pathlib import Path
import logging
import pandas as pd
from typing import List, Dict, Union
import sys

# Add src to path for imports
sys.path.append(str(Path(__file__).parent.parent.parent))

from src.email_processor.parser import EmailParser, EmailContent
from src.email_processor.feature_extractor import FeatureExtractor, EmailFeatures
from config.settings import config


class EmailProcessingPipeline:
    """Complete email processing pipeline from raw emails to features"""

    def __init__(self):
        self.parser = EmailParser()
        self.feature_extractor = FeatureExtractor()
        self.logger = logging.getLogger(__name__)

    def process_single_email(self, email_source: Union[str, Path]) -> Dict:
        """Process a single email and return features"""
        try:
            # Parse email
            if isinstance(email_source, Path):
                email_content = self.parser.parse_email(email_source)
            else:
                email_content = self.parser.parse_email_string(email_source)

            # Extract features
            features = self.feature_extractor.extract_features(email_content)

            return {
                'email_id': email_content.message_id,
                'features': features,
                'raw_content': email_content,
                'processing_status': 'success'
            }

        except Exception as e:
            self.logger.error(f"Error processing email: {e}")
            return {
                'email_id': 'unknown',
                'features': None,
                'raw_content': None,
                'processing_status': 'error',
                'error_message': str(e)
            }

    def process_batch(self, email_sources: List[Union[str, Path]]) -> pd.DataFrame:
        """Process multiple emails and return feature DataFrame"""
        results = []

        for i, email_source in enumerate(email_sources):
            self.logger.info(f"Processing email {i + 1}/{len(email_sources)}")
            result = self.process_single_email(email_source)

            if result['processing_status'] == 'success':
                # Convert features to dictionary for DataFrame
                feature_dict = self.feature_extractor.features_to_dict(result['features'])
                results.append(feature_dict)
            else:
                self.logger.warning(f"Failed to process email {i + 1}: {result.get('error_message', 'Unknown error')}")

        return pd.DataFrame(results)

    def process_from_csv(self, csv_path: Path, email_column: str = 'body',
                         subject_column: str = 'subject', sender_column: str = 'sender') -> pd.DataFrame:
        """Process emails from CSV file"""
        try:
            df = pd.read_csv(csv_path)
            self.logger.info(f"Loaded {len(df)} emails from CSV")

            email_strings = []
            for _, row in df.iterrows():
                email_string = f"""From: {row.get(sender_column, 'unknown@example.com')}
To: recipient@example.com
Subject: {row.get(subject_column, '')}
Date: Wed, 06 Sep 2025 10:00:00 +0000

{row.get(email_column, '')}
"""
                email_strings.append(email_string)

            # Process the emails
            features_df = self.process_batch(email_strings)

            # Add original labels if they exist
            if 'label' in df.columns:
                # Match by index since we process in order
                features_df['label'] = df['label'].iloc[:len(features_df)].values

            return features_df

        except Exception as e:
            self.logger.error(f"Error processing CSV: {e}")
            raise

    def save_features(self, features_df: pd.DataFrame, output_path: Path):
        """Save extracted features to file"""
        try:
            features_df.to_csv(output_path, index=False)
            self.logger.info(f"Saved {len(features_df)} feature sets to {output_path}")
        except Exception as e:
            self.logger.error(f"Error saving features: {e}")
            raise