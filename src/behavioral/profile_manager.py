# src/behavioral/profile_manager.py
import json
import pickle
from pathlib import Path
from typing import Dict, Optional, List
import logging
from datetime import datetime, timedelta
import pandas as pd
import numpy as np
from collections import Counter
import re

from .user_profile import UserProfile, CommunicationPattern, SecurityBehavior
from config.settings import config


class UserProfileManager:
    """Manages user behavioral profiles"""

    def __init__(self):
        self.profiles_dir = config.DATA_DIR / "user_profiles"
        self.profiles_dir.mkdir(exist_ok=True)
        self.logger = logging.getLogger(__name__)
        self._profiles_cache: Dict[str, UserProfile] = {}

    def create_profile(self, user_id: str, email_address: str) -> UserProfile:
        """Create a new user profile"""
        profile = UserProfile(
            user_id=user_id,
            email_address=email_address
        )

        self._profiles_cache[user_id] = profile
        self._save_profile(profile)

        self.logger.info(f"Created new profile for user {user_id}")
        return profile

    def get_profile(self, user_id: str) -> Optional[UserProfile]:
        """Get user profile, loading from disk if needed"""
        if user_id in self._profiles_cache:
            return self._profiles_cache[user_id]

        return self._load_profile(user_id)

    def update_profile_with_email(self, user_id: str, email_data: Dict) -> UserProfile:
        """Update user profile with new email data"""
        profile = self.get_profile(user_id)
        if not profile:
            profile = self.create_profile(user_id, email_data.get('sender', ''))

        # Update communication patterns
        self._update_communication_patterns(profile, email_data)

        # Update security behavior if applicable
        self._update_security_behavior(profile, email_data)

        # Update confidence and metadata
        profile.sample_count += 1
        profile.last_updated = datetime.now()
        profile.confidence_score = min(1.0, profile.sample_count / 100.0)

        # Recalculate anomaly thresholds
        self._update_anomaly_thresholds(profile)

        # Save updated profile
        self._save_profile(profile)
        self._profiles_cache[user_id] = profile

        return profile

    def _update_communication_patterns(self, profile: UserProfile, email_data: Dict):
        """Update communication patterns from email data"""
        comm = profile.communication

        # Extract timestamp if available
        timestamp = email_data.get('timestamp', datetime.now())
        if isinstance(timestamp, str):
            # Try to parse string timestamp
            try:
                timestamp = datetime.fromisoformat(timestamp)
            except:
                timestamp = datetime.now()

        # Update timing patterns
        comm.typical_hours.add(timestamp.hour)
        comm.typical_days.add(timestamp.weekday())

        # Update content patterns
        subject = email_data.get('subject', '')
        body = email_data.get('body', '')
        content_length = len(body)

        # Running average updates
        alpha = 0.1  # Learning rate
        comm.avg_email_length = (1 - alpha) * comm.avg_email_length + alpha * content_length
        comm.typical_subject_length = (1 - alpha) * comm.typical_subject_length + alpha * len(subject)

        # Update word frequency (simplified)
        words = re.findall(r'\b\w+\b', body.lower())
        word_counts = Counter(words)

        for word, count in word_counts.items():
            if word not in comm.common_words:
                comm.common_words[word] = 0.0
            comm.common_words[word] = (1 - alpha) * comm.common_words[word] + alpha * count

        # Keep only top frequent words to prevent memory bloat
        if len(comm.common_words) > 1000:
            sorted_words = sorted(comm.common_words.items(), key=lambda x: x[1], reverse=True)
            comm.common_words = dict(sorted_words[:500])

        # Update frequency patterns
        comm.emails_per_day = (1 - alpha) * comm.emails_per_day + alpha * 1.0  # Simplified

        # Update contact patterns
        sender = email_data.get('sender', '')
        if sender:
            if sender not in comm.frequent_contacts:
                comm.frequent_contacts[sender] = 0.0
            comm.frequent_contacts[sender] += 1.0

            # Extract domain
            domain = sender.split('@')[-1] if '@' in sender else 'unknown'
            if domain not in comm.contact_domains:
                comm.contact_domains[domain] = 0.0
            comm.contact_domains[domain] += 1.0

    def _update_security_behavior(self, profile: UserProfile, email_data: Dict):
        """Update security behavior patterns"""
        security = profile.security

        # Check for links in email
        urls = email_data.get('urls', [])
        if urls:
            # Extract domains from URLs
            for url in urls:
                domain = self._extract_domain_from_url(url)
                if domain:
                    security.trusted_domains.add(domain)

        # Check for attachments
        attachments = email_data.get('attachments', [])
        if attachments:
            for attachment in attachments:
                file_type = attachment.get('content_type', '').split('/')[-1]
                if file_type:
                    security.trusted_attachment_types.add(file_type)

    def _extract_domain_from_url(self, url: str) -> Optional[str]:
        """Extract domain from URL"""
        try:
            from urllib.parse import urlparse
            parsed = urlparse(url)
            return parsed.netloc
        except:
            return None

    def _update_anomaly_thresholds(self, profile: UserProfile):
        """Update anomaly detection thresholds based on user patterns"""
        comm = profile.communication

        # Calculate thresholds based on standard deviations
        thresholds = {}

        # Email length threshold (mean + 2*std would be anomalous)
        thresholds['email_length_max'] = comm.avg_email_length * 3.0
        thresholds['email_length_min'] = max(0, comm.avg_email_length * 0.3)

        # Subject length threshold
        thresholds['subject_length_max'] = comm.typical_subject_length * 2.0

        # Time-based thresholds
        thresholds['unusual_hour'] = 0.1  # Probability threshold for unusual sending times

        # Contact familiarity threshold
        thresholds['unknown_sender'] = 0.05  # Threshold for considering sender unfamiliar

        profile.anomaly_thresholds = thresholds

    def _save_profile(self, profile: UserProfile):
        """Save user profile to disk"""
        profile_path = self.profiles_dir / f"{profile.user_id}_profile.pkl"
        try:
            with open(profile_path, 'wb') as f:
                pickle.dump(profile, f)
        except Exception as e:
            self.logger.error(f"Error saving profile for {profile.user_id}: {e}")

    def _load_profile(self, user_id: str) -> Optional[UserProfile]:
        """Load user profile from disk"""
        profile_path = self.profiles_dir / f"{user_id}_profile.pkl"

        if not profile_path.exists():
            return None

        try:
            with open(profile_path, 'rb') as f:
                profile = pickle.load(f)
                self._profiles_cache[user_id] = profile
                return profile
        except Exception as e:
            self.logger.error(f"Error loading profile for {user_id}: {e}")
            return None

    def list_profiles(self) -> List[str]:
        """List all available user profiles"""
        profile_files = self.profiles_dir.glob("*_profile.pkl")
        return [f.stem.replace('_profile', '') for f in profile_files]