# src/behavioral/user_profile.py
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set
from datetime import datetime, timedelta
import numpy as np
import pandas as pd
from collections import defaultdict, deque
import logging


@dataclass
class CommunicationPattern:
    """User's communication behavioral patterns"""
    # Timing patterns
    typical_hours: Set[int] = field(default_factory=set)  # Hours user typically sends emails
    typical_days: Set[int] = field(default_factory=set)  # Days of week (0=Monday)
    avg_response_time: float = 0.0  # Average response time in hours

    # Content patterns
    avg_email_length: float = 0.0
    typical_subject_length: float = 0.0
    common_words: Dict[str, float] = field(default_factory=dict)  # Word frequency
    avg_sentiment: float = 0.0

    # Communication frequency
    emails_per_day: float = 0.0
    emails_per_week: float = 0.0

    # Relationship patterns
    frequent_contacts: Dict[str, float] = field(default_factory=dict)  # Contact frequency
    contact_domains: Dict[str, float] = field(default_factory=dict)  # Domain frequency


@dataclass
class SecurityBehavior:
    """User's security-related behavioral patterns"""
    # Link interaction patterns
    link_click_ratio: float = 0.0  # Ratio of emails with links that user clicks
    trusted_domains: Set[str] = field(default_factory=set)
    suspicious_interaction_history: List[str] = field(default_factory=list)

    # Attachment behavior
    attachment_interaction_ratio: float = 0.0
    trusted_attachment_types: Set[str] = field(default_factory=set)

    # Response patterns to security alerts
    security_alert_response_rate: float = 0.0


@dataclass
class UserProfile:
    """Complete user behavioral profile"""
    user_id: str
    email_address: str
    profile_created: datetime = field(default_factory=datetime.now)
    last_updated: datetime = field(default_factory=datetime.now)

    # Behavioral patterns
    communication: CommunicationPattern = field(default_factory=CommunicationPattern)
    security: SecurityBehavior = field(default_factory=SecurityBehavior)

    # Learning parameters
    confidence_score: float = 0.0  # How confident we are in this profile (0-1)
    sample_count: int = 0  # Number of emails used to build this profile
    learning_window_days: int = 30  # Days of data used for learning

    # Anomaly detection thresholds (learned from user behavior)
    anomaly_thresholds: Dict[str, float] = field(default_factory=dict)

    def is_mature(self) -> bool:
        """Check if profile has enough data for reliable predictions"""
        return self.sample_count >= 50 and self.confidence_score >= 0.7

    def get_profile_age_days(self) -> int:
        """Get age of profile in days"""
        return (datetime.now() - self.profile_created).days