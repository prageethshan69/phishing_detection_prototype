# src/behavioral/anomaly_detector.py
from typing import Dict, List, Tuple, Optional
import numpy as np
import pandas as pd
from datetime import datetime, timedelta
import logging
from dataclasses import dataclass
from enum import Enum

from .user_profile import UserProfile
from .profile_manager import UserProfileManager


class AnomalyType(Enum):
    TIMING = "timing"
    CONTENT = "content"
    SENDER = "sender"
    FREQUENCY = "frequency"
    SECURITY = "security"


@dataclass
class AnomalyDetection:
    """Represents a detected behavioral anomaly"""
    anomaly_type: AnomalyType
    severity: float  # 0.0 to 1.0
    description: str
    confidence: float  # 0.0 to 1.0
    evidence: Dict  # Supporting evidence for the anomaly
    timestamp: datetime


class BehavioralAnomalyDetector:
    """Detects behavioral anomalies in user communication patterns"""

    def __init__(self, profile_manager: UserProfileManager):
        self.profile_manager = profile_manager
        self.logger = logging.getLogger(__name__)

    def detect_anomalies(self, user_id: str, email_data: Dict) -> List[AnomalyDetection]:
        """Detect behavioral anomalies in an email for a specific user"""
        profile = self.profile_manager.get_profile(user_id)

        if not profile or not profile.is_mature():
            # Cannot detect anomalies without sufficient profile data
            return []

        anomalies = []

        # Check different types of anomalies
        anomalies.extend(self._detect_timing_anomalies(profile, email_data))
        anomalies.extend(self._detect_content_anomalies(profile, email_data))
        anomalies.extend(self._detect_sender_anomalies(profile, email_data))
        anomalies.extend(self._detect_frequency_anomalies(profile, email_data))
        anomalies.extend(self._detect_security_anomalies(profile, email_data))

        return anomalies

    def _detect_timing_anomalies(self, profile: UserProfile, email_data: Dict) -> List[AnomalyDetection]:
        """Detect timing-related anomalies"""
        anomalies = []

        timestamp = email_data.get('timestamp', datetime.now())
        if isinstance(timestamp, str):
            try:
                timestamp = datetime.fromisoformat(timestamp)
            except:
                timestamp = datetime.now()

        comm = profile.communication

        # Check if email time is unusual for this user
        current_hour = timestamp.hour
        current_day = timestamp.weekday()

        # Unusual hour detection
        if comm.typical_hours and current_hour not in comm.typical_hours:
            severity = 0.7 if len(comm.typical_hours) > 5 else 0.5
            anomalies.append(AnomalyDetection(
                anomaly_type=AnomalyType.TIMING,
                severity=severity,
                description=f"Email received at unusual hour {current_hour}:00",
                confidence=profile.confidence_score,
                evidence={
                    'current_hour': current_hour,
                    'typical_hours': list(comm.typical_hours),
                    'profile_samples': profile.sample_count
                },
                timestamp=datetime.now()
            ))

        # Unusual day detection
        if comm.typical_days and current_day not in comm.typical_days:
            day_names = ['Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday']
            anomalies.append(AnomalyDetection(
                anomaly_type=AnomalyType.TIMING,
                severity=0.6,
                description=f"Email received on unusual day ({day_names[current_day]})",
                confidence=profile.confidence_score,
                evidence={
                    'current_day': day_names[current_day],
                    'typical_days': [day_names[d] for d in comm.typical_days]
                },
                timestamp=datetime.now()
            ))

        return anomalies

    def _detect_content_anomalies(self, profile: UserProfile, email_data: Dict) -> List[AnomalyDetection]:
        """Detect content-related anomalies"""
        anomalies = []

        comm = profile.communication
        thresholds = profile.anomaly_thresholds

        # Check email length
        body = email_data.get('body', '')
        email_length = len(body)

        if email_length > thresholds.get('email_length_max', float('inf')):
            anomalies.append(AnomalyDetection(
                anomaly_type=AnomalyType.CONTENT,
                severity=0.6,
                description=f"Email unusually long ({email_length} chars vs avg {comm.avg_email_length:.0f})",
                confidence=profile.confidence_score,
                evidence={
                    'email_length': email_length,
                    'avg_length': comm.avg_email_length,
                    'threshold': thresholds.get('email_length_max')
                },
                timestamp=datetime.now()
            ))

        # Check subject length
        subject = email_data.get('subject', '')
        subject_length = len(subject)

        if subject_length > thresholds.get('subject_length_max', float('inf')):
            anomalies.append(AnomalyDetection(
                anomaly_type=AnomalyType.CONTENT,
                severity=0.5,
                description=f"Subject line unusually long ({subject_length} chars)",
                confidence=profile.confidence_score,
                evidence={
                    'subject_length': subject_length,
                    'avg_subject_length': comm.typical_subject_length,
                    'threshold': thresholds.get('subject_length_max')
                },
                timestamp=datetime.now()
            ))

        # Check content similarity (simplified word overlap)
        if comm.common_words:
            content_words = set(body.lower().split())
            common_words = set(comm.common_words.keys())
            overlap_ratio = len(content_words & common_words) / max(len(content_words), 1)

            if overlap_ratio < 0.1:  # Very low overlap with typical vocabulary
                anomalies.append(AnomalyDetection(
                    anomaly_type=AnomalyType.CONTENT,
                    severity=0.7,
                    description=f"Content vocabulary significantly different from usual patterns",
                    confidence=profile.confidence_score,
                    evidence={
                        'vocabulary_overlap': overlap_ratio,
                        'content_words_count': len(content_words),
                        'typical_words_count': len(common_words)
                    },
                    timestamp=datetime.now()
                ))

        return anomalies

    def _detect_sender_anomalies(self, profile: UserProfile, email_data: Dict) -> List[AnomalyDetection]:
        """Detect sender-related anomalies"""
        anomalies = []

        comm = profile.communication
        sender = email_data.get('sender', '')

        if not sender:
            return anomalies

        # Check if sender is known
        sender_frequency = comm.frequent_contacts.get(sender, 0)
        total_emails = sum(comm.frequent_contacts.values()) if comm.frequent_contacts else 0

        if total_emails > 0:
            sender_ratio = sender_frequency / total_emails

            if sender_ratio < profile.anomaly_thresholds.get('unknown_sender', 0.05):
                # Extract domain
                domain = sender.split('@')[-1] if '@' in sender else 'unknown'
                domain_frequency = comm.contact_domains.get(domain, 0)
                domain_ratio = domain_frequency / total_emails if total_emails > 0 else 0

                severity = 0.8 if domain_ratio == 0 else 0.5  # Higher severity for completely unknown domains

                anomalies.append(AnomalyDetection(
                    anomaly_type=AnomalyType.SENDER,
                    severity=severity,
                    description=f"Email from unfamiliar sender ({sender})",
                    confidence=profile.confidence_score,
                    evidence={
                        'sender': sender,
                        'sender_frequency': sender_frequency,
                        'domain': domain,
                        'domain_frequency': domain_frequency,
                        'total_contacts': len(comm.frequent_contacts)
                    },
                    timestamp=datetime.now()
                ))

        return anomalies

    def _detect_frequency_anomalies(self, profile: UserProfile, email_data: Dict) -> List[AnomalyDetection]:
        """Detect frequency-related anomalies"""
        anomalies = []

        # This would require tracking recent email frequency
        # For now, implement a simple version

        comm = profile.communication
        current_time = datetime.now()

        # If user typically receives very few emails per day,
        # multiple emails in short time could be anomalous
        if comm.emails_per_day < 5:  # Low-frequency user
            # This would need actual recent email tracking to implement properly
            pass

        return anomalies

    def _detect_security_anomalies(self, profile: UserProfile, email_data: Dict) -> List[AnomalyDetection]:
        """Detect security-related anomalies"""
        anomalies = []

        security = profile.security

        # Check URLs against trusted domains
        urls = email_data.get('urls', [])
        for url in urls:
            domain = self._extract_domain_from_url(url)
            if domain and domain not in security.trusted_domains:
                anomalies.append(AnomalyDetection(
                    anomaly_type=AnomalyType.SECURITY,
                    severity=0.6,
                    description=f"Email contains link to untrusted domain ({domain})",
                    confidence=profile.confidence_score,
                    evidence={
                        'untrusted_domain': domain,
                        'url': url,
                        'trusted_domains_count': len(security.trusted_domains)
                    },
                    timestamp=datetime.now()
                ))

        # Check attachments against typical types
        attachments = email_data.get('attachments', [])
        for attachment in attachments:
            file_type = attachment.get('content_type', '').split('/')[-1]
            if file_type and file_type not in security.trusted_attachment_types:
                anomalies.append(AnomalyDetection(
                    anomaly_type=AnomalyType.SECURITY,
                    severity=0.7,
                    description=f"Email contains unusual attachment type ({file_type})",
                    confidence=profile.confidence_score,
                    evidence={
                        'attachment_type': file_type,
                        'filename': attachment.get('filename', 'unknown'),
                        'trusted_types': list(security.trusted_attachment_types)
                    },
                    timestamp=datetime.now()
                ))

        return anomalies

    def _extract_domain_from_url(self, url: str) -> Optional[str]:
        """Extract domain from URL"""
        try:
            from urllib.parse import urlparse
            parsed = urlparse(url)
            return parsed.netloc
        except:
            return None

    def calculate_overall_risk_score(self, anomalies: List[AnomalyDetection]) -> float:
        """Calculate overall risk score based on detected anomalies"""
        if not anomalies:
            return 0.0

        # Weight anomalies by type and severity
        type_weights = {
            AnomalyType.SECURITY: 1.0,
            AnomalyType.SENDER: 0.8,
            AnomalyType.CONTENT: 0.6,
            AnomalyType.TIMING: 0.4,
            AnomalyType.FREQUENCY: 0.5
        }

        weighted_score = 0.0
        total_weight = 0.0

        for anomaly in anomalies:
            weight = type_weights.get(anomaly.anomaly_type, 0.5)
            weighted_score += anomaly.severity * anomaly.confidence * weight
            total_weight += weight

        return min(1.0, weighted_score / max(total_weight, 1.0))