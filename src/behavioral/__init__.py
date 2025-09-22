# src/behavioral/__init__.py
"""
Behavioral Profiling Module

This module provides user-specific behavioral analysis for phishing detection,
including user profile management and anomaly detection capabilities.
"""

from .user_profile import UserProfile, CommunicationPattern, SecurityBehavior
from .profile_manager import UserProfileManager
from .anomaly_detector import BehavioralAnomalyDetector, AnomalyDetection, AnomalyType

__all__ = [
    'UserProfile',
    'CommunicationPattern',
    'SecurityBehavior',
    'UserProfileManager',
    'BehavioralAnomalyDetector',
    'AnomalyDetection',
    'AnomalyType'
]