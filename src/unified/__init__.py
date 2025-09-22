# src/unified/__init__.py
"""
Unified Detection Module

This module integrates AI-based detection with behavioral profiling
to provide comprehensive phishing detection with enhanced explainability.
"""

from .detection_engine import UnifiedDetectionEngine, UnifiedDetectionResult, ThreatLevel
from .explainable_interface import ExplainableInterface

__all__ = [
    'UnifiedDetectionEngine',
    'UnifiedDetectionResult',
    'ThreatLevel',
    'ExplainableInterface'
]