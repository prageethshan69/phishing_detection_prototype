# src/unified/detection_engine.py
from typing import Dict, List, Tuple, Optional
import pandas as pd
import numpy as np
from datetime import datetime
import logging
from dataclasses import dataclass
from enum import Enum
import sys
from pathlib import Path

# Add src to path
sys.path.append(str(Path(__file__).parent.parent.parent))

from src.models.ensemble_model import EnsemblePhishingDetector
from src.models.data_preprocessor import DataPreprocessor
from src.behavioral.profile_manager import UserProfileManager
from src.behavioral.anomaly_detector import BehavioralAnomalyDetector, AnomalyDetection
from src.email_processor.pipeline import EmailProcessingPipeline


class ThreatLevel(Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass
class UnifiedDetectionResult:
    """Complete detection result combining AI and behavioral analysis"""
    email_id: str

    # AI Detection Results
    ai_prediction: str  # 'legitimate' or 'phishing'
    ai_confidence: float  # 0.0 to 1.0
    ai_model_contributions: Dict[str, float]

    # Behavioral Analysis Results
    behavioral_anomalies: List[AnomalyDetection]
    behavioral_risk_score: float  # 0.0 to 1.0
    user_profile_confidence: float  # 0.0 to 1.0

    # Unified Assessment
    final_threat_level: ThreatLevel
    final_risk_score: float  # 0.0 to 1.0
    confidence: float  # Overall confidence in the assessment

    # Explanation Components
    primary_risk_factors: List[str]
    explanation_summary: str
    recommendation: str

    # Metadata
    processing_time: float
    timestamp: datetime


class UnifiedDetectionEngine:
    """Unified phishing detection combining AI models and behavioral profiling"""

    def __init__(self, model_path: Optional[Path] = None):
        self.logger = logging.getLogger(__name__)

        # Initialize components
        self.email_pipeline = EmailProcessingPipeline()
        self.profile_manager = UserProfileManager()
        self.anomaly_detector = BehavioralAnomalyDetector(self.profile_manager)

        # Load AI models
        self.ai_detector = None
        self.preprocessor = None
        self._load_ai_models(model_path)

        # Integration weights for combining AI and behavioral scores
        self.ai_weight = 0.7
        self.behavioral_weight = 0.3

    def _load_ai_models(self, model_path: Optional[Path]):
        """Load trained AI models"""
        if not model_path:
            from config.settings import config
            model_path = config.MODELS_DIR / "ensemble_model.pkl"

        if model_path.exists():
            try:
                import joblib
                model_data = joblib.load(model_path)

                self.ai_detector = model_data['ensemble']
                self.preprocessor = model_data['preprocessor']

                self.logger.info(f"Loaded AI models from {model_path}")
            except Exception as e:
                self.logger.error(f"Error loading AI models: {e}")
                self.ai_detector = None
                self.preprocessor = None
        else:
            self.logger.warning(f"AI model file not found: {model_path}")

    def analyze_email(self, user_id: str, email_data: Dict) -> UnifiedDetectionResult:
        """Perform unified analysis of an email for a specific user"""
        start_time = datetime.now()

        # Extract email ID
        email_id = email_data.get('message_id', f"email_{hash(str(email_data))}")

        # Initialize result
        result = UnifiedDetectionResult(
            email_id=email_id,
            ai_prediction="unknown",
            ai_confidence=0.0,
            ai_model_contributions={},
            behavioral_anomalies=[],
            behavioral_risk_score=0.0,
            user_profile_confidence=0.0,
            final_threat_level=ThreatLevel.LOW,
            final_risk_score=0.0,
            confidence=0.0,
            primary_risk_factors=[],
            explanation_summary="",
            recommendation="",
            processing_time=0.0,
            timestamp=start_time
        )

        try:
            # 1. AI Detection Analysis
            ai_results = self._perform_ai_detection(email_data)
            result.ai_prediction = ai_results['prediction']
            result.ai_confidence = ai_results['confidence']
            result.ai_model_contributions = ai_results['contributions']

            # 2. Behavioral Analysis
            behavioral_results = self._perform_behavioral_analysis(user_id, email_data)
            result.behavioral_anomalies = behavioral_results['anomalies']
            result.behavioral_risk_score = behavioral_results['risk_score']
            result.user_profile_confidence = behavioral_results['profile_confidence']

            # 3. Unified Risk Assessment
            unified_assessment = self._calculate_unified_risk(ai_results, behavioral_results)
            result.final_risk_score = unified_assessment['risk_score']
            result.final_threat_level = unified_assessment['threat_level']
            result.confidence = unified_assessment['confidence']

            # 4. Generate Explanations
            explanation = self._generate_explanation(result, ai_results, behavioral_results)
            result.primary_risk_factors = explanation['risk_factors']
            result.explanation_summary = explanation['summary']
            result.recommendation = explanation['recommendation']

            # 5. Update user profile with this email
            self.profile_manager.update_profile_with_email(user_id, email_data)

        except Exception as e:
            self.logger.error(f"Error in unified analysis: {e}")
            result.explanation_summary = f"Analysis failed: {str(e)}"

        # Calculate processing time
        end_time = datetime.now()
        result.processing_time = (end_time - start_time).total_seconds()

        return result

    def _perform_ai_detection(self, email_data: Dict) -> Dict:
        """Perform AI-based detection"""
        if not self.ai_detector or not self.preprocessor:
            return {
                'prediction': 'unknown',
                'confidence': 0.0,
                'contributions': {}
            }

        try:
            # Process email through feature extraction
            email_string = self._convert_to_email_string(email_data)
            processed_result = self.email_pipeline.process_single_email(email_string)

            if processed_result['processing_status'] != 'success':
                raise Exception("Email processing failed")

            # Extract features and convert to DataFrame
            features = processed_result['features']
            feature_dict = self.email_pipeline.feature_extractor.features_to_dict(features)
            features_df = pd.DataFrame([feature_dict])

            # Remove non-feature columns
            if 'email_id' in features_df.columns:
                features_df = features_df.drop('email_id', axis=1)
            if 'label' in features_df.columns:
                features_df = features_df.drop('label', axis=1)

            # Preprocess features
            features_scaled = self.preprocessor._transform(features_df)

            # Get AI prediction
            prediction = self.ai_detector.predict(features_scaled)[0]
            probabilities = self.ai_detector.predict_proba(features_scaled)[0]
            contributions = self.ai_detector.get_model_contributions(features_scaled)

            return {
                'prediction': 'phishing' if prediction == 1 else 'legitimate',
                'confidence': max(probabilities),
                'contributions': {k: v[0] for k, v in contributions.items()}
            }

        except Exception as e:
            self.logger.error(f"AI detection error: {e}")
            return {
                'prediction': 'unknown',
                'confidence': 0.0,
                'contributions': {}
            }

    def _perform_behavioral_analysis(self, user_id: str, email_data: Dict) -> Dict:
        """Perform behavioral analysis"""
        try:
            # Get user profile
            profile = self.profile_manager.get_profile(user_id)
            profile_confidence = profile.confidence_score if profile else 0.0

            # Detect anomalies
            anomalies = self.anomaly_detector.detect_anomalies(user_id, email_data)

            # Calculate behavioral risk score
            risk_score = self.anomaly_detector.calculate_overall_risk_score(anomalies)

            return {
                'anomalies': anomalies,
                'risk_score': risk_score,
                'profile_confidence': profile_confidence
            }

        except Exception as e:
            self.logger.error(f"Behavioral analysis error: {e}")
            return {
                'anomalies': [],
                'risk_score': 0.0,
                'profile_confidence': 0.0
            }

    def _calculate_unified_risk(self, ai_results: Dict, behavioral_results: Dict) -> Dict:
        """Calculate unified risk assessment"""
        # Get AI risk score (convert prediction to risk)
        ai_risk = 0.0
        if ai_results['prediction'] == 'phishing':
            ai_risk = ai_results['confidence']
        elif ai_results['prediction'] == 'legitimate':
            ai_risk = 1.0 - ai_results['confidence']

        # Get behavioral risk score
        behavioral_risk = behavioral_results['risk_score']
        profile_confidence = behavioral_results['profile_confidence']

        # Combine scores with adaptive weighting
        # If behavioral profile is weak, rely more on AI
        if profile_confidence < 0.5:
            ai_weight = 0.8
            behavioral_weight = 0.2
        else:
            ai_weight = self.ai_weight
            behavioral_weight = self.behavioral_weight

        # Calculate unified risk score
        unified_risk = (ai_weight * ai_risk) + (behavioral_weight * behavioral_risk)

        # Determine threat level
        threat_level = ThreatLevel.LOW
        if unified_risk >= 0.8:
            threat_level = ThreatLevel.CRITICAL
        elif unified_risk >= 0.6:
            threat_level = ThreatLevel.HIGH
        elif unified_risk >= 0.4:
            threat_level = ThreatLevel.MEDIUM

        # Calculate overall confidence
        confidence = (ai_results['confidence'] + profile_confidence) / 2.0

        return {
            'risk_score': unified_risk,
            'threat_level': threat_level,
            'confidence': confidence
        }

    def _generate_explanation(self, result: UnifiedDetectionResult,
                              ai_results: Dict, behavioral_results: Dict) -> Dict:
        """Generate human-readable explanation of the detection"""
        risk_factors = []
        explanation_parts = []

        # AI-based risk factors
        if ai_results['prediction'] == 'phishing':
            risk_factors.append("Content analysis indicates phishing patterns")
            explanation_parts.append(f"AI models detected phishing with {ai_results['confidence']:.1%} confidence")

            # Add model contribution details
            contributions = ai_results['contributions']
            if contributions:
                top_model = max(contributions.items(), key=lambda x: x[1])
                explanation_parts.append(f"Primary detection from {top_model[0]} model")

        # Behavioral risk factors
        anomalies = behavioral_results['anomalies']
        if anomalies:
            for anomaly in anomalies:
                risk_factors.append(anomaly.description)

            explanation_parts.append(f"Detected {len(anomalies)} behavioral anomalies")

            # Highlight high-severity anomalies
            high_severity = [a for a in anomalies if a.severity >= 0.7]
            if high_severity:
                explanation_parts.append(f"{len(high_severity)} high-severity behavioral deviations")

        # Generate summary
        if result.final_threat_level in [ThreatLevel.HIGH, ThreatLevel.CRITICAL]:
            summary = f"HIGH RISK: This email shows significant phishing indicators. "
        elif result.final_threat_level == ThreatLevel.MEDIUM:
            summary = f"MEDIUM RISK: This email has some concerning characteristics. "
        else:
            summary = f"LOW RISK: This email appears legitimate. "

        summary += " ".join(explanation_parts)

        # Generate recommendation
        if result.final_threat_level == ThreatLevel.CRITICAL:
            recommendation = "DO NOT interact with this email. Report to security team immediately."
        elif result.final_threat_level == ThreatLevel.HIGH:
            recommendation = "Exercise extreme caution. Verify sender through alternative means before taking any action."
        elif result.final_threat_level == ThreatLevel.MEDIUM:
            recommendation = "Review carefully. Be cautious with links and attachments."
        else:
            recommendation = "Email appears safe, but always remain vigilant."

        return {
            'risk_factors': risk_factors,
            'summary': summary,
            'recommendation': recommendation
        }

    def _convert_to_email_string(self, email_data: Dict) -> str:
        """Convert email data dict to string format for processing"""
        sender = email_data.get('sender', 'unknown@example.com')
        subject = email_data.get('subject', '')
        body = email_data.get('body', '')

        return f"""From: {sender}
To: recipient@example.com
Subject: {subject}
Date: Wed, 06 Sep 2025 10:00:00 +0000

{body}
"""

    def get_user_profile_summary(self, user_id: str) -> Dict:
        """Get summary of user's behavioral profile"""
        profile = self.profile_manager.get_profile(user_id)

        if not profile:
            return {
                'exists': False,
                'message': 'No profile found for user'
            }

        return {
            'exists': True,
            'user_id': user_id,
            'profile_age_days': profile.get_profile_age_days(),
            'sample_count': profile.sample_count,
            'confidence_score': profile.confidence_score,
            'is_mature': profile.is_mature(),
            'typical_hours': list(profile.communication.typical_hours),
            'frequent_contacts': len(profile.communication.frequent_contacts),
            'trusted_domains': len(profile.security.trusted_domains)
        }