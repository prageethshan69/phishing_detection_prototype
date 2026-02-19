"""
Unified Detection Engine with Pre-Trained Models Integration
Combines trained AI models with behavioral analysis
"""

import logging
import pickle
import joblib
import pandas as pd
import numpy as np

from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional
from enum import Enum

logger = logging.getLogger(__name__)

class ThreatLevel(Enum):
    """Threat level classifications"""
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

@dataclass
class UnifiedDetectionResult:
    """Result from unified detection analysis"""
    email_id: str
    ai_prediction: str  # 'phishing' or 'legitimate'
    ai_confidence: float
    ai_model_contributions: Dict[str, float]
    behavioral_anomalies: List[str]
    behavioral_risk_score: float
    user_profile_confidence: float
    final_threat_level: ThreatLevel
    final_risk_score: float
    confidence: float
    primary_risk_factors: List[str]
    explanation_summary: str
    recommendation: str
    processing_time: float
    timestamp: datetime

class UnifiedDetectionEngine:
    """
    Unified detection engine with trained model integration
    """

    def __init__(self, models_path: str = None):
        """
        Initialize the unified detection engine

        Args:
            models_path: Path to saved models directory
        """
        if models_path is None:
            project_root = Path(__file__).parent.parent.parent
            models_path = project_root / 'data' / 'models' / 'ensemble_model.pkl'

        self.models_path = Path(models_path)
        self.trained_model_data = None
        self.ensemble = None
        self.preprocessor = None
        self.feature_columns = None
        self.feature_extractor = None
        self.behavioral_analyzer = None
        self.detailed_explainer = None

        # Load trained models
        self._load_trained_models()

        # Initialize components
        self._init_components()

    def _load_trained_models(self):
        """Load the pre-trained ensemble models"""
        try:
            if self.models_path.exists():
                logger.info(f"Loading trained models from {self.models_path}")
                self.trained_model_data = joblib.load(self.models_path)

                # Extract components
                self.ensemble = self.trained_model_data.get('ensemble')
                self.preprocessor = self.trained_model_data.get('preprocessor')
                self.feature_columns = self.trained_model_data.get('feature_columns', [])

                logger.info(f"✓ Loaded trained ensemble with {len(self.ensemble.models)} models")
                logger.info(f"✓ Model expects {len(self.feature_columns)} features")

            else:
                logger.warning(f"Trained models not found at {self.models_path}")
                logger.warning("Will use heuristic-based detection")

        except Exception as e:
            logger.error(f"Error loading trained models: {e}")
            self.ensemble = None

    def _init_components(self):
        """Initialize additional components"""
        try:
            import sys
            from pathlib import Path

            # Import detailed explainer
            try:
                from ..explainability.detailed_explainer import DetailedExplainer
                self.detailed_explainer = DetailedExplainer()
                logger.info("✓ DetailedExplainer initialized successfully")
            except ImportError as e:
                logger.error(f"Failed to import DetailedExplainer: {e}")
                try:
                    from explainability.detailed_explainer import DetailedExplainer
                    self.detailed_explainer = DetailedExplainer()
                    logger.info("✓ DetailedExplainer initialized successfully (alternate path)")
                except ImportError as e2:
                    logger.error(f"Failed to import DetailedExplainer (alternate): {e2}")
                    self.detailed_explainer = None

            # Import behavioral analyzer
            try:
                from ..behavioral.profile_manager import ProfileManager
                self.behavioral_analyzer = ProfileManager()
                logger.info("✓ ProfileManager initialized successfully")
            except ImportError as e:
                logger.warning(f"Could not initialize ProfileManager: {e}")
                self.behavioral_analyzer = None

        except Exception as e:
            logger.error(f"Error initializing components: {e}", exc_info=True)
            self.detailed_explainer = None
            self.behavioral_analyzer = None

    def analyze_email(self, user_id: str, email_data: Dict) -> UnifiedDetectionResult:
        """
        Analyze email using trained models

        Args:
            user_id: User identifier
            email_data: Email data dictionary

        Returns:
            UnifiedDetectionResult with comprehensive analysis
        """
        start_time = datetime.now()

        try:
            email_id = f"email_{hash(email_data.get('gmail_id', str(datetime.now())))}"

            # Step 1: Extract features from email
            features = self._extract_features_for_model(email_data)

            # Step 2: Get AI Model Prediction
            ai_result = self._get_trained_model_prediction(features, email_data)

            # Step 3: Behavioral Analysis
            behavioral_result = self._get_behavioral_analysis(user_id, email_data)

            # Step 4: Combine Analyses (FIXED - pass email_data)
            combined_result = self._combine_analyses(ai_result, behavioral_result, email_data)

            # Step 5: Generate Detailed Explanation
            explanation = ''
            recommendation = ''

            try:
                if self.detailed_explainer:
                    logger.info("Generating detailed explanation...")
                    explanation = self.detailed_explainer.generate_detailed_explanation(
                        email_data,
                        combined_result
                    )
                    logger.info(f"Generated explanation: {len(explanation)} chars")

                    recommendation = self.detailed_explainer.generate_recommendation(
                        email_data,
                        combined_result
                    )
                    logger.info(f"Generated recommendation: {len(recommendation)} chars")
                else:
                    logger.warning("DetailedExplainer not available")
                    explanation = 'Analysis complete. Check risk factors for details.'
                    recommendation = combined_result.get('recommendation', 'Review email carefully')

            except Exception as e:
                logger.error(f"Error generating explanations: {e}", exc_info=True)
                explanation = 'Unable to generate detailed explanation. See logs for details.'
                recommendation = 'Exercise caution with this email.'

            # Ensure we have something
            if not explanation or len(explanation.strip()) == 0:
                explanation = combined_result.get('explanation_summary',
                                                  'Analysis complete. Check risk factors for details.')

            if not recommendation or len(recommendation.strip()) == 0:
                recommendation = combined_result.get('recommendation', 'Review email carefully')

            # Calculate processing time
            processing_time = (datetime.now() - start_time).total_seconds()

            # Create final result
            result = UnifiedDetectionResult(
                email_id=email_id,
                ai_prediction=combined_result['ai_prediction'],
                ai_confidence=combined_result['ai_confidence'],
                ai_model_contributions=combined_result.get('model_contributions', {}),
                behavioral_anomalies=combined_result.get('behavioral_anomalies', []),
                behavioral_risk_score=combined_result['behavioral_risk_score'],
                user_profile_confidence=combined_result.get('user_profile_confidence', 0.0),
                final_threat_level=combined_result['threat_level'],
                final_risk_score=combined_result['final_risk_score'],
                confidence=combined_result['confidence'],
                primary_risk_factors=combined_result.get('risk_factors', []),
                explanation_summary=explanation,
                recommendation=recommendation,
                processing_time=processing_time,
                timestamp=datetime.now()
            )

            # Store debug info in result for testing
            if 'base_risk_score' in combined_result:
                result.base_risk_score = combined_result['base_risk_score']
            if 'boosted_risk_score' in combined_result:
                result.boosted_risk_score = combined_result['boosted_risk_score']
            if 'risk_boost' in combined_result:
                result.risk_boost = combined_result['risk_boost']
            if 'sender_reputation' in combined_result:
                result.sender_reputation = combined_result['sender_reputation']
            if 'has_high_risk_patterns' in combined_result:
                result.has_high_risk_patterns = combined_result['has_high_risk_patterns']

            logger.info(
                f"Email analysis complete: {email_id} - "
                f"Prediction: {result.ai_prediction}, "
                f"Risk: {result.final_risk_score:.2%}, "
                f"Time: {processing_time:.3f}s"
            )

            return result

        except Exception as e:
            logger.error(f"Error in email analysis: {e}", exc_info=True)
            return self._create_default_result(email_data, str(e))

    def _extract_features_for_model(self, email_data: Dict) -> pd.DataFrame:
        """
        Extract features using direct method (bypassing problematic pipeline)

        Args:
            email_data: Email data dictionary

        Returns:
            DataFrame with extracted features
        """
        try:
            logger.info(f"Extracting features for: {email_data.get('subject', 'No subject')[:50]}")

            # Import feature extractor
            import sys
            from pathlib import Path

            project_root = Path(__file__).parent.parent.parent
            sys.path.insert(0, str(project_root))

            from src.email_processor.feature_extractor import FeatureExtractor

            # Create extractor instance
            extractor = FeatureExtractor()

            # Create parsed email dictionary format
            parsed_email = {
                'sender': email_data.get('sender', ''),
                'subject': email_data.get('subject', ''),
                'body': email_data.get('body', ''),
                'to': email_data.get('recipient', ''),
                'date': email_data.get('timestamp', '')
            }

            logger.info(f"Extracting features from email with {len(parsed_email['body'])} char body")

            # Extract features directly
            features = extractor.extract_features(parsed_email)

            # Convert to dictionary
            feature_dict = extractor.features_to_dict(features)

            logger.info(f"Successfully extracted {len(feature_dict)} features")

            # Convert to DataFrame
            features_df = pd.DataFrame([feature_dict])

            # Ensure all expected features are present
            if self.feature_columns:
                # Add missing columns with zeros
                for col in self.feature_columns:
                    if col not in features_df.columns:
                        features_df[col] = 0

                # Reorder columns to match training
                features_df = features_df[self.feature_columns]

            # Log statistics
            non_zero = (features_df != 0).sum(axis=1).values[0]
            logger.info(f"Non-zero features: {non_zero}/{len(features_df.columns)}")

            # Log key features for debugging
            key_features = ['urgency_keywords', 'financial_keywords', 'sender_reputation_score']
            for feat in key_features:
                if feat in features_df.columns:
                    val = features_df[feat].values[0]
                    logger.info(f"  {feat}: {val}")

            return features_df

        except Exception as e:
            logger.error(f"Error in direct feature extraction: {e}", exc_info=True)

            # Return zeros as fallback
            if self.feature_columns:
                logger.warning("Returning zero features as fallback")
                return pd.DataFrame(np.zeros((1, len(self.feature_columns))),
                                    columns=self.feature_columns)
            else:
                logger.warning("Returning 29 zero features as fallback")
                return pd.DataFrame(np.zeros((1, 29)),
                                    columns=[f'feature_{i}' for i in range(29)])

    # def _format_email_for_extraction(self, email_data: Dict) -> str:
    #     """Format email data as string for feature extraction"""
    #     return f"""From: {email_data.get('sender', 'unknown@example.com')}
    # To: recipient@example.com
    # Subject: {email_data.get('subject', '')}
    # Date: {email_data.get('timestamp', datetime.now().isoformat())}
    #
    # {email_data.get('body', '')}
    # """

    def _extract_simple_features(self, email_data: Dict) -> pd.DataFrame:
        """Simplified feature extraction"""
        subject = email_data.get('subject', '')
        body = email_data.get('body', '')
        sender = email_data.get('sender', '')
        urls = email_data.get('urls', [])

        features = {
            'subject_length': len(subject),
            'body_length': len(body),
            'num_urls': len(urls),
            'has_urgent_words': int(any(word in (subject + body).lower()
                                       for word in ['urgent', 'immediately', 'verify'])),
            'has_financial_words': int(any(word in (subject + body).lower()
                                          for word in ['account', 'payment', 'suspended'])),
            'sender_suspicious': int(any(tld in sender.lower()
                                        for tld in ['.tk', '.ml', '.ga'])),
            'subject_all_caps': int(subject.isupper() and len(subject) > 10),
            'num_exclamation': (subject + body).count('!'),
            'num_question': (subject + body).count('?'),
        }

        if self.feature_columns:
            for col in self.feature_columns:
                if col not in features:
                    features[col] = 0

            df = pd.DataFrame([features])
            df = df[self.feature_columns]
            return df

        return pd.DataFrame([features])

    def _get_trained_model_prediction(self, features: pd.DataFrame, email_data: Dict) -> Dict:
        """Get prediction from trained ensemble models with sender reputation"""
        try:
            if self.ensemble is not None:
                logger.info("Using trained ensemble models for prediction")

                prediction = self.ensemble.predict(features)[0]
                proba = self.ensemble.predict_proba(features)[0]

                contributions = self.ensemble.get_model_contributions(features)
                model_contribs = {name: float(contrib[0]) for name, contrib in contributions.items()}

                ai_prediction = 'phishing' if prediction == 1 else 'legitimate'
                ai_confidence = float(proba[prediction])
                raw_score = float(proba[1])

                # Extract sender reputation from features
                sender_reputation = 0.5  # Default
                if 'sender_reputation_score' in features.columns:
                    sender_reputation = float(features['sender_reputation_score'].values[0])

                logger.info(f"Trained model prediction: {ai_prediction} "
                            f"(confidence: {ai_confidence:.2%}, phishing_prob: {raw_score:.2%})")
                logger.info(f"Sender reputation score: {sender_reputation:.2f}")

                risk_factors = self._extract_risk_factors_from_features(features, email_data)

                if sender_reputation >= 0.8:
                    risk_factors.append("✅ From highly reputable sender")
                elif sender_reputation <= 0.2:
                    risk_factors.append("🚨 From suspicious sender domain")

                result = {
                    'ai_prediction': ai_prediction,
                    'ai_confidence': ai_confidence,
                    'model_contributions': model_contribs,
                    'raw_score': raw_score,
                    'risk_factors': risk_factors,
                    'sender_reputation': sender_reputation
                }

                # DEBUG: Verify sender_reputation is in result
                logger.info(f"DEBUG: Returning result with sender_reputation = {result.get('sender_reputation')}")

                return result
            else:
                logger.info("Trained models not available, using heuristic prediction")
                return self._heuristic_prediction(email_data)

        except Exception as e:
            logger.error(f"Error in trained model prediction: {e}", exc_info=True)
            return self._heuristic_prediction(email_data)

    def _extract_risk_factors_from_features(self, features: pd.DataFrame, email_data: Dict) -> List[str]:
        """Extract human-readable risk factors from features"""
        risk_factors = []

        try:
            feature_dict = features.iloc[0].to_dict()

            # Urgency keywords (HIGH PRIORITY)
            urgency_count = feature_dict.get('urgency_keywords', 0)
            if urgency_count >= 3:
                risk_factors.append(f"🚨 URGENT: Contains {int(urgency_count)} urgency keywords")
            elif urgency_count >= 1:
                risk_factors.append(f"⚠️ Contains {int(urgency_count)} urgency keyword(s)")

            # Financial keywords (HIGH PRIORITY)
            financial_count = feature_dict.get('financial_keywords', 0)
            if financial_count >= 3:
                risk_factors.append(f"🚨 FINANCIAL: Contains {int(financial_count)} financial/account terms")
            elif financial_count >= 1:
                risk_factors.append(f"⚠️ Contains {int(financial_count)} financial term(s)")

            # Social engineering (HIGH PRIORITY)
            social_eng_count = feature_dict.get('social_engineering_keywords', 0)
            if social_eng_count >= 2:
                risk_factors.append(f"🚨 SOCIAL ENGINEERING: Contains {int(social_eng_count)} manipulation tactics")
            elif social_eng_count >= 1:
                risk_factors.append(f"⚠️ Contains social engineering language")

            # Dangerous combination
            if urgency_count >= 1 and financial_count >= 1:
                risk_factors.append("🚨 CRITICAL: Urgency + Financial terms combination")

            # URLs
            url_count = feature_dict.get('url_count', 0)
            if url_count > 10:
                risk_factors.append(f"⚠️ Contains many URLs ({int(url_count)})")

            # Suspicious TLDs
            suspicious_tlds = feature_dict.get('suspicious_tlds', 0)
            if suspicious_tlds > 0:
                risk_factors.append(f"🚨 Contains {int(suspicious_tlds)} suspicious domain(s)")

            # Subject analysis
            if feature_dict.get('subject_exclamation_count', 0) >= 2:
                risk_factors.append("⚠️ Excessive punctuation in subject")

            if feature_dict.get('subject_capital_ratio', 0) > 0.6:
                risk_factors.append("⚠️ Subject heavily capitalized")

        except Exception as e:
            logger.error(f"Error extracting risk factors: {e}")

        return risk_factors

    def _heuristic_prediction(self, email_data: Dict) -> Dict:
        """Enhanced heuristic prediction"""
        risk_score = 0.0
        risk_factors = []

        subject = email_data.get('subject', '').lower()
        body = email_data.get('body', '').lower()
        sender = email_data.get('sender', '').lower()
        urls = email_data.get('urls', [])
        full_text = subject + " " + body

        has_urgent = any(word in full_text for word in ['urgent', 'immediately', '24 hours'])
        has_verify = any(word in full_text for word in ['verify', 'confirm', 'restore'])

        if has_urgent and has_verify:
            risk_score += 0.35
            risk_factors.append("Combines urgency with verification request")

        # Brand detection
        brands = ['paypal', 'amazon', 'bank', 'microsoft', 'apple']
        if any(brand in full_text for brand in brands):
            if not any(brand in sender for brand in brands):
                risk_score += 0.3
                risk_factors.append("Brand impersonation detected")

        ai_prediction = 'phishing' if risk_score > 0.5 else 'legitimate'
        ai_confidence = risk_score if ai_prediction == 'phishing' else (1 - risk_score)

        return {
            'ai_prediction': ai_prediction,
            'ai_confidence': ai_confidence,
            'model_contributions': {'heuristic': risk_score},
            'raw_score': risk_score,
            'risk_factors': risk_factors
        }

    def _get_behavioral_analysis(self, user_id: str, email_data: Dict) -> Dict:
        """Get behavioral analysis results"""
        try:
            if not self.behavioral_analyzer:
                return {
                    'behavioral_risk_score': 0.0,
                    'behavioral_anomalies': [],
                    'user_profile_confidence': 0.0
                }

            sender = email_data.get('sender', '')
            result = self.behavioral_analyzer.analyze_sender(user_id, sender, email_data)

            return {
                'behavioral_risk_score': result.get('risk_score', 0.0),
                'behavioral_anomalies': result.get('anomalies', []),
                'user_profile_confidence': result.get('confidence', 0.0)
            }

        except Exception as e:
            logger.error(f"Error in behavioral analysis: {e}")
            return {
                'behavioral_risk_score': 0.0,
                'behavioral_anomalies': [],
                'user_profile_confidence': 0.0
            }

    def _combine_analyses(self, ai_result: Dict, behavioral_result: Dict, email_data: Dict) -> Dict:
        """
        Combine AI and behavioral analyses with sender intelligence
        Prioritize urgency/phishing patterns over sender reputation
        """

        logger.info(f"DEBUG: _combine_analyses received ai_result keys: {list(ai_result.keys())}")
        sender_reputation = ai_result.get('sender_reputation', None)
        logger.info(f"DEBUG: sender_reputation value = {sender_reputation}")

        if sender_reputation is None:
            logger.warning("⚠️ sender_reputation is None! Using default 0.5")
            sender_reputation = 0.5

        ai_weight = 0.7
        behavioral_weight = 0.3

        ai_score = ai_result['raw_score']
        behavioral_score = behavioral_result['behavioral_risk_score']

        # Calculate base combined risk score
        base_risk_score = (ai_weight * ai_score) + (behavioral_weight * behavioral_score)

        logger.info(f"Base risk calculation: AI({ai_score:.2%}) * {ai_weight} + "
                    f"Behavioral({behavioral_score:.2%}) * {behavioral_weight} = {base_risk_score:.2%}")

        # ========================================================================
        # WHITELIST CHECKS: Override for clearly safe patterns
        # ========================================================================
        is_clearly_safe = False
        subject = email_data.get('subject', '').lower()
        body = email_data.get('body', '').lower()
        sender = email_data.get('sender', '').lower()

        # Pattern 1: Facebook group notifications and updates
        if 'facebook' in sender and sender_reputation >= 0.8:
            facebook_safe_patterns = [
                'post in',
                'needs approval',
                'group update',
                'commented on',
                'replied to',
                'notification',
                'friend request',
                'message from',
                'sent you a message',
                'tagged you',
                'invited you',
                'activity in'
            ]

            if any(pattern in subject or pattern in body for pattern in facebook_safe_patterns):
                is_clearly_safe = True
                base_risk_score = min(base_risk_score, 0.22)
                logger.info("✅ CLEARLY SAFE: Facebook notification/group activity")

        # Pattern 2: Other social media notifications
        if not is_clearly_safe:
            social_platforms = {
                'linkedin': ['has a new update', 'connection request', 'job alert', 'profile view', 'message from'],
                'instagram': ['liked your', 'commented on', 'started following', 'sent you a message'],
                'twitter': ['new notification', 'mentioned you', 'retweeted', 'liked your tweet'],
                'x.com': ['new notification', 'mentioned you', 'reposted', 'liked your post'],
                'reddit': ['new message', 'comment reply', 'post reply', 'upvoted'],
                'tiktok': ['liked your video', 'commented on', 'started following']
            }

            for platform, patterns in social_platforms.items():
                if platform in sender and sender_reputation >= 0.8:
                    if any(pattern in subject or pattern in body for pattern in patterns):
                        is_clearly_safe = True
                        base_risk_score = min(base_risk_score, 0.22)
                        logger.info(f"✅ CLEARLY SAFE: {platform.title()} notification")
                        break

        # Pattern 3: Transactional emails from verified senders
        if not is_clearly_safe and sender_reputation >= 0.9:
            transactional_patterns = [
                'order', 'shipped', 'delivery', 'receipt', 'confirmation',
                'tracking', 'invoice', 'payment received', 'subscription',
                'welcome', 'thank you for', 'successfully', 'completed'
            ]

            if any(pattern in subject for pattern in transactional_patterns):
                is_clearly_safe = True
                base_risk_score = min(base_risk_score, 0.20)
                logger.info("✅ CLEARLY SAFE: Transactional email from verified sender")

        # Pattern 4: General notifications from legitimate services
        if not is_clearly_safe and sender_reputation >= 0.9:
            notification_keywords = [
                'notification', 'alert', 'reminder', 'update',
                'weekly digest', 'daily summary', 'newsletter'
            ]

            if any(keyword in subject for keyword in notification_keywords):
                # Check for absence of phishing indicators
                risk_factors = ai_result.get('risk_factors', [])
                has_urgency = any('🚨 URGENT' in f for f in risk_factors)
                has_financial = any('🚨 FINANCIAL' in f for f in risk_factors)
                has_critical = any('🚨 CRITICAL' in f for f in risk_factors)

                if not (has_urgency or has_financial or has_critical):
                    is_clearly_safe = True
                    base_risk_score = min(base_risk_score, 0.25)
                    logger.info("✅ CLEARLY SAFE: Routine notification from verified sender")

        # Pattern 5: Reputable sender with no phishing indicators
        if not is_clearly_safe and sender_reputation >= 0.9:
            risk_factors = ai_result.get('risk_factors', [])
            has_urgency = any('🚨 URGENT' in f or ('⚠️ Contains' in f and 'urgency' in f.lower()) for f in risk_factors)
            has_financial = any('🚨 FINANCIAL' in f or 'financial' in f.lower() for f in risk_factors)
            has_social_eng = any('🚨 SOCIAL ENGINEERING' in f for f in risk_factors)
            has_critical = any('🚨 CRITICAL' in f for f in risk_factors)
            has_suspicious_url = any('suspicious domain' in f.lower() for f in risk_factors)

            if not (has_urgency or has_financial or has_social_eng or has_critical or has_suspicious_url):
                is_clearly_safe = True
                base_risk_score = min(base_risk_score, 0.25)
                logger.info("✅ CLEARLY SAFE: Reputable sender with no phishing indicators")

        # Apply safe pattern cap
        if is_clearly_safe:
            logger.info(f"🛡️ SAFE PATTERN DETECTED: Risk capped at {base_risk_score:.2%}")

        # ========================================================================
        # PRIORITY 1: Check for high-risk phishing patterns
        # These patterns INCREASE risk regardless of sender
        # ========================================================================
        risk_boost = 0.0
        has_high_risk_patterns = False

        # Analyze risk factors for dangerous patterns
        risk_factors = ai_result.get('risk_factors', [])
        risk_factors_str = ' '.join(risk_factors).lower()

        # Pattern 1: CRITICAL - Urgency + Financial combination
        if '🚨 CRITICAL: Urgency + Financial' in ' '.join(risk_factors):
            risk_boost += 0.25  # Add 25% to risk
            has_high_risk_patterns = True
            logger.info("🚨 CRITICAL PATTERN: Urgency + Financial combination (+25% risk)")

        # Pattern 2: Multiple urgency keywords (3+)
        if '🚨 URGENT: Contains 3' in ' '.join(risk_factors) or '🚨 URGENT: Contains 4' in ' '.join(risk_factors):
            risk_boost += 0.15  # Add 15% to risk
            has_high_risk_patterns = True
            logger.info("🚨 HIGH URGENCY: Multiple urgency keywords (+15% risk)")

        # Pattern 3: Social engineering detected
        if '🚨 SOCIAL ENGINEERING' in ' '.join(risk_factors):
            risk_boost += 0.10  # Add 10% to risk
            has_high_risk_patterns = True
            logger.info("🚨 SOCIAL ENGINEERING detected (+10% risk)")

        # Pattern 4: Suspicious TLDs
        if '🚨 Contains' in ' '.join(risk_factors) and 'suspicious domain' in risk_factors_str:
            risk_boost += 0.20  # Add 20% to risk
            has_high_risk_patterns = True
            logger.info("🚨 SUSPICIOUS DOMAINS detected (+20% risk)")

        # Pattern 5: AI model very confident it's phishing
        if ai_result.get('ai_prediction') == 'phishing' and ai_score >= 0.90:
            risk_boost += 0.10  # Add 10% to risk
            has_high_risk_patterns = True
            logger.info("🚨 HIGH AI CONFIDENCE in phishing (+10% risk)")

        # Apply risk boost BEFORE sender adjustment
        boosted_risk_score = min(1.0, base_risk_score + risk_boost)

        if risk_boost > 0:
            logger.info(f"📈 RISK BOOST APPLIED: {base_risk_score:.2%} → {boosted_risk_score:.2%} (+{risk_boost:.2%})")

        # ========================================================================
        # PRIORITY 2: Apply sender reputation adjustment
        # ========================================================================
        final_risk_score = boosted_risk_score
        adjustment_applied = False

        # If high-risk patterns detected, limit sender reputation benefit
        if has_high_risk_patterns:
            # For high-risk patterns, reduce the benefit of reputable senders
            if sender_reputation >= 0.8:
                # Only reduce by 20% instead of much more when high-risk patterns present
                adjustment_factor = 0.8  # Reduce to 80% of boosted score
                final_risk_score = boosted_risk_score * adjustment_factor

                logger.info(f"⚠️ Limited sender benefit due to high-risk patterns: "
                            f"{boosted_risk_score:.2%} → {final_risk_score:.2%}")
                adjustment_applied = True

            elif sender_reputation <= 0.2:
                # Still increase for suspicious senders
                adjustment_factor = 1.3
                final_risk_score = min(1.0, boosted_risk_score * adjustment_factor)

                logger.info(f"🚨 SUSPICIOUS SENDER + high risk: "
                            f"{boosted_risk_score:.2%} → {final_risk_score:.2%}")
                adjustment_applied = True

            else:
                logger.info(f"⚠️ High risk patterns - maintaining risk at {boosted_risk_score:.2%}")

        else:
            # No high-risk patterns - apply full sender reputation adjustment

            # HIGH REPUTATION SENDER - Reduce risk significantly
            if sender_reputation >= 0.8:
                # More aggressive reduction for clearly safe emails
                if is_clearly_safe:
                    adjustment_factor = 0.12  # Very aggressive - reduce to 12%
                    logger.info(f"✓ REPUTABLE SENDER + SAFE PATTERN")
                elif boosted_risk_score >= 0.85:
                    adjustment_factor = 0.6  # Less aggressive for high base risk
                    logger.info(f"✓ REPUTABLE SENDER (high base risk)")
                else:
                    adjustment_factor = 0.25  # Aggressive reduction
                    logger.info(f"✓ REPUTABLE SENDER (normal base risk)")

                final_risk_score = boosted_risk_score * adjustment_factor

                logger.info(f"✓ REPUTABLE SENDER ADJUSTMENT: {boosted_risk_score:.2%} → {final_risk_score:.2%} "
                            f"(factor: {adjustment_factor})")
                adjustment_applied = True

            # SUSPICIOUS SENDER - Increase risk
            elif sender_reputation <= 0.2:
                adjustment_factor = 1.4
                final_risk_score = min(1.0, boosted_risk_score * adjustment_factor)

                logger.info(f"⚠️ SUSPICIOUS SENDER: {boosted_risk_score:.2%} → {final_risk_score:.2%} "
                            f"(increased by 40%)")
                adjustment_applied = True

            # MODERATE REPUTATION - Small reduction
            elif 0.6 <= sender_reputation < 0.8:
                adjustment_factor = 0.7
                final_risk_score = boosted_risk_score * adjustment_factor

                logger.info(f"→ MODERATE SENDER: {boosted_risk_score:.2%} → {final_risk_score:.2%}")
                adjustment_applied = True

        if not adjustment_applied:
            logger.info(f"No sender adjustment (reputation: {sender_reputation:.2f})")

        # Ensure risk score stays within bounds
        final_risk_score = max(0.0, min(1.0, final_risk_score))

        # ========================================================================
        # Determine threat level
        # ========================================================================
        if final_risk_score >= 0.85:
            threat_level = ThreatLevel.CRITICAL
        elif final_risk_score >= 0.7:
            threat_level = ThreatLevel.HIGH
        elif final_risk_score >= 0.4:
            threat_level = ThreatLevel.MEDIUM
        else:
            threat_level = ThreatLevel.LOW

        confidence = (ai_result['ai_confidence'] + behavioral_result['user_profile_confidence']) / 2

        risk_factors.extend(behavioral_result['behavioral_anomalies'])

        # Update prediction based on final risk
        adjusted_prediction = 'phishing' if final_risk_score >= 0.6 else 'legitimate'

        if adjusted_prediction != ai_result['ai_prediction']:
            logger.info(f"✓ Prediction adjusted: {ai_result['ai_prediction']} → {adjusted_prediction}")

        return {
            'ai_prediction': adjusted_prediction,
            'ai_confidence': ai_result['ai_confidence'],
            'model_contributions': ai_result['model_contributions'],
            'behavioral_risk_score': behavioral_score,
            'behavioral_anomalies': behavioral_result['behavioral_anomalies'],
            'user_profile_confidence': behavioral_result['user_profile_confidence'],
            'final_risk_score': final_risk_score,
            'threat_level': threat_level,
            'confidence': confidence,
            'risk_factors': risk_factors,
            'explanation_summary': '',
            'recommendation': '',
            'base_risk_score': base_risk_score,
            'boosted_risk_score': boosted_risk_score,
            'risk_boost': risk_boost,
            'sender_reputation': sender_reputation,
            'has_high_risk_patterns': has_high_risk_patterns,
            'is_clearly_safe': is_clearly_safe
        }

    def _create_default_result(self, email_data: Dict, error_msg: str) -> UnifiedDetectionResult:
        """Create safe default result when analysis fails"""
        email_id = f"email_{hash(email_data.get('gmail_id', str(datetime.now())))}"

        return UnifiedDetectionResult(
            email_id=email_id,
            ai_prediction='legitimate',
            ai_confidence=0.5,
            ai_model_contributions={},
            behavioral_anomalies=[],
            behavioral_risk_score=0.0,
            user_profile_confidence=0.0,
            final_threat_level=ThreatLevel.MEDIUM,
            final_risk_score=0.5,
            confidence=0.5,
            primary_risk_factors=[f"Analysis error: {error_msg}"],
            explanation_summary="Unable to complete full analysis. Please review manually.",
            recommendation="Review this email carefully and verify sender identity.",
            processing_time=0.0,
            timestamp=datetime.now()
        )