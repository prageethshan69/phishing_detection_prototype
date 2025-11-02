import logging
from typing import List, Dict
from .gmail_service import GmailService
from .domain_whitelist import is_trusted_domain, extract_domain
from ..unified.detection_engine import UnifiedDetectionEngine
from ..database.email_database import EmailDatabase
from ..feedback.feedback_handler import FeedbackHandler

logger = logging.getLogger(__name__)


class EmailAnalyzer:
    """
    Enhanced Email Analyzer with:
    - Improved false positive handling
    - Domain whitelisting
    - Detailed explanations
    - User feedback integration
    """

    def __init__(self, user_id='default_user'):
        self.user_id = user_id
        self.gmail_service = GmailService()
        self.detection_engine = UnifiedDetectionEngine()
        self.database = EmailDatabase()
        self.feedback_handler = FeedbackHandler()
        self.is_running = False

        logger.info("Starting email analysis service...")

        # Authenticate on initialization
        if not self.gmail_service.authenticate():
            logger.error("Failed to authenticate Gmail service on initialization")

    def analyze_new_emails(self, max_emails=20) -> Dict:
        """Analyze new emails from Gmail with improved accuracy"""

        logger.info("Checking for new emails...")

        if not self.gmail_service.ensure_authenticated():
            logger.error("Gmail service authentication failed")
            return {
                'success': False,
                'error': 'Gmail authentication failed',
                'processed': 0,
                'phishing': 0,
                'legitimate': 0,
                'total': 0
            }

        try:
            emails = self.gmail_service.get_recent_emails(
                max_results=max_emails,
                query='is:unread'
            )

            if not emails:
                logger.info("No new emails found")
                return {
                    'success': True,
                    'processed': 0,
                    'phishing': 0,
                    'legitimate': 0,
                    'total': 0,
                    'message': 'No new emails to analyze'
                }

            logger.info(f"Found {len(emails)} emails to analyze")

            processed_count = 0
            phishing_count = 0
            legitimate_count = 0
            skipped_count = 0
            whitelisted_count = 0

            for email_data in emails:
                gmail_id = email_data.get('gmail_id')

                if not gmail_id:
                    logger.warning("Email without gmail_id, skipping")
                    continue

                # Check if already analyzed
                existing = self.database.get_email_by_gmail_id(gmail_id)
                if existing:
                    logger.info(f"Email {gmail_id} already analyzed, skipping")
                    skipped_count += 1
                    continue

                # Analyze email
                try:
                    result = self._analyze_with_improvements(email_data)

                    # Store in database (NO ML explanation)
                    success = self.database.add_analyzed_email(email_data, result)

                    if success:
                        processed_count += 1

                        is_phishing = (result.ai_prediction == 'phishing')

                        if is_phishing:
                            phishing_count += 1
                        else:
                            legitimate_count += 1

                        sender = email_data.get('sender', '')
                        if is_trusted_domain(sender):
                            whitelisted_count += 1
                            logger.info(f"Whitelisted domain: {extract_domain(sender)}")

                        logger.info(
                            f"Analyzed email: {email_data.get('subject', 'No subject')[:50]} - "
                            f"Prediction: {result.ai_prediction}, "
                            f"Risk: {result.final_risk_score:.2f}, "
                            f"Threat: {result.final_threat_level}"
                        )
                    else:
                        logger.error(f"Failed to store email {gmail_id} in database")

                except Exception as e:
                    logger.error(f"Error analyzing email {gmail_id}: {e}", exc_info=True)
                    continue

            result_msg = f"Processed {processed_count} new emails"
            if skipped_count > 0:
                result_msg += f", skipped {skipped_count} already analyzed"
            if whitelisted_count > 0:
                result_msg += f", {whitelisted_count} from trusted domains"

            logger.info(f"Analysis complete: {result_msg}")

            return {
                'success': True,
                'processed': processed_count,
                'phishing': phishing_count,
                'legitimate': legitimate_count,
                'total': len(emails),
                'skipped': skipped_count,
                'whitelisted': whitelisted_count,
                'message': result_msg
            }

        except Exception as e:
            logger.error(f"Error in analyze_new_emails: {e}", exc_info=True)
            return {
                'success': False,
                'error': str(e),
                'processed': 0,
                'phishing': 0,
                'legitimate': 0,
                'total': 0
            }

    def _analyze_with_improvements(self, email_data: Dict):
        """
        Analyze email with improved accuracy and explanations

        Improvements:
        - Domain whitelisting
        - Risk score adjustments
        - Conservative classification
        """
        sender = email_data.get('sender', '')
        subject = email_data.get('subject', '')

        # Run base detection
        result = self.detection_engine.analyze_email(
            user_id=self.user_id,
            email_data=email_data
        )

        # Apply whitelist adjustments
        if is_trusted_domain(sender):
            original_risk = result.final_risk_score
            domain = extract_domain(sender)

            # Reduce risk for trusted domains (but don't eliminate it entirely)
            if result.final_risk_score < 0.7:  # Only adjust if not extremely suspicious
                result.final_risk_score = result.final_risk_score * 0.6  # Reduce by 40%

                logger.info(
                    f"Trusted domain adjustment: {domain} - "
                    f"Risk reduced from {original_risk:.2f} to {result.final_risk_score:.2f}"
                )

                # Update prediction if risk is now low
                if result.final_risk_score < 0.4 and result.ai_prediction == 'phishing':
                    result.ai_prediction = 'legitimate'
                    logger.info("Prediction changed to legitimate due to trusted domain")

        # Apply conservative classification logic
        result = self._apply_conservative_classification(result, email_data)

        return result

    def _apply_conservative_classification(self, result, email_data: Dict):
        """
        Apply conservative classification to reduce false positives

        Rules:
        - Require higher confidence for phishing classification
        - Check for multiple risk indicators
        - Be cautious with borderline cases
        """
        risk_score = result.final_risk_score
        ai_prediction = result.ai_prediction
        ai_confidence = result.ai_confidence
        behavioral_risk = result.behavioral_risk_score

        # Count risk indicators
        risk_indicators = 0

        if risk_score > 0.6:
            risk_indicators += 1

        if ai_confidence > 0.7:
            risk_indicators += 1

        if behavioral_risk > 0.5:
            risk_indicators += 1

        # Check for suspicious patterns in content
        subject = email_data.get('subject', '').lower()
        body = email_data.get('body', '').lower()

        urgent_words = ['urgent', 'immediately', 'act now', 'suspended', 'verify']
        if any(word in subject + body for word in urgent_words):
            risk_indicators += 1

        # Conservative rule: Need at least 2 risk indicators for phishing classification
        if ai_prediction == 'phishing' and risk_indicators < 2:
            logger.info(
                f"Downgrading phishing classification - only {risk_indicators} risk indicators"
            )
            result.ai_prediction = 'legitimate'
            result.final_risk_score = result.final_risk_score * 0.7

        # For borderline cases (0.4-0.6), be more conservative
        if 0.4 <= risk_score <= 0.6:
            if ai_confidence < 0.6:  # Low confidence
                logger.info("Borderline case with low confidence - classifying as legitimate")
                result.ai_prediction = 'legitimate'
                result.final_risk_score = min(result.final_risk_score, 0.45)

        return result

    def analyze_single_email(self, gmail_id: str) -> Dict:
        """
        Analyze a single specific email by Gmail ID

        Args:
            gmail_id: Gmail message ID

        Returns:
            Dict with analysis results
        """
        try:
            # Check if already analyzed
            existing = self.database.get_email_by_gmail_id(gmail_id)
            if existing:
                return {
                    'success': True,
                    'message': 'Email already analyzed',
                    'email': existing
                }

            # Fetch email details
            if not self.gmail_service.ensure_authenticated():
                return {
                    'success': False,
                    'error': 'Gmail authentication failed'
                }

            # Get email data (you'll need to implement this in gmail_service)
            email_data = self.gmail_service.get_email_by_id(gmail_id)

            if not email_data:
                return {
                    'success': False,
                    'error': 'Email not found'
                }

            # Analyze
            result = self._analyze_with_improvements(email_data)

            # Store
            success = self.database.add_analyzed_email(email_data, result, ml_explanation)

            if success:
                return {
                    'success': True,
                    'message': 'Email analyzed successfully',
                    'result': result
                }
            else:
                return {
                    'success': False,
                    'error': 'Failed to store analysis'
                }

        except Exception as e:
            logger.error(f"Error analyzing single email {gmail_id}: {e}")
            return {
                'success': False,
                'error': str(e)
            }

    def reanalyze_email(self, email_id: int) -> Dict:
        """
        Re-analyze an email from database with current models

        Args:
            email_id: Database email ID

        Returns:
            Dict with reanalysis results
        """
        try:
            # Get email from database
            email = self.database.get_email_by_id(email_id)

            if not email:
                return {
                    'success': False,
                    'error': 'Email not found in database'
                }

            # Prepare email data
            email_data = {
                'gmail_id': email['gmail_id'],
                'sender': email['sender'],
                'subject': email['subject'],
                'body': email['body'],
                'timestamp': email['timestamp'],
                'urls': []  # Extract from body if needed
            }

            # Re-analyze
            result = self._analyze_with_improvements(email_data)

            # Update in database
            success = self.database.add_analyzed_email(email_data, result)

            if success:
                return {
                    'success': True,
                    'message': 'Email re-analyzed successfully',
                    'old_risk': email['risk_score'],
                    'new_risk': result.final_risk_score,
                    'old_classification': 'phishing' if email['is_phishing'] else 'legitimate',
                    'new_classification': result.ai_prediction
                }
            else:
                return {
                    'success': False,
                    'error': 'Failed to update analysis'
                }

        except Exception as e:
            logger.error(f"Error re-analyzing email {email_id}: {e}")
            return {
                'success': False,
                'error': str(e)
            }

    def record_user_feedback(self, email_id: int, is_actually_phishing: bool,
                             comment: str = "") -> Dict:
        """
        Record user feedback on email classification

        Args:
            email_id: Database email ID
            is_actually_phishing: User's assessment
            comment: Optional user comment

        Returns:
            Dict with feedback recording status
        """
        try:
            email = self.database.get_email_by_id(email_id)

            if not email:
                return {
                    'success': False,
                    'error': 'Email not found'
                }

            # Record feedback
            feedback = self.feedback_handler.record_feedback(
                email_id=email_id,
                gmail_id=email['gmail_id'],
                predicted_phishing=bool(email['is_phishing']),
                actual_phishing=is_actually_phishing,
                user_comment=comment
            )

            # If classification was wrong, log for model improvement
            if feedback['correct']:
                logger.info(f"User confirmed correct classification for email {email_id}")
            else:
                logger.warning(
                    f"User reported incorrect classification for email {email_id}: "
                    f"Predicted={email['is_phishing']}, Actual={is_actually_phishing}"
                )

            return {
                'success': True,
                'message': 'Feedback recorded successfully',
                'feedback': feedback
            }

        except Exception as e:
            logger.error(f"Error recording feedback for email {email_id}: {e}")
            return {
                'success': False,
                'error': str(e)
            }

    def get_email_summary(self) -> Dict:
        """Get summary of analyzed emails with accuracy stats"""
        try:
            # Get database statistics
            stats = self.database.get_statistics()

            # Get user feedback accuracy
            feedback_stats = self.feedback_handler.get_accuracy_stats()

            result = {
                'success': True,
                'statistics': stats
            }

            if feedback_stats:
                result['feedback'] = feedback_stats
                result['user_verified_accuracy'] = feedback_stats['accuracy']

            return result

        except Exception as e:
            logger.error(f"Error getting email summary: {e}")
            return {
                'success': False,
                'error': str(e)
            }

    def get_false_positives(self) -> List[Dict]:
        """
        Get list of potential false positives for review

        Returns emails marked as phishing with lower confidence
        """
        try:
            phishing_emails = self.database.get_phishing_emails(limit=100)

            # Filter for potential false positives:
            # - Risk score between 0.5-0.7 (borderline)
            # - From known domains
            potential_fps = []

            for email in phishing_emails:
                is_borderline = 0.5 <= email['risk_score'] <= 0.7
                from_known_domain = is_trusted_domain(email['sender'])

                if is_borderline or from_known_domain:
                    email['fp_reason'] = []
                    if is_borderline:
                        email['fp_reason'].append('Borderline risk score')
                    if from_known_domain:
                        email['fp_reason'].append('From trusted domain')

                    potential_fps.append(email)

            logger.info(f"Found {len(potential_fps)} potential false positives for review")
            return potential_fps

        except Exception as e:
            logger.error(f"Error getting false positives: {e}")
            return []

    def batch_reanalyze(self, email_ids: List[int] = None) -> Dict:
        """
        Re-analyze multiple emails (useful after model updates)

        Args:
            email_ids: List of email IDs to reanalyze, or None for all

        Returns:
            Dict with batch reanalysis results
        """
        try:
            if email_ids is None:
                # Get all emails
                all_emails = self.database.get_all_emails(limit=1000)
                email_ids = [e['id'] for e in all_emails]

            results = {
                'total': len(email_ids),
                'reanalyzed': 0,
                'changed_classification': 0,
                'errors': 0
            }

            for email_id in email_ids:
                result = self.reanalyze_email(email_id)

                if result['success']:
                    results['reanalyzed'] += 1

                    if result['old_classification'] != result['new_classification']:
                        results['changed_classification'] += 1
                        logger.info(
                            f"Email {email_id} classification changed: "
                            f"{result['old_classification']} -> {result['new_classification']}"
                        )
                else:
                    results['errors'] += 1

            logger.info(
                f"Batch reanalysis complete: {results['reanalyzed']}/{results['total']} successful, "
                f"{results['changed_classification']} classifications changed"
            )

            return {
                'success': True,
                'results': results
            }

        except Exception as e:
            logger.error(f"Error in batch reanalysis: {e}")
            return {
                'success': False,
                'error': str(e)
            }