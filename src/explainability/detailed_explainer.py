"""
Detailed Explainer - Rule-based explanations
"""
import logging
from typing import Dict, List

logger = logging.getLogger(__name__)


class DetailedExplainer:
    """Generate detailed, human-readable explanations"""

    def __init__(self):
        logger.info("DetailedExplainer initialized")

    def generate_detailed_explanation(self, email_data: Dict, analysis_result: Dict) -> str:
        """
        Generate detailed explanation of the analysis

        Args:
            email_data: Original email data
            analysis_result: Combined analysis results

        Returns:
            Detailed explanation string
        """
        try:
            explanation_parts = []

            # Header
            prediction = analysis_result.get('ai_prediction', 'unknown')
            confidence = analysis_result.get('ai_confidence', 0.0)
            risk_score = analysis_result.get('final_risk_score', 0.0)

            explanation_parts.append(f"📊 ANALYSIS SUMMARY")
            explanation_parts.append(f"This email has been classified as: **{prediction.upper()}**")
            explanation_parts.append(f"Risk Score: {risk_score:.1%} | AI Confidence: {confidence:.1%}")
            explanation_parts.append("")

            # Risk Factors
            risk_factors = analysis_result.get('risk_factors', [])
            if risk_factors:
                explanation_parts.append("🔍 KEY FINDINGS:")
                for factor in risk_factors:
                    explanation_parts.append(f"  • {factor}")
                explanation_parts.append("")

            # Sender Analysis
            sender = email_data.get('sender', 'Unknown')
            sender_reputation = analysis_result.get('sender_reputation', 0.5)

            explanation_parts.append("👤 SENDER ANALYSIS:")
            explanation_parts.append(f"  From: {sender}")

            if sender_reputation >= 0.8:
                explanation_parts.append(f"  ✓ Verified legitimate sender (reputation: {sender_reputation:.1%})")
            elif sender_reputation <= 0.2:
                explanation_parts.append(f"  ⚠️ Suspicious sender domain (reputation: {sender_reputation:.1%})")
            else:
                explanation_parts.append(f"  → Unknown sender (reputation: {sender_reputation:.1%})")
            explanation_parts.append("")

            # Pattern Detection
            has_high_risk = analysis_result.get('has_high_risk_patterns', False)
            if has_high_risk:
                explanation_parts.append("⚠️ HIGH-RISK PATTERNS DETECTED:")
                explanation_parts.append(
                    "  This email contains multiple indicators commonly found in phishing attempts:")

                risk_factors_str = ' '.join(risk_factors).lower()

                if 'urgency' in risk_factors_str:
                    explanation_parts.append("  • Uses urgent language to pressure quick action")

                if 'financial' in risk_factors_str:
                    explanation_parts.append("  • References financial or account information")

                if 'social engineering' in risk_factors_str:
                    explanation_parts.append("  • Contains social engineering tactics")

                if 'suspicious domain' in risk_factors_str:
                    explanation_parts.append("  • Links to suspicious domains")

                explanation_parts.append("")

            # AI Model Analysis
            model_contributions = analysis_result.get('model_contributions', {})
            if model_contributions:
                explanation_parts.append("🤖 AI MODEL ANALYSIS:")
                for model_name, contribution in model_contributions.items():
                    model_display = model_name.replace('_', ' ').title()
                    explanation_parts.append(f"  • {model_display}: {contribution:.1%}")
                explanation_parts.append("")

            # Behavioral Analysis
            behavioral_score = analysis_result.get('behavioral_risk_score', 0.0)
            behavioral_anomalies = analysis_result.get('behavioral_anomalies', [])

            if behavioral_anomalies:
                explanation_parts.append("👥 BEHAVIORAL ANALYSIS:")
                for anomaly in behavioral_anomalies:
                    explanation_parts.append(f"  • {anomaly}")
                explanation_parts.append("")

            # Risk Score Calculation
            base_risk = analysis_result.get('base_risk_score', risk_score)
            risk_boost = analysis_result.get('risk_boost', 0.0)

            explanation_parts.append("📈 RISK CALCULATION:")
            explanation_parts.append(f"  Base Risk Score: {base_risk:.1%}")

            if risk_boost > 0:
                explanation_parts.append(f"  Risk Boost (patterns): +{risk_boost:.1%}")

            if sender_reputation >= 0.8 and not has_high_risk:
                explanation_parts.append(f"  Sender Adjustment: Reduced risk for verified sender")
            elif has_high_risk:
                explanation_parts.append(f"  Pattern Override: High-risk patterns detected")

            explanation_parts.append(f"  **Final Risk Score: {risk_score:.1%}**")

            return "\n".join(explanation_parts)

        except Exception as e:
            logger.error(f"Error generating explanation: {e}", exc_info=True)
            return "Unable to generate detailed explanation. Please review the risk factors above."

    def generate_recommendation(self, email_data: Dict, analysis_result: Dict) -> str:
        """
        Generate actionable recommendation

        Args:
            email_data: Original email data
            analysis_result: Combined analysis results

        Returns:
            Recommendation string
        """
        try:
            recommendation_parts = []

            risk_score = analysis_result.get('final_risk_score', 0.0)
            prediction = analysis_result.get('ai_prediction', 'unknown')
            threat_level = analysis_result.get('threat_level')
            sender_reputation = analysis_result.get('sender_reputation', 0.5)
            has_high_risk = analysis_result.get('has_high_risk_patterns', False)

            # CRITICAL RISK (85%+)
            if risk_score >= 0.85:
                recommendation_parts.append("🚨 IMMEDIATE ACTION REQUIRED")
                recommendation_parts.append("")
                recommendation_parts.append("This email shows CRITICAL phishing indicators:")
                recommendation_parts.append("")
                recommendation_parts.append("✗ DO NOT click any links in this email")
                recommendation_parts.append("✗ DO NOT reply or provide any information")
                recommendation_parts.append("✗ DO NOT download any attachments")
                recommendation_parts.append("")
                recommendation_parts.append("✓ RECOMMENDED ACTIONS:")
                recommendation_parts.append("  1. Delete this email immediately")
                recommendation_parts.append("  2. Mark as spam/phishing")
                recommendation_parts.append("  3. Report to your IT security team")
                recommendation_parts.append("  4. If you clicked any links, change your passwords immediately")

            # HIGH RISK (70-84%)
            elif risk_score >= 0.7:
                recommendation_parts.append("⚠️ HIGH RISK - PROCEED WITH EXTREME CAUTION")
                recommendation_parts.append("")
                recommendation_parts.append("This email likely contains phishing content:")
                recommendation_parts.append("")
                recommendation_parts.append("Before taking any action:")
                recommendation_parts.append("  • Verify the sender through an independent channel")
                recommendation_parts.append(
                    "  • Check if the sender's email address exactly matches the official domain")
                recommendation_parts.append("  • Look for spelling errors or unusual formatting")
                recommendation_parts.append("  • Hover over links to see the actual destination (DON'T CLICK)")
                recommendation_parts.append("")
                recommendation_parts.append(
                    "If in doubt, contact the supposed sender directly using known contact information.")

            # MEDIUM RISK (40-69%)
            elif risk_score >= 0.4:
                recommendation_parts.append("⚠️ MEDIUM RISK - VERIFY BEFORE ACTING")
                recommendation_parts.append("")
                recommendation_parts.append("This email shows some suspicious characteristics:")
                recommendation_parts.append("")

                if has_high_risk:
                    recommendation_parts.append("Despite appearing from a known sender, this email contains:")
                    recommendation_parts.append("  • Urgent language combined with requests for action")
                    recommendation_parts.append("  • Unusual requests that don't match normal communication")
                    recommendation_parts.append("")

                recommendation_parts.append("✓ RECOMMENDED ACTIONS:")
                recommendation_parts.append("  1. Verify the request through another communication channel")
                recommendation_parts.append("  2. Check the sender's email address carefully")
                recommendation_parts.append("  3. Be cautious of urgent requests")
                recommendation_parts.append("  4. When in doubt, contact the sender directly")

            # LOW RISK (<40%)
            else:
                recommendation_parts.append("✓ LOW RISK - Email appears legitimate")
                recommendation_parts.append("")

                if sender_reputation >= 0.8:
                    recommendation_parts.append("This email appears to be from a verified legitimate sender.")
                    recommendation_parts.append("")

                recommendation_parts.append("General best practices:")
                recommendation_parts.append("  • Still verify unexpected requests")
                recommendation_parts.append("  • Hover over links before clicking")
                recommendation_parts.append("  • Be cautious with attachments from unknown sources")
                recommendation_parts.append("  • Report any suspicious activity")

            recommendation_parts.append("")
            recommendation_parts.append("---")
            recommendation_parts.append(
                "Remember: When in doubt, it's always safer to verify through a trusted channel.")

            return "\n".join(recommendation_parts)

        except Exception as e:
            logger.error(f"Error generating recommendation: {e}", exc_info=True)
            return "Unable to generate recommendation. Please exercise caution with this email."