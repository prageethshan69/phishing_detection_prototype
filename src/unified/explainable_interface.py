# src/unified/explainable_interface.py
from typing import Dict, List, Tuple
import plotly.graph_objects as go
import plotly.express as px
from plotly.subplots import make_subplots
import pandas as pd
from datetime import datetime
import logging

from .detection_engine import UnifiedDetectionResult, ThreatLevel
from src.behavioral.anomaly_detector import AnomalyType


class ExplainableInterface:
    """User-friendly explanations for unified detection results"""

    def __init__(self):
        self.logger = logging.getLogger(__name__)

    def generate_explanation_report(self, result: UnifiedDetectionResult,
                                    user_profile_summary: Dict) -> Dict:
        """Generate comprehensive explanation report"""

        # Risk level visualization
        risk_viz = self._create_risk_visualization(result)

        # Behavioral analysis breakdown
        behavioral_viz = self._create_behavioral_breakdown(result)

        # User-friendly summary
        plain_language = self._create_plain_language_summary(result, user_profile_summary)

        # Action recommendations
        actions = self._create_action_recommendations(result)

        return {
            'risk_visualization': risk_viz,
            'behavioral_breakdown': behavioral_viz,
            'plain_language_summary': plain_language,
            'recommended_actions': actions,
            'technical_details': self._create_technical_details(result),
            'confidence_assessment': self._create_confidence_assessment(result)
        }

    def _create_risk_visualization(self, result: UnifiedDetectionResult) -> Dict:
        """Create visual representation of risk assessment"""

        # Risk gauge chart
        gauge_fig = go.Figure(go.Indicator(
            mode="gauge+number+delta",
            value=result.final_risk_score * 100,
            domain={'x': [0, 1], 'y': [0, 1]},
            title={'text': "Threat Risk Score"},
            delta={'reference': 50},
            gauge={
                'axis': {'range': [None, 100]},
                'bar': {'color': self._get_risk_color(result.final_threat_level)},
                'steps': [
                    {'range': [0, 25], 'color': "lightgray"},
                    {'range': [25, 50], 'color': "yellow"},
                    {'range': [50, 75], 'color': "orange"},
                    {'range': [75, 100], 'color': "red"}
                ],
                'threshold': {
                    'line': {'color': "red", 'width': 4},
                    'thickness': 0.75,
                    'value': 90
                }
            }
        ))

        # Component breakdown
        components = ['AI Detection', 'Behavioral Analysis']
        scores = [
            result.ai_confidence * 100 if result.ai_prediction == 'phishing' else (1 - result.ai_confidence) * 100,
            result.behavioral_risk_score * 100
        ]

        breakdown_fig = go.Figure(data=[
            go.Bar(x=components, y=scores, marker_color=['blue', 'green'])
        ])
        breakdown_fig.update_layout(
            title="Risk Component Breakdown",
            yaxis_title="Risk Score (%)",
            xaxis_title="Detection Component"
        )

        return {
            'risk_gauge': gauge_fig.to_html(include_plotlyjs='cdn'),
            'component_breakdown': breakdown_fig.to_html(include_plotlyjs='cdn'),
            'threat_level': result.final_threat_level.value.upper(),
            'overall_score': f"{result.final_risk_score:.1%}"
        }

    def _create_behavioral_breakdown(self, result: UnifiedDetectionResult) -> Dict:
        """Create breakdown of behavioral anomalies"""
        if not result.behavioral_anomalies:
            return {
                'has_anomalies': False,
                'message': 'No behavioral anomalies detected'
            }

        # Categorize anomalies by type
        anomaly_categories = {}
        for anomaly in result.behavioral_anomalies:
            category = anomaly.anomaly_type.value
            if category not in anomaly_categories:
                anomaly_categories[category] = []
            anomaly_categories[category].append({
                'description': anomaly.description,
                'severity': anomaly.severity,
                'confidence': anomaly.confidence
            })

        # Create visualization
        categories = list(anomaly_categories.keys())
        max_severities = [max(anomalies, key=lambda x: x['severity'])['severity']
                          for anomalies in anomaly_categories.values()]

        fig = go.Figure(data=[
            go.Bar(x=categories, y=max_severities, marker_color='red')
        ])
        fig.update_layout(
            title="Behavioral Anomaly Severity by Category",
            yaxis_title="Max Severity",
            xaxis_title="Anomaly Category"
        )

        return {
            'has_anomalies': True,
            'categories': anomaly_categories,
            'visualization': fig.to_html(include_plotlyjs='cdn'),
            'total_anomalies': len(result.behavioral_anomalies)
        }

    def _create_plain_language_summary(self, result: UnifiedDetectionResult,
                                       user_profile: Dict) -> Dict:
        """Create user-friendly explanation in plain language"""

        # Main assessment
        if result.final_threat_level == ThreatLevel.CRITICAL:
            main_message = "🚨 CRITICAL THREAT: This email is very likely a phishing attempt."
            urgency = "Take immediate action to protect yourself."
        elif result.final_threat_level == ThreatLevel.HIGH:
            main_message = "⚠️ HIGH RISK: This email shows strong signs of being a phishing attempt."
            urgency = "Exercise extreme caution before taking any action."
        elif result.final_threat_level == ThreatLevel.MEDIUM:
            main_message = "⚠️ MODERATE RISK: This email has some concerning characteristics."
            urgency = "Review carefully and be cautious with any links or attachments."
        else:
            main_message = "✅ LOW RISK: This email appears to be legitimate."
            urgency = "Email seems safe, but always stay alert."

        # Explanation details
        explanations = []

        # AI analysis explanation
        if result.ai_prediction == 'phishing':
            explanations.append(
                f"Our AI models analyzed the email content and detected patterns "
                f"commonly found in phishing emails with {result.ai_confidence:.0%} confidence."
            )
        else:
            explanations.append(
                f"Our AI models analyzed the email content and found it consistent "
                f"with legitimate emails ({result.ai_confidence:.0%} confidence)."
            )

        # Behavioral analysis explanation
        if result.behavioral_anomalies:
            explanations.append(
                f"Based on your typical email patterns, we detected {len(result.behavioral_anomalies)} "
                f"unusual characteristics in this email."
            )

            # Highlight top anomalies
            top_anomalies = sorted(result.behavioral_anomalies,
                                   key=lambda x: x.severity, reverse=True)[:3]
            for anomaly in top_anomalies:
                explanations.append(f"• {anomaly.description}")
        else:
            if user_profile.get('is_mature', False):
                explanations.append(
                    "This email fits well with your normal communication patterns."
                )
            else:
                explanations.append(
                    "We're still learning your communication patterns, so behavioral analysis is limited."
                )

        return {
            'main_message': main_message,
            'urgency': urgency,
            'detailed_explanation': explanations,
            'confidence_note': f"Overall confidence in this assessment: {result.confidence:.0%}"
        }

    def _create_action_recommendations(self, result: UnifiedDetectionResult) -> List[Dict]:
        """Create specific action recommendations"""
        actions = []

        if result.final_threat_level in [ThreatLevel.HIGH, ThreatLevel.CRITICAL]:
            actions.extend([
                {
                    'priority': 'IMMEDIATE',
                    'action': 'Do not click any links in this email',
                    'reason': 'Links may lead to malicious websites designed to steal your information'
                },
                {
                    'priority': 'IMMEDIATE',
                    'action': 'Do not download or open any attachments',
                    'reason': 'Attachments may contain malware or viruses'
                },
                {
                    'priority': 'HIGH',
                    'action': 'Verify the sender through a separate communication channel',
                    'reason': 'The sender may be impersonated or compromised'
                },
                {
                    'priority': 'HIGH',
                    'action': 'Report this email to your IT security team',
                    'reason': 'Helps protect your organization from similar threats'
                }
            ])
        elif result.final_threat_level == ThreatLevel.MEDIUM:
            actions.extend([
                {
                    'priority': 'HIGH',
                    'action': 'Verify the sender and content before taking any action',
                    'reason': 'Some characteristics of this email are unusual'
                },
                {
                    'priority': 'MEDIUM',
                    'action': 'Hover over links to check destinations before clicking',
                    'reason': 'Ensures links go to legitimate websites'
                },
                {
                    'priority': 'MEDIUM',
                    'action': 'Scan any attachments with antivirus before opening',
                    'reason': 'Provides additional protection against malware'
                }
            ])
        else:
            actions.extend([
                {
                    'priority': 'LOW',
                    'action': 'Proceed normally but remain vigilant',
                    'reason': 'Email appears legitimate but threats can evolve'
                },
                {
                    'priority': 'LOW',
                    'action': 'Still verify unexpected requests for sensitive information',
                    'reason': 'Good security practice regardless of email legitimacy'
                }
            ])

        return actions

    def _create_technical_details(self, result: UnifiedDetectionResult) -> Dict:
        """Create technical details for advanced users"""
        return {
            'ai_model_contributions': result.ai_model_contributions,
            'behavioral_anomaly_count': len(result.behavioral_anomalies),
            'processing_time_ms': result.processing_time * 1000,
            'risk_score_breakdown': {
                'ai_component': f"{result.ai_confidence:.3f}",
                'behavioral_component': f"{result.behavioral_risk_score:.3f}",
                'combined_score': f"{result.final_risk_score:.3f}"
            },
            'anomaly_details': [
                {
                    'type': anomaly.anomaly_type.value,
                    'severity': anomaly.severity,
                    'confidence': anomaly.confidence,
                    'evidence': anomaly.evidence
                }
                for anomaly in result.behavioral_anomalies
            ]
        }

    def _create_confidence_assessment(self, result: UnifiedDetectionResult) -> Dict:
        """Assess and explain confidence in the detection"""
        factors = []

        # AI confidence factors
        if result.ai_confidence >= 0.9:
            factors.append("Very high AI model confidence")
        elif result.ai_confidence >= 0.7:
            factors.append("Good AI model confidence")
        else:
            factors.append("Moderate AI model confidence")

        # Behavioral confidence factors
        if result.user_profile_confidence >= 0.8:
            factors.append("Strong behavioral profile available")
        elif result.user_profile_confidence >= 0.5:
            factors.append("Moderate behavioral profile available")
        else:
            factors.append("Limited behavioral profile data")

        # Overall assessment
        if result.confidence >= 0.8:
            assessment = "HIGH"
            explanation = "We have strong confidence in this assessment."
        elif result.confidence >= 0.6:
            assessment = "MEDIUM"
            explanation = "We have reasonable confidence in this assessment."
        else:
            assessment = "LOW"
            explanation = "This assessment has limited confidence due to insufficient data."

        return {
            'overall_confidence': assessment,
            'confidence_score': result.confidence,
            'explanation': explanation,
            'contributing_factors': factors
        }

    def _get_risk_color(self, threat_level: ThreatLevel) -> str:
        """Get color for threat level visualization"""
        colors = {
            ThreatLevel.LOW: "green",
            ThreatLevel.MEDIUM: "yellow",
            ThreatLevel.HIGH: "orange",
            ThreatLevel.CRITICAL: "red"
        }
        return colors.get(threat_level, "gray")