import streamlit as st
import pandas as pd
import numpy as np
import plotly.express as px
import plotly.graph_objects as go
from datetime import datetime, timedelta
import re
import json
from typing import Dict, List, Tuple
import os

# Configure page
st.set_page_config(
    page_title="Phishing Detection System - Real Data Interface",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)


class RealPhishingDetector:
    """Enhanced phishing detection with proper feature extraction and scoring"""

    def __init__(self):
        self.suspicious_domains = [
            'bit.ly', 'tinyurl.com', 'goo.gl', 'ow.ly', 't.co',
            'secure-bank-update.com', 'paypal-verification.net',
            'amazon-security.org', 'microsoft-update.info',
            'bank-alert.com', 'account-verify.net', 'security-update.org'
        ]

        self.phishing_keywords = [
            'urgent', 'immediate action', 'verify account', 'suspended account',
            'click here', 'limited time', 'act now', 'confirm identity',
            'update payment', 'security alert', 'unusual activity', 'locked account',
            'prize', 'winner', 'congratulations', 'claim now', 'free gift',
            'nigerian prince', 'inheritance', 'transfer funds', 'tax refund',
            'final notice', 'last chance', 'expires today', 'validate now'
        ]

        self.legitimate_indicators = [
            'unsubscribe', 'privacy policy', 'terms of service',
            'customer service', 'help desk', 'support team',
            'official website', 'customer support', 'contact us'
        ]

    def extract_email_features(self, email_content: str, sender_email: str = "", subject: str = "") -> Dict:
        """Extract comprehensive features from email content"""

        # Basic text analysis
        word_count = len(email_content.split())
        char_count = len(email_content)

        # URL analysis
        urls = re.findall(r'http[s]?://(?:[a-zA-Z]|[0-9]|[$-_@.&+]|[!*\\(\\),]|(?:%[0-9a-fA-F][0-9a-fA-F]))+',
                          email_content)
        url_count = len(urls)

        # Check for suspicious domains
        suspicious_url_count = 0
        suspicious_domains_found = []
        for url in urls:
            for domain in self.suspicious_domains:
                if domain in url:
                    suspicious_url_count += 1
                    suspicious_domains_found.append(domain)
                    break

        # Keyword analysis
        content_lower = email_content.lower()
        subject_lower = subject.lower()

        phishing_keywords_found = []
        for keyword in self.phishing_keywords:
            if keyword in content_lower or keyword in subject_lower:
                phishing_keywords_found.append(keyword)

        legitimate_indicators_found = []
        for indicator in self.legitimate_indicators:
            if indicator in content_lower:
                legitimate_indicators_found.append(indicator)

        # Urgency detection
        urgency_words = ['urgent', 'immediate', 'asap', 'emergency', 'critical', 'expire', 'deadline', 'final notice']
        urgency_words_found = [word for word in urgency_words if word in content_lower or word in subject_lower]

        # Sender analysis
        sender_suspicious = False
        sender_domain = ""
        if sender_email and '@' in sender_email:
            sender_domain = sender_email.split('@')[-1]
            sender_suspicious = any(sus_domain in sender_domain for sus_domain in self.suspicious_domains)

        # Grammar and spelling (simplified)
        exclamation_count = email_content.count('!')
        caps_ratio = sum(1 for c in email_content if c.isupper()) / max(len(email_content), 1)

        # Attachment analysis (look for mentions)
        attachment_keywords = ['attachment', 'attached', 'download', 'file', 'document', '.exe', '.zip', '.pdf']
        has_attachment_mentions = any(keyword in content_lower for keyword in attachment_keywords)

        return {
            'word_count': word_count,
            'char_count': char_count,
            'url_count': url_count,
            'suspicious_url_count': suspicious_url_count,
            'suspicious_domains_found': suspicious_domains_found,
            'phishing_keyword_count': len(phishing_keywords_found),
            'phishing_keywords_found': phishing_keywords_found,
            'legitimate_indicator_count': len(legitimate_indicators_found),
            'legitimate_indicators_found': legitimate_indicators_found,
            'urgency_score': len(urgency_words_found),
            'urgency_words_found': urgency_words_found,
            'sender_suspicious': sender_suspicious,
            'sender_domain': sender_domain,
            'exclamation_count': exclamation_count,
            'caps_ratio': caps_ratio,
            'has_urls': url_count > 0,
            'url_to_text_ratio': url_count / max(word_count, 1),
            'has_attachment_mentions': has_attachment_mentions
        }

    def calculate_risk_score(self, features: Dict, behavioral_profile: Dict) -> Tuple[float, Dict, str]:
        """Calculate risk score based on email features and behavioral profile"""

        risk_factors = {}
        explanations = []

        # URL-based risk (35% max weight)
        url_risk = 0.0
        if features['suspicious_url_count'] > 0:
            url_risk = min(features['suspicious_url_count'] * 0.25, 0.7)
            risk_factors['Suspicious URLs'] = url_risk
            explanations.append(
                f"Contains {features['suspicious_url_count']} suspicious URLs: {', '.join(features['suspicious_domains_found'])}")

        if features['url_count'] > 5:
            additional_url_risk = 0.15
            url_risk += additional_url_risk
            risk_factors['Too many URLs'] = additional_url_risk
            explanations.append(f"Contains {features['url_count']} URLs (suspicious for regular emails)")

        # Keyword-based risk (30% max weight)
        keyword_risk = min(features['phishing_keyword_count'] * 0.1, 0.5)
        if keyword_risk > 0:
            risk_factors['Phishing keywords'] = keyword_risk
            explanations.append(f"Contains phishing keywords: {', '.join(features['phishing_keywords_found'][:3])}")

        # Legitimate indicators (reduce risk)
        if features['legitimate_indicator_count'] > 0:
            legitimacy_bonus = -features['legitimate_indicator_count'] * 0.08
            keyword_risk += legitimacy_bonus  # This reduces the risk
            risk_factors['Legitimate indicators'] = legitimacy_bonus
            explanations.append(f"Contains legitimate indicators: {', '.join(features['legitimate_indicators_found'])}")

        # Urgency-based risk (20% max weight)
        urgency_risk = min(features['urgency_score'] * 0.15, 0.4)
        if urgency_risk > 0:
            risk_factors['Urgency indicators'] = urgency_risk
            explanations.append(f"Uses urgent language: {', '.join(features['urgency_words_found'])}")

        # Sender-based risk (20% max weight)
        sender_risk = 0.3 if features['sender_suspicious'] else 0.0
        if sender_risk > 0:
            risk_factors['Suspicious sender'] = sender_risk
            explanations.append(f"Sender domain '{features['sender_domain']}' is suspicious")

        # Content quality risk (15% max weight)
        quality_risk = 0.0
        if features['caps_ratio'] > 0.15:  # More than 15% caps
            caps_risk = min(features['caps_ratio'] * 0.3, 0.2)
            quality_risk += caps_risk
            explanations.append(f"Excessive use of capital letters ({features['caps_ratio']:.1%})")

        if features['exclamation_count'] > 2:
            exclaim_risk = min(features['exclamation_count'] * 0.03, 0.1)
            quality_risk += exclaim_risk
            explanations.append(f"Excessive exclamation marks ({features['exclamation_count']})")

        if quality_risk > 0:
            risk_factors['Poor content quality'] = quality_risk

        # Behavioral adaptation (10% weight)
        behavioral_risk = 0.0
        if behavioral_profile:
            if behavioral_profile.get('clicks_suspicious_links', 0) > 3:
                behavioral_risk += 0.05
                explanations.append("User has history of clicking suspicious links")

            if behavioral_profile.get('reports_phishing', 0) > 5:
                behavioral_risk -= 0.03  # More security-aware user
                explanations.append("User is security-aware (reports phishing)")

            if behavioral_risk != 0:
                risk_factors['Behavioral profile'] = behavioral_risk

        # Combine all risk factors
        total_risk = max(0, url_risk + keyword_risk + urgency_risk + sender_risk + quality_risk + behavioral_risk)

        # Normalize to 0-1 scale and apply final adjustments
        final_risk = max(0.0, min(1.0, total_risk))

        # Generate explanation
        explanation = "Risk Assessment:\n" + "\n".join([f"• {exp}" for exp in explanations])

        return final_risk, risk_factors, explanation


class BehavioralProfileManager:
    """Manage user behavioral profiles"""

    def __init__(self):
        self.profiles_dir = "data/behavioral_profiles"
        os.makedirs(self.profiles_dir, exist_ok=True)
        self.profiles_file = os.path.join(self.profiles_dir, "user_profiles.json")
        self.profiles = self.load_profiles()

    def load_profiles(self) -> Dict:
        """Load existing behavioral profiles"""
        if os.path.exists(self.profiles_file):
            try:
                with open(self.profiles_file, 'r') as f:
                    return json.load(f)
            except:
                return {}
        return {}

    def save_profiles(self):
        """Save behavioral profiles to file"""
        with open(self.profiles_file, 'w') as f:
            json.dump(self.profiles, f, indent=2)

    def get_profile(self, user_id: str) -> Dict:
        """Get behavioral profile for a user"""
        return self.profiles.get(user_id, {
            'user_id': user_id,
            'created_date': datetime.now().isoformat(),
            'emails_processed': 0,
            'phishing_detected': 0,
            'false_positives': 0,
            'clicks_suspicious_links': 0,
            'reports_phishing': 0,
            'training_completion': 0,
            'risk_tolerance': 0.5,
            'security_awareness_level': 'Medium',
            'last_updated': datetime.now().isoformat(),
            'email_history': []
        })

    def update_profile(self, user_id: str, updates: Dict):
        """Update user behavioral profile"""
        profile = self.get_profile(user_id)
        profile.update(updates)
        profile['last_updated'] = datetime.now().isoformat()
        self.profiles[user_id] = profile
        self.save_profiles()

    def add_email_to_history(self, user_id: str, email_data: Dict):
        """Add email analysis to user history"""
        profile = self.get_profile(user_id)
        profile['email_history'].append({
            'timestamp': datetime.now().isoformat(),
            'risk_score': email_data.get('risk_score', 0),
            'sender': email_data.get('sender', ''),
            'subject': email_data.get('subject', ''),
            'actual_classification': email_data.get('actual_classification', 'Unknown')
        })

        # Keep only last 50 emails
        profile['email_history'] = profile['email_history'][-50:]
        profile['emails_processed'] = len(profile['email_history'])

        self.update_profile(user_id, profile)


def main():
    st.title("🛡️ Enhanced Phishing Detection System")
    st.markdown("### Real Email Content & Behavioral Profile Analysis")

    # Initialize components
    detector = RealPhishingDetector()
    profile_manager = BehavioralProfileManager()

    # Sidebar for user selection and behavioral profile management
    st.sidebar.header("User Management")

    # User selection
    existing_users = list(profile_manager.profiles.keys()) if profile_manager.profiles else []
    user_option = st.sidebar.radio("Select User:", ["Create New User", "Existing User"])

    if user_option == "Create New User":
        user_id = st.sidebar.text_input("Enter User ID:", value="user_001")
    else:
        if existing_users:
            user_id = st.sidebar.selectbox("Select User:", existing_users)
        else:
            st.sidebar.warning("No existing users found. Please create a new user.")
            user_id = st.sidebar.text_input("Enter User ID:", value="user_001")

    # Get/create behavioral profile
    behavioral_profile = profile_manager.get_profile(user_id)

    # Display current behavioral profile
    st.sidebar.subheader(f"Profile: {user_id}")
    st.sidebar.metric("Emails Processed", behavioral_profile['emails_processed'])
    st.sidebar.metric("Phishing Detected", behavioral_profile['phishing_detected'])
    st.sidebar.metric("Security Level", behavioral_profile['security_awareness_level'])

    # Main interface tabs
    tab1, tab2, tab3 = st.tabs(["📧 Email Analysis", "👤 Behavioral Profile", "📊 Analytics"])

    with tab1:
        st.header("Real Email Content Analysis")

        col1, col2 = st.columns([2, 1])

        with col1:
            # Email input form
            with st.form("email_analysis_form"):
                sender_email = st.text_input("Sender Email:", placeholder="example@domain.com")
                subject = st.text_input("Subject Line:", placeholder="Email subject")
                email_content = st.text_area("Email Content:", height=300,
                                             placeholder="Paste the full email content here...")

                # Actual classification for training
                actual_classification = st.selectbox(
                    "Actual Classification (for training):",
                    ["Unknown", "Legitimate", "Phishing", "Spam"]
                )

                submitted = st.form_submit_button("Analyze Email")

        with col2:
            # Quick test examples
            st.subheader("Quick Test Examples")

            if st.button("Load Phishing Example"):
                st.session_state.update({
                    'test_sender': 'security-alert@paypal-verification.net',
                    'test_subject': 'URGENT: Account Suspended - Immediate Action Required!',
                    'test_content': '''Dear Valued Customer,

Your PayPal account has been SUSPENDED due to unusual activity detected!

You must verify your account IMMEDIATELY or it will be permanently closed within 24 hours.

CLICK HERE TO VERIFY NOW: http://paypal-verification.net/urgent-verify

Act fast before it's too late! This is your final warning.

Regards,
PayPal Security Team'''
                })

            if st.button("Load Legitimate Example"):
                st.session_state.update({
                    'test_sender': 'noreply@github.com',
                    'test_subject': 'Your GitHub security report',
                    'test_content': '''Hi there,

This is your weekly GitHub security report for your account.

Recent activity:
- 3 commits to main repository
- 1 new SSH key added
- Security scan completed - no issues found

You can review your full security settings at https://github.com/settings/security

If you have questions, contact our support team at support@github.com

Best regards,
GitHub Security Team

Unsubscribe | Privacy Policy | Terms of Service'''
                })

            # Auto-fill if test data exists
            if 'test_sender' in st.session_state:
                st.info("Test data loaded! Submit the form to analyze.")

        # Analysis results
        if submitted and email_content:
            # Use test data if available, otherwise use form data
            analysis_sender = st.session_state.get('test_sender', sender_email)
            analysis_subject = st.session_state.get('test_subject', subject)
            analysis_content = st.session_state.get('test_content', email_content)

            # Clear test data
            for key in ['test_sender', 'test_subject', 'test_content']:
                if key in st.session_state:
                    del st.session_state[key]

            # Extract features
            features = detector.extract_email_features(analysis_content, analysis_sender, analysis_subject)

            # Calculate risk score
            risk_score, risk_factors, explanation = detector.calculate_risk_score(features, behavioral_profile)

            # Display results
            st.subheader("Analysis Results")

            # Risk score with color coding
            col1, col2, col3 = st.columns(3)

            with col1:
                risk_percentage = risk_score * 100
                if risk_percentage < 30:
                    st.success(f"**Risk Score: {risk_percentage:.1f}%**")
                    st.success("✅ LOW RISK")
                elif risk_percentage < 70:
                    st.warning(f"**Risk Score: {risk_percentage:.1f}%**")
                    st.warning("⚠️ MEDIUM RISK")
                else:
                    st.error(f"**Risk Score: {risk_percentage:.1f}%**")
                    st.error("🚨 HIGH RISK")

            with col2:
                st.metric("Phishing Keywords", features['phishing_keyword_count'])
                st.metric("Suspicious URLs", features['suspicious_url_count'])

            with col3:
                st.metric("Urgency Indicators", features['urgency_score'])
                st.metric("Legitimate Indicators", features['legitimate_indicator_count'])

            # Risk factors breakdown
            if risk_factors:
                st.subheader("Risk Factors Breakdown")
                fig = go.Figure(data=[
                    go.Bar(
                        x=list(risk_factors.keys()),
                        y=list(risk_factors.values()),
                        marker_color=['red' if v > 0 else 'green' for v in risk_factors.values()]
                    )
                ])
                fig.update_layout(title="Risk Factors Contribution", yaxis_title="Risk Score")
                st.plotly_chart(fig, use_container_width=True)

            # Detailed explanation
            st.subheader("Detailed Analysis")
            st.text_area("Explanation:", value=explanation, height=200, disabled=True)

            # Update behavioral profile
            email_data = {
                'risk_score': risk_score,
                'sender': analysis_sender,
                'subject': analysis_subject,
                'actual_classification': actual_classification
            }
            profile_manager.add_email_to_history(user_id, email_data)

            # Update detection counts
            if actual_classification == "Phishing" and risk_score > 0.5:
                behavioral_profile['phishing_detected'] += 1
            elif actual_classification == "Legitimate" and risk_score > 0.5:
                behavioral_profile['false_positives'] += 1

            profile_manager.update_profile(user_id, behavioral_profile)

    with tab2:
        st.header("Behavioral Profile Management")

        col1, col2 = st.columns(2)

        with col1:
            st.subheader("Current Profile")
            profile_df = pd.DataFrame([
                {"Metric": "Emails Processed", "Value": behavioral_profile['emails_processed']},
                {"Metric": "Phishing Detected", "Value": behavioral_profile['phishing_detected']},
                {"Metric": "False Positives", "Value": behavioral_profile['false_positives']},
                {"Metric": "Suspicious Link Clicks", "Value": behavioral_profile['clicks_suspicious_links']},
                {"Metric": "Phishing Reports", "Value": behavioral_profile['reports_phishing']},
                {"Metric": "Security Awareness", "Value": behavioral_profile['security_awareness_level']},
            ])
            st.dataframe(profile_df, use_container_width=True)

        with col2:
            st.subheader("Update Profile")
            with st.form("profile_update_form"):
                new_clicks = st.number_input("Suspicious Link Clicks:",
                                             value=behavioral_profile['clicks_suspicious_links'],
                                             min_value=0)
                new_reports = st.number_input("Phishing Reports:",
                                              value=behavioral_profile['reports_phishing'],
                                              min_value=0)
                new_awareness = st.selectbox("Security Awareness Level:",
                                             ["Low", "Medium", "High"],
                                             index=["Low", "Medium", "High"].index(
                                                 behavioral_profile['security_awareness_level']))

                if st.form_submit_button("Update Profile"):
                    updates = {
                        'clicks_suspicious_links': new_clicks,
                        'reports_phishing': new_reports,
                        'security_awareness_level': new_awareness
                    }
                    profile_manager.update_profile(user_id, updates)
                    st.success("Profile updated successfully!")
                    st.rerun()

    with tab3:
        st.header("Analytics Dashboard")

        if behavioral_profile['email_history']:
            # Convert email history to DataFrame
            history_df = pd.DataFrame(behavioral_profile['email_history'])
            history_df['timestamp'] = pd.to_datetime(history_df['timestamp'])

            # Risk score trend
            fig = px.line(history_df, x='timestamp', y='risk_score',
                          title='Risk Score Trend Over Time')
            st.plotly_chart(fig, use_container_width=True)

            # Classification distribution
            fig2 = px.histogram(history_df, x='actual_classification',
                                title='Email Classifications')
            st.plotly_chart(fig2, use_container_width=True)

            # Recent email history
            st.subheader("Recent Email History")
            recent_history = history_df.tail(10)[
                ['timestamp', 'sender', 'subject', 'risk_score', 'actual_classification']]
            st.dataframe(recent_history, use_container_width=True)
        else:
            st.info("No email history available. Analyze some emails to see analytics.")


if __name__ == "__main__":
    main()