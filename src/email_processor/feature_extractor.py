"""
Enhanced feature extraction matching training data
"""
from dataclasses import dataclass
import re
from typing import Dict
import statistics
import logging

logger = logging.getLogger(__name__)


@dataclass
class EmailFeatures:
    # Basic content features
    content_length: int = 0
    word_count: int = 0
    sentence_count: int = 0
    avg_word_length: float = 0.0
    capital_ratio: float = 0.0
    digit_ratio: float = 0.0
    punctuation_ratio: float = 0.0

    # Linguistic features
    spelling_errors: int = 0
    sentiment_polarity: float = 0.0
    sentiment_subjectivity: float = 0.0
    readability_score: float = 0.0

    # URL features
    url_count: int = 0
    unique_domains: int = 0
    shortened_urls: int = 0
    suspicious_tlds: int = 0
    url_length_mean: float = 0.0
    url_length_max: int = 0
    url_length_min: int = 0

    # Subject features
    subject_length: int = 0
    subject_capital_ratio: float = 0.0
    subject_exclamation_count: int = 0

    # Sender features
    sender_reputation_score: float = 0.5

    # Structure features
    html_ratio: float = 0.0
    attachment_count: int = 0
    image_count: int = 0
    link_count: int = 0

    # Keyword features (IMPORTANT!)
    urgency_keywords: int = 0
    financial_keywords: int = 0
    social_engineering_keywords: int = 0


class FeatureExtractor:
    """Extract features from parsed emails"""

    def __init__(self):
        """Initialize with keyword lists"""
        # Define keyword lists
        self.urgency_words = [
            'urgent', 'immediately', 'act now', 'expires', 'limited time',
            'hurry', 'deadline', 'final notice', 'last chance', 'expire',
            '24 hours', '48 hours', 'today only', 'now'
        ]

        self.financial_words = [
            'account', 'payment', 'verify', 'suspended', 'bank', 'paypal',
            'credit card', 'wire transfer', 'refund', 'invoice', 'billing',
            'transaction', 'money', 'transfer', 'confirm payment'
        ]

        self.social_engineering_words = [
            'click here', 'verify now', 'confirm identity', 'update account',
            'reset password', 'suspended account', 'unusual activity',
            'security alert', 'confirm your', 'validate', 'dear customer',
            'dear user', 'valued customer'
        ]

        self.suspicious_tlds_list = [
            '.tk', '.ml', '.ga', '.cf', '.gq', '.xyz', '.top', '.club',
            '.work', '.click', '.link'
        ]

        self.url_shorteners = [
            'bit.ly', 'tinyurl', 'goo.gl', 't.co', 'ow.ly', 'short.link'
        ]

    def extract_features(self, parsed_email: Dict) -> EmailFeatures:
        """Extract comprehensive features from parsed email"""

        subject = parsed_email.get('subject', '')
        body = parsed_email.get('body', '')
        sender = parsed_email.get('sender', '')

        content = subject + " " + body
        content_lower = content.lower()

        # Basic counts
        words = content.split()
        word_count = len(words)
        content_length = len(content)

        # Sentences
        sentences = re.split(r'[.!?]+', content)
        sentence_count = len([s for s in sentences if s.strip()])

        # Average word length
        avg_word_length = statistics.mean([len(w) for w in words]) if words else 0

        # Character ratios
        if content_length > 0:
            capital_ratio = sum(1 for c in content if c.isupper()) / content_length
            digit_ratio = sum(1 for c in content if c.isdigit()) / content_length
            punctuation_ratio = sum(1 for c in content if c in '!?,.:;') / content_length
        else:
            capital_ratio = digit_ratio = punctuation_ratio = 0

        # URL extraction and analysis
        urls = re.findall(r'http[s]?://(?:[a-zA-Z]|[0-9]|[$-_@.&+]|[!*\\(\\),]|(?:%[0-9a-fA-F][0-9a-fA-F]))+', content)
        url_count = len(urls)

        # Unique domains
        domains = []
        for url in urls:
            match = re.search(r'https?://([^/]+)', url)
            if match:
                domains.append(match.group(1))
        unique_domains = len(set(domains))

        # Shortened URLs
        shortened_urls = sum(1 for url in urls if any(short in url.lower() for short in self.url_shorteners))

        # Suspicious TLDs
        suspicious_tlds = sum(1 for url in urls if any(tld in url.lower() for tld in self.suspicious_tlds_list))

        # URL lengths
        if urls:
            url_lengths = [len(url) for url in urls]
            url_length_mean = statistics.mean(url_lengths)
            url_length_max = max(url_lengths)
            url_length_min = min(url_lengths)
        else:
            url_length_mean = url_length_max = url_length_min = 0

        # Subject analysis
        subject_length = len(subject)
        subject_capital_ratio = sum(1 for c in subject if c.isupper()) / len(subject) if len(subject) > 0 else 0
        subject_exclamation_count = subject.count('!')

        # KEYWORD COUNTING (Critical for differentiation!)
        urgency_keywords = sum(1 for word in self.urgency_words if word in content_lower)
        financial_keywords = sum(1 for word in self.financial_words if word in content_lower)
        social_engineering_keywords = sum(1 for word in self.social_engineering_words if word in content_lower)

        # SENDER REPUTATION ANALYSIS
        sender_reputation_score = 0.5  # Default neutral

        # Extract domain from sender
        sender_domain = ''
        try:
            if '@' in sender:
                # Handle "Name <email@domain.com>" format
                if '<' in sender:
                    sender = sender.split('<')[1].split('>')[0]
                sender_domain = sender.split('@')[1].lower()

            # Check if from suspicious domain (LOW reputation)
            if any(tld in sender_domain for tld in self.suspicious_tlds_list):
                sender_reputation_score = 0.1
                logger.info(f"Suspicious sender domain detected: {sender_domain}")

            # Check if from known legitimate domain (HIGH reputation)
            legit_domains = [
                # E-commerce
                'amazon.com', 'amazon.co.uk', 'amazon.ca', 'amazonses.com',
                'ebay.com', 'etsy.com', 'shopify.com',
                'briscoes.co.nz', 'edm.briscoes.co.nz',  # New Zealand retail

                # Social media
                'facebook.com', 'facebookmail.com', 'mail.facebook.com',
                'instagram.com', 'linkedin.com', 'twitter.com', 'x.com',
                'reddit.com', 'redditmail.com',  # Reddit

                # Tech companies
                'google.com','gmail.com', 'googlemail.com', 'youtube.com',
                'googlecloud.com', 'cloud.google.com',  # Google Cloud
                'microsoft.com', 'apple.com', 'icloud.com',

                # Financial
                'paypal.com', 'stripe.com', 'square.com',

                # Travel/Hotels
                'ihg.com', 'ihgrewardsclub.com',  # IHG Hotels

                # Other major services
                'netflix.com', 'spotify.com', 'dropbox.com',
                'zoom.us', 'slack.com', 'github.com',
                'atlassian.com', 'salesforce.com', 'notion.so',
                'canva.com','screenrant.com', 'gamma.app', 'info.paperpal.com' # Canva

                # Email/Marketing platforms
                'sendgrid.net', 'mailchimp.com', 'constantcontact.com',
                'createsend.com', 'em.auth0.com', 'mail.beehiiv.com'
            ]

            if any(domain in sender_domain for domain in legit_domains):
                sender_reputation_score = 0.9
                logger.info(f"Legitimate sender domain detected: {sender_domain}")

            # Check for free email providers (NEUTRAL to slightly positive)
            free_email_providers = [
                'gmail.com', 'yahoo.com', 'hotmail.com', 'outlook.com',
                'aol.com', 'protonmail.com', 'icloud.com'
            ]

            if sender_reputation_score == 0.5:  # Only if not already classified
                if any(provider in sender_domain for provider in free_email_providers):
                    sender_reputation_score = 0.6
                    logger.info(f"Free email provider detected: {sender_domain}")

        except Exception as e:
            logger.error(f"Error analyzing sender: {e}")
            sender_reputation_score = 0.5

        # HTML detection
        html_tags = len(re.findall(r'<[^>]+>', content))
        html_ratio = html_tags / max(word_count, 1)

        # Links in body
        link_count = content_lower.count('http')

        # Readability (simple approximation)
        readability_score = avg_word_length * 10 if avg_word_length > 0 else 0

        logger.info(f"Feature extraction - Urgency: {urgency_keywords}, Financial: {financial_keywords}, "
                    f"Social Eng: {social_engineering_keywords}, Sender Rep: {sender_reputation_score:.2f}")

        return EmailFeatures(
            content_length=content_length,
            word_count=word_count,
            sentence_count=sentence_count,
            avg_word_length=avg_word_length,
            capital_ratio=capital_ratio,
            digit_ratio=digit_ratio,
            punctuation_ratio=punctuation_ratio,
            spelling_errors=0,
            sentiment_polarity=0.0,
            sentiment_subjectivity=0.0,
            readability_score=readability_score,
            url_count=url_count,
            unique_domains=unique_domains,
            shortened_urls=shortened_urls,
            suspicious_tlds=suspicious_tlds,
            url_length_mean=url_length_mean,
            url_length_max=url_length_max,
            url_length_min=url_length_min,
            subject_length=subject_length,
            subject_capital_ratio=subject_capital_ratio,
            subject_exclamation_count=subject_exclamation_count,
            sender_reputation_score=sender_reputation_score,
            html_ratio=html_ratio,
            attachment_count=0,
            image_count=0,
            link_count=link_count,
            urgency_keywords=urgency_keywords,
            financial_keywords=financial_keywords,
            social_engineering_keywords=social_engineering_keywords
        )

    def features_to_dict(self, features: EmailFeatures) -> Dict:
        """Convert EmailFeatures to dictionary"""
        return {
            'content_length': features.content_length,
            'word_count': features.word_count,
            'sentence_count': features.sentence_count,
            'avg_word_length': features.avg_word_length,
            'capital_ratio': features.capital_ratio,
            'digit_ratio': features.digit_ratio,
            'punctuation_ratio': features.punctuation_ratio,
            'spelling_errors': features.spelling_errors,
            'sentiment_polarity': features.sentiment_polarity,
            'sentiment_subjectivity': features.sentiment_subjectivity,
            'readability_score': features.readability_score,
            'url_count': features.url_count,
            'unique_domains': features.unique_domains,
            'shortened_urls': features.shortened_urls,
            'suspicious_tlds': features.suspicious_tlds,
            'url_length_mean': features.url_length_mean,
            'url_length_max': features.url_length_max,
            'url_length_min': features.url_length_min,
            'subject_length': features.subject_length,
            'subject_capital_ratio': features.subject_capital_ratio,
            'subject_exclamation_count': features.subject_exclamation_count,
            'sender_reputation_score': features.sender_reputation_score,
            'html_ratio': features.html_ratio,
            'attachment_count': features.attachment_count,
            'image_count': features.image_count,
            'link_count': features.link_count,
            'urgency_keywords': features.urgency_keywords,
            'financial_keywords': features.financial_keywords,
            'social_engineering_keywords': features.social_engineering_keywords
        }