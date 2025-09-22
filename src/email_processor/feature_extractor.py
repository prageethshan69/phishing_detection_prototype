# src/email_processor/feature_extractor.py
import re
import tldextract
from urllib.parse import urlparse
from collections import Counter
import nltk
from textblob import TextBlob
import string
from typing import Dict, List, Any
import logging
from dataclasses import dataclass
import hashlib
import math

# Set up logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


@dataclass
class EmailFeatures:
    """Comprehensive email feature set for phishing detection"""
    # Content features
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
    url_length_max: float = 0.0
    url_length_min: float = 0.0

    # Header features
    subject_length: int = 0
    subject_capital_ratio: float = 0.0
    subject_exclamation_count: int = 0
    sender_reputation_score: float = 0.5

    # Structural features
    html_ratio: float = 0.0
    attachment_count: int = 0
    image_count: int = 0
    link_count: int = 0

    # Behavioral features
    urgency_keywords: int = 0
    financial_keywords: int = 0
    social_engineering_keywords: int = 0

    # Email ID for tracking
    email_id: str = ""


class FeatureExtractor:
    """Comprehensive email feature extraction for phishing detection"""

    def __init__(self):
        self.logger = logging.getLogger(__name__)

        # Suspicious TLDs commonly used in phishing
        self.suspicious_tlds = {
            'tk', 'ml', 'ga', 'cf', 'click', 'download', 'zip',
            'accountant', 'cricket', 'science', 'work', 'webcam'
        }

        # URL shortening services
        self.url_shorteners = {
            'bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'short.link',
            'ow.ly', 'buff.ly', 'is.gd', 'tiny.cc', 'rebrand.ly'
        }

        # Keyword categories for behavioral analysis
        self.urgency_keywords = {
            'urgent', 'immediate', 'asap', 'emergency', 'deadline',
            'expires', 'limited time', 'act now', 'hurry', 'quickly',
            'expire', 'expiring', 'final notice', 'last chance'
        }

        self.financial_keywords = {
            'bank', 'account', 'credit card', 'payment', 'money',
            'transfer', 'withdraw', 'deposit', 'financial', 'billing',
            'invoice', 'refund', 'tax', 'irs', 'paypal', 'visa',
            'mastercard', 'loan', 'debt', 'prize', 'winner'
        }

        self.social_engineering_keywords = {
            'verify', 'confirm', 'update', 'suspend', 'locked',
            'security', 'alert', 'warning', 'click here', 'login',
            'password', 'username', 'access', 'blocked', 'disabled',
            'reactivate', 'validate', 'authenticate'
        }

    def extract_features(self, email_content) -> EmailFeatures:
        """Extract comprehensive features from email content"""

        # Combine text content for analysis
        full_text = f"{email_content.subject} {email_content.body_text}"

        features = EmailFeatures()
        features.email_id = email_content.message_id

        # Content features
        features.content_length = len(full_text)
        features.word_count = self._count_words(full_text)
        features.sentence_count = self._count_sentences(full_text)
        features.avg_word_length = self._average_word_length(full_text)
        features.capital_ratio = self._capital_ratio(full_text)
        features.digit_ratio = self._digit_ratio(full_text)
        features.punctuation_ratio = self._punctuation_ratio(full_text)

        # Linguistic features
        features.spelling_errors = self._count_spelling_errors(full_text)
        features.sentiment_polarity = self._sentiment_polarity(full_text)
        features.sentiment_subjectivity = self._sentiment_subjectivity(full_text)
        features.readability_score = self._readability_score(full_text)

        # URL features
        url_stats = self._analyze_urls(email_content.urls)
        features.url_count = url_stats['count']
        features.unique_domains = url_stats['unique_domains']
        features.shortened_urls = url_stats['shortened_urls']
        features.suspicious_tlds = url_stats['suspicious_tlds']
        features.url_length_mean = url_stats['length_mean']
        features.url_length_max = url_stats['length_max']
        features.url_length_min = url_stats['length_min']

        # Header features
        features.subject_length = len(email_content.subject)
        features.subject_capital_ratio = self._capital_ratio(email_content.subject)
        features.subject_exclamation_count = email_content.subject.count('!')
        features.sender_reputation_score = self._sender_reputation(email_content.sender)

        # Structural features
        features.html_ratio = self._html_ratio(email_content.body_text, email_content.body_html)
        features.attachment_count = len(email_content.attachments)
        features.image_count = self._count_images(email_content.body_html)
        features.link_count = self._count_links(email_content.body_html)

        # Behavioral features
        features.urgency_keywords = self._count_keywords(full_text, self.urgency_keywords)
        features.financial_keywords = self._count_keywords(full_text, self.financial_keywords)
        features.social_engineering_keywords = self._count_keywords(full_text, self.social_engineering_keywords)

        return features

    def _count_words(self, text: str) -> int:
        """Count words in text"""
        if not text:
            return 0
        return len(text.split())

    def _count_sentences(self, text: str) -> int:
        """Count sentences in text"""
        if not text:
            return 0
        try:
            return len(nltk.sent_tokenize(text))
        except Exception:
            # Fallback to simple period counting
            return text.count('.') + text.count('!') + text.count('?')

    def _average_word_length(self, text: str) -> float:
        """Calculate average word length"""
        if not text:
            return 0.0
        words = text.split()
        if not words:
            return 0.0
        return sum(len(word) for word in words) / len(words)

    def _capital_ratio(self, text: str) -> float:
        """Calculate ratio of capital letters"""
        if not text:
            return 0.0
        letters = [c for c in text if c.isalpha()]
        if not letters:
            return 0.0
        return sum(1 for c in letters if c.isupper()) / len(letters)

    def _digit_ratio(self, text: str) -> float:
        """Calculate ratio of digits"""
        if not text:
            return 0.0
        return sum(1 for c in text if c.isdigit()) / len(text)

    def _punctuation_ratio(self, text: str) -> float:
        """Calculate ratio of punctuation"""
        if not text:
            return 0.0
        return sum(1 for c in text if c in string.punctuation) / len(text)

    def _count_spelling_errors(self, text: str) -> int:
        """Count potential spelling errors using TextBlob"""
        if not text:
            return 0
        try:
            blob = TextBlob(text)
            words = blob.words
            errors = 0

            # Simple spell check for words longer than 3 characters
            for word in words:
                if len(word) > 3 and word.isalpha():
                    corrected = word.correct()
                    if str(word).lower() != str(corrected).lower():
                        errors += 1
            return errors
        except Exception:
            return 0

    def _sentiment_polarity(self, text: str) -> float:
        """Calculate sentiment polarity (-1 to 1)"""
        if not text:
            return 0.0
        try:
            blob = TextBlob(text)
            return blob.sentiment.polarity
        except Exception:
            return 0.0

    def _sentiment_subjectivity(self, text: str) -> float:
        """Calculate sentiment subjectivity (0 to 1)"""
        if not text:
            return 0.0
        try:
            blob = TextBlob(text)
            return blob.sentiment.subjectivity
        except Exception:
            return 0.0

    def _readability_score(self, text: str) -> float:
        """Simple readability score (words per sentence)"""
        if not text:
            return 0.0
        words = len(text.split())
        sentences = self._count_sentences(text)
        if sentences == 0:
            return 0.0
        return words / sentences

    def _analyze_urls(self, urls: List[str]) -> Dict[str, Any]:
        """Comprehensive URL analysis"""
        if not urls:
            return {
                'count': 0, 'unique_domains': 0, 'shortened_urls': 0,
                'suspicious_tlds': 0, 'length_mean': 0.0,
                'length_max': 0.0, 'length_min': 0.0
            }

        domains = set()
        shortened_count = 0
        suspicious_count = 0
        lengths = []

        for url in urls:
            try:
                # Domain analysis
                extracted = tldextract.extract(url)
                domain = f"{extracted.domain}.{extracted.suffix}"
                domains.add(domain)

                # Check for shortened URLs
                parsed = urlparse(url)
                if parsed.netloc in self.url_shorteners:
                    shortened_count += 1

                # Check for suspicious TLDs
                if extracted.suffix in self.suspicious_tlds:
                    suspicious_count += 1

                # URL length
                lengths.append(len(url))

            except Exception:
                continue

        return {
            'count': len(urls),
            'unique_domains': len(domains),
            'shortened_urls': shortened_count,
            'suspicious_tlds': suspicious_count,
            'length_mean': sum(lengths) / len(lengths) if lengths else 0.0,
            'length_max': max(lengths) if lengths else 0.0,
            'length_min': min(lengths) if lengths else 0.0
        }

    def _sender_reputation(self, sender: str) -> float:
        """Calculate sender reputation score (0-1)"""
        if not sender:
            return 0.0

        score = 0.5  # neutral baseline

        # Check for suspicious patterns
        if re.search(r'\d{5,}', sender):  # Many consecutive digits
            score -= 0.2
        if re.search(r'[nN][oO][-_]?[rR][eE][pP][lL][yY]', sender):  # no-reply variations
            score -= 0.1
        if sender.count('.') > 3:  # Too many dots
            score -= 0.1
        if re.search(r'[0-9]{4,}', sender):  # Long number sequences
            score -= 0.15

        # Positive indicators
        if '@gmail.com' in sender or '@outlook.com' in sender:
            score += 0.1
        if re.match(r'^[a-zA-Z]+\.[a-zA-Z]+@', sender):  # firstname.lastname pattern
            score += 0.1

        return max(0.0, min(1.0, score))

    def _html_ratio(self, text_content: str, html_content: str) -> float:
        """Calculate ratio of HTML to total content"""
        text_len = len(text_content) if text_content else 0
        html_len = len(html_content) if html_content else 0
        total_length = text_len + html_len

        if total_length == 0:
            return 0.0
        return html_len / total_length

    def _count_images(self, html_content: str) -> int:
        """Count images in HTML content"""
        if not html_content:
            return 0
        return len(re.findall(r'<img[^>]*>', html_content, re.IGNORECASE))

    def _count_links(self, html_content: str) -> int:
        """Count links in HTML content"""
        if not html_content:
            return 0
        return len(re.findall(r'<a[^>]*href[^>]*>', html_content, re.IGNORECASE))

    def _count_keywords(self, text: str, keywords: set) -> int:
        """Count occurrences of keywords in text (case-insensitive)"""
        if not text:
            return 0
        text_lower = text.lower()
        count = 0
        for keyword in keywords:
            count += text_lower.count(keyword.lower())
        return count

    def features_to_dict(self, features: EmailFeatures) -> Dict[str, Any]:
        """Convert EmailFeatures to dictionary for pandas DataFrame"""
        return {
            'email_id': features.email_id,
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