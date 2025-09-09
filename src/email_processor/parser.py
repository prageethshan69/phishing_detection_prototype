# src/email_processor/parser.py
import email
import email.policy
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
import re
from pathlib import Path
from typing import Dict, List, Optional, Tuple
import logging
from dataclasses import dataclass
from datetime import datetime

# Set up logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


@dataclass
class EmailContent:
    """Structured representation of email content"""
    subject: str
    sender: str
    recipients: List[str]
    body_text: str
    body_html: str
    headers: Dict[str, str]
    urls: List[str]
    attachments: List[Dict[str, str]]
    timestamp: Optional[datetime]
    message_id: str


class EmailParser:
    """Advanced email parsing with comprehensive feature extraction"""

    def __init__(self):
        self.logger = logging.getLogger(__name__)
        self.url_pattern = re.compile(
            r'http[s]?://(?:[a-zA-Z]|[0-9]|[$-_@.&+]|[!*\\(\\),]|(?:%[0-9a-fA-F][0-9a-fA-F]))+'
        )

    def parse_email_string(self, email_string: str) -> EmailContent:
        """Parse email from string content"""
        try:
            msg = email.message_from_string(email_string, policy=email.policy.default)
            return self._extract_email_content(msg)
        except Exception as e:
            self.logger.error(f"Error parsing email string: {e}")
            raise

    def _extract_email_content(self, msg: email.message.EmailMessage) -> EmailContent:
        """Extract comprehensive content from email message"""

        # Basic headers
        subject = self._clean_header(msg.get('Subject', ''))
        sender = self._clean_header(msg.get('From', ''))
        recipients = self._extract_recipients(msg)
        message_id = msg.get('Message-ID', f'generated_{hash(str(msg))}')

        # Timestamp
        timestamp = self._extract_timestamp(msg)

        # Headers dictionary
        headers = {key: self._clean_header(value) for key, value in msg.items()}

        # Body content
        body_text, body_html = self._extract_body_content(msg)

        # URLs extraction
        urls = self._extract_urls(body_text + ' ' + body_html)

        # Attachments
        attachments = self._extract_attachments(msg)

        return EmailContent(
            subject=subject,
            sender=sender,
            recipients=recipients,
            body_text=body_text,
            body_html=body_html,
            headers=headers,
            urls=urls,
            attachments=attachments,
            timestamp=timestamp,
            message_id=message_id
        )

    def _extract_body_content(self, msg: email.message.EmailMessage) -> Tuple[str, str]:
        """Extract text and HTML body content"""
        text_content = ""
        html_content = ""

        if msg.is_multipart():
            for part in msg.walk():
                content_type = part.get_content_type()
                content_disposition = str(part.get("Content-Disposition", ""))

                if "attachment" not in content_disposition:
                    if content_type == "text/plain":
                        charset = part.get_content_charset() or 'utf-8'
                        text_content += self._decode_content(part, charset)
                    elif content_type == "text/html":
                        charset = part.get_content_charset() or 'utf-8'
                        html_content += self._decode_content(part, charset)
        else:
            content_type = msg.get_content_type()
            charset = msg.get_content_charset() or 'utf-8'
            content = self._decode_content(msg, charset)

            if content_type == "text/plain":
                text_content = content
            elif content_type == "text/html":
                html_content = content

        return text_content.strip(), html_content.strip()

    def _decode_content(self, part: email.message.EmailMessage, charset: str) -> str:
        """Safely decode email content"""
        try:
            payload = part.get_payload(decode=True)
            if isinstance(payload, bytes):
                return payload.decode(charset, errors='ignore')
            return str(payload)
        except Exception as e:
            self.logger.warning(f"Error decoding content: {e}")
            return ""

    def _extract_urls(self, text: str) -> List[str]:
        """Extract all URLs from text content"""
        urls = self.url_pattern.findall(text)
        return list(set(urls))  # Remove duplicates

    def _extract_recipients(self, msg: email.message.EmailMessage) -> List[str]:
        """Extract all recipient addresses"""
        recipients = []
        for header in ['To', 'Cc', 'Bcc']:
            value = msg.get(header)
            if value:
                emails = re.findall(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b', value)
                recipients.extend(emails)
        return recipients

    def _extract_attachments(self, msg: email.message.EmailMessage) -> List[Dict[str, str]]:
        """Extract attachment information"""
        attachments = []

        if msg.is_multipart():
            for part in msg.walk():
                content_disposition = str(part.get("Content-Disposition", ""))
                if "attachment" in content_disposition:
                    filename = part.get_filename()
                    if filename:
                        attachments.append({
                            'filename': filename,
                            'content_type': part.get_content_type(),
                            'size': len(part.get_payload(decode=True) or b'')
                        })

        return attachments

    def _extract_timestamp(self, msg: email.message.EmailMessage) -> Optional[datetime]:
        """Extract and parse email timestamp"""
        date_header = msg.get('Date')
        if date_header:
            try:
                return email.utils.parsedate_to_datetime(date_header)
            except Exception as e:
                self.logger.warning(f"Error parsing date: {e}")
        return None

    def _clean_header(self, header_value: str) -> str:
        """Clean and decode header values"""
        if not header_value:
            return ""

        try:
            decoded_header = email.header.decode_header(header_value)
            cleaned_parts = []

            for part, encoding in decoded_header:
                if isinstance(part, bytes):
                    if encoding:
                        part = part.decode(encoding, errors='ignore')
                    else:
                        part = part.decode('utf-8', errors='ignore')
                cleaned_parts.append(str(part))

            return ''.join(cleaned_parts).strip()
        except Exception as e:
            self.logger.warning(f"Error cleaning header: {e}")
            return str(header_value).strip()