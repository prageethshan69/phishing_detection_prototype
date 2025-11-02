import os
import pickle
from google.auth.transport.requests import Request
from google.oauth2.credentials import Credentials
from google_auth_oauthlib.flow import InstalledAppFlow
from googleapiclient.discovery import build
from googleapiclient.errors import HttpError
import logging

logger = logging.getLogger(__name__)


class GmailService:
    SCOPES = ['https://www.googleapis.com/auth/gmail.readonly']

    def __init__(self, credentials_file='credentials.json', token_file='token.pickle'):
        self.credentials_file = credentials_file
        self.token_file = token_file
        self.service = None
        self.is_authenticated = False
        self._creds = None

    def authenticate(self):
        """Authenticate with Gmail API and maintain connection"""
        try:
            # If already authenticated, return success
            if self.is_authenticated and self.service:
                logger.info("Already authenticated")
                return True

            creds = None

            # Check if credentials.json exists
            if not os.path.exists(self.credentials_file):
                logger.error(f"Credentials file not found: {self.credentials_file}")
                return False

            # Load existing token
            if os.path.exists(self.token_file):
                try:
                    with open(self.token_file, 'rb') as token:
                        creds = pickle.load(token)
                        logger.info("Loaded existing token")
                except Exception as e:
                    logger.error(f"Error loading token: {e}")
                    creds = None

            # Refresh or get new credentials
            if not creds or not creds.valid:
                if creds and creds.expired and creds.refresh_token:
                    try:
                        logger.info("Refreshing expired token")
                        creds.refresh(Request())
                        logger.info("Token refreshed successfully")
                    except Exception as e:
                        logger.error(f"Error refreshing token: {e}")
                        creds = None

                if not creds:
                    try:
                        logger.info("Starting OAuth flow")
                        flow = InstalledAppFlow.from_client_secrets_file(
                            self.credentials_file,
                            self.SCOPES
                        )
                        creds = flow.run_local_server(port=0)
                        logger.info("OAuth flow completed successfully")
                    except Exception as e:
                        logger.error(f"OAuth flow failed: {e}")
                        return False

                # Save credentials
                try:
                    with open(self.token_file, 'wb') as token:
                        pickle.dump(creds, token)
                        logger.info("Token saved successfully")
                except Exception as e:
                    logger.error(f"Error saving token: {e}")

            # Build service
            try:
                self.service = build('gmail', 'v1', credentials=creds)
                self._creds = creds
                self.is_authenticated = True
                logger.info("Gmail authentication successful")
                return True
            except Exception as e:
                logger.error(f"Error building Gmail service: {e}")
                self.is_authenticated = False
                return False

        except Exception as e:
            logger.error(f"Authentication error: {e}")
            self.is_authenticated = False
            return False

    def ensure_authenticated(self):
        """Ensure service is authenticated before operations"""
        if not self.is_authenticated or not self.service:
            logger.warning("Service not authenticated, attempting to authenticate")
            return self.authenticate()
        return True

    def get_recent_emails(self, max_results=20, query='is:unread'):
        """Retrieve recent emails from Gmail"""
        if not self.ensure_authenticated():
            logger.error("Gmail service not authenticated")
            return []

        try:
            logger.info(f"Fetching emails with query: {query}, max: {max_results}")
            results = self.service.users().messages().list(
                userId='me',
                maxResults=max_results,
                q=query
            ).execute()

            messages = results.get('messages', [])
            logger.info(f"Found {len(messages)} messages")

            email_list = []
            for msg in messages:
                try:
                    email_data = self._get_email_details(msg['id'])
                    if email_data:
                        email_list.append(email_data)
                except Exception as e:
                    logger.error(f"Error processing message {msg['id']}: {e}")
                    continue

            logger.info(f"Successfully processed {len(email_list)} emails")
            return email_list

        except HttpError as error:
            logger.error(f"Gmail API error: {error}")
            return []
        except Exception as e:
            logger.error(f"Unexpected error fetching emails: {e}")
            return []

    def _get_email_details(self, msg_id):
        """Get detailed information for a specific email"""
        try:
            message = self.service.users().messages().get(
                userId='me',
                id=msg_id,
                format='full'
            ).execute()

            headers = message['payload']['headers']

            # Extract headers
            subject = self._get_header(headers, 'Subject')
            sender = self._get_header(headers, 'From')
            to = self._get_header(headers, 'To')
            date = self._get_header(headers, 'Date')

            # Extract body
            body = self._get_email_body(message['payload'])

            # Extract URLs
            urls = self._extract_urls_from_body(body)

            return {
                'gmail_id': msg_id,
                'subject': subject or 'No Subject',
                'sender': sender or 'Unknown',
                'to': to or '',
                'date': date or '',
                'body': body or '',
                'urls': urls,
                'timestamp': date
            }

        except Exception as e:
            logger.error(f"Error getting email details for {msg_id}: {e}")
            return None

    def _get_header(self, headers, name):
        """Extract specific header value"""
        for header in headers:
            if header['name'].lower() == name.lower():
                return header['value']
        return None

    def _get_email_body(self, payload):
        """Extract email body from payload"""
        body = ""

        if 'body' in payload and 'data' in payload['body']:
            import base64
            body = base64.urlsafe_b64decode(payload['body']['data']).decode('utf-8', errors='ignore')
        elif 'parts' in payload:
            for part in payload['parts']:
                if part['mimeType'] == 'text/plain':
                    if 'data' in part['body']:
                        import base64
                        body = base64.urlsafe_b64decode(part['body']['data']).decode('utf-8', errors='ignore')
                        break
                elif part['mimeType'] == 'text/html' and not body:
                    if 'data' in part['body']:
                        import base64
                        body = base64.urlsafe_b64decode(part['body']['data']).decode('utf-8', errors='ignore')

        return body

    def _extract_urls_from_body(self, body):
        """Extract URLs from email body"""
        import re
        url_pattern = r'http[s]?://(?:[a-zA-Z]|[0-9]|[$-_@.&+]|[!*\\(\\),]|(?:%[0-9a-fA-F][0-9a-fA-F]))+'
        urls = re.findall(url_pattern, body)
        return urls

    def mark_as_read(self, msg_id):
        """Mark an email as read"""
        if not self.ensure_authenticated():
            logger.error("Gmail service not authenticated")
            return False

        try:
            self.service.users().messages().modify(
                userId='me',
                id=msg_id,
                body={'removeLabelIds': ['UNREAD']}
            ).execute()
            logger.info(f"Marked message {msg_id} as read")
            return True
        except Exception as e:
            logger.error(f"Error marking message as read: {e}")
            return False