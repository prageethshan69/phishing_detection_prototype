import sqlite3
import logging
from pathlib import Path
from typing import List, Dict, Optional
from datetime import datetime

logger = logging.getLogger(__name__)


class EmailDatabase:
    def __init__(self, db_path: str = None):
        """Initialize email database"""
        if db_path is None:
            # Default path: data/emails.db in project root
            project_root = Path(__file__).parent.parent.parent
            db_dir = project_root / 'data'
            db_dir.mkdir(exist_ok=True)
            db_path = db_dir / 'emails.db'

        self.db_path = str(db_path)
        self._init_database()
        logger.info("Database initialized successfully")

    def _init_database(self):
        """Create database tables if they don't exist"""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()

        # Create emails table
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS emails (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                gmail_id TEXT UNIQUE,
                sender TEXT NOT NULL,
                subject TEXT,
                body TEXT,
                timestamp TEXT,
                analyzed_at TEXT,
                threat_level TEXT,
                risk_score REAL,
                is_phishing INTEGER,
                ai_confidence REAL,
                behavioral_risk_score REAL,
                explanation TEXT,
                recommendation TEXT,
                read_status INTEGER DEFAULT 0
            )
        ''')

        # Create indexes for faster queries
        cursor.execute('''
            CREATE INDEX IF NOT EXISTS idx_gmail_id ON emails(gmail_id)
        ''')
        cursor.execute('''
            CREATE INDEX IF NOT EXISTS idx_timestamp ON emails(timestamp DESC)
        ''')
        cursor.execute('''
            CREATE INDEX IF NOT EXISTS idx_is_phishing ON emails(is_phishing)
        ''')

        conn.commit()
        conn.close()

    def add_analyzed_email(self, email_data: Dict, analysis_result) -> bool:
        """
        Add analyzed email to database WITH explanations

        Args:
            email_data: Email data dictionary
            analysis_result: UnifiedDetectionResult object

        Returns:
            bool: Success status
        """
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()

            # Extract attributes from result
            final_risk_score = getattr(analysis_result, 'final_risk_score', 0.5)
            ai_prediction = getattr(analysis_result, 'ai_prediction', 'legitimate')
            ai_confidence = getattr(analysis_result, 'ai_confidence', 0.0)
            behavioral_risk_score = getattr(analysis_result, 'behavioral_risk_score', 0.0)

            # CRITICAL: Extract explanation and recommendation
            explanation_summary = getattr(analysis_result, 'explanation_summary', '')
            recommendation = getattr(analysis_result, 'recommendation', '')

            # Fallback if empty
            if not explanation_summary or len(explanation_summary.strip()) == 0:
                explanation_summary = 'Analysis complete. Check risk factors for details.'

            if not recommendation or len(recommendation.strip()) == 0:
                if final_risk_score >= 0.7:
                    recommendation = 'High risk detected. Verify sender before taking any action.'
                elif final_risk_score >= 0.4:
                    recommendation = 'Medium risk. Exercise caution and verify unusual requests.'
                else:
                    recommendation = 'Low risk. Email appears legitimate, but always verify unexpected requests.'

            logger.info(
                f"Saving explanation ({len(explanation_summary)} chars) and recommendation ({len(recommendation)} chars)")

            # Conservative classification
            is_phishing = (ai_prediction == 'phishing' and final_risk_score > 0.6)

            if final_risk_score >= 0.75:
                threat_level = "HIGH"
            elif final_risk_score >= 0.5:
                threat_level = "MEDIUM"
            else:
                threat_level = "LOW"

            if ai_prediction == 'legitimate':
                is_phishing = False
                if final_risk_score < 0.5:
                    threat_level = "LOW"

            # Insert with explanation and recommendation
            cursor.execute('''
                INSERT OR REPLACE INTO emails (
                    gmail_id, sender, subject, body, timestamp, analyzed_at,
                    threat_level, risk_score, is_phishing, ai_confidence,
                    behavioral_risk_score, explanation, recommendation
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (
                email_data.get('gmail_id'),
                email_data.get('sender', 'Unknown'),
                email_data.get('subject', 'No Subject'),
                email_data.get('body', ''),
                email_data.get('timestamp', datetime.now().isoformat()),
                datetime.now().isoformat(),
                threat_level,
                float(final_risk_score),
                1 if is_phishing else 0,
                float(ai_confidence),
                float(behavioral_risk_score),
                str(explanation_summary),
                str(recommendation)
            ))

            conn.commit()
            conn.close()

            logger.info(
                f"Added email to database: {email_data.get('gmail_id')}, "
                f"Risk: {final_risk_score:.2f}, Phishing: {is_phishing}, Threat: {threat_level}"
            )
            return True

        except Exception as e:
            logger.error(f"Error adding email to database: {e}", exc_info=True)
            return False

    def get_email_by_gmail_id(self, gmail_id: str) -> Optional[Dict]:
        """Get email by Gmail ID"""
        try:
            conn = sqlite3.connect(self.db_path)
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()

            cursor.execute('''
                SELECT * FROM emails WHERE gmail_id = ?
            ''', (gmail_id,))

            row = cursor.fetchone()
            conn.close()

            if row:
                return dict(row)
            return None

        except Exception as e:
            logger.error(f"Error getting email by gmail_id: {e}")
            return None

    def get_all_emails(self, limit: int = 100) -> List[Dict]:
        """Get all emails from database"""
        try:
            conn = sqlite3.connect(self.db_path)
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()

            cursor.execute('''
                SELECT * FROM emails 
                ORDER BY timestamp DESC 
                LIMIT ?
            ''', (limit,))

            rows = cursor.fetchall()
            conn.close()

            return [dict(row) for row in rows]

        except Exception as e:
            logger.error(f"Error getting all emails: {e}")
            return []

    def get_phishing_emails(self, limit: int = 100) -> List[Dict]:
        """Get phishing emails from database"""
        try:
            conn = sqlite3.connect(self.db_path)
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()

            cursor.execute('''
                SELECT * FROM emails 
                WHERE is_phishing = 1 
                ORDER BY risk_score DESC, timestamp DESC 
                LIMIT ?
            ''', (limit,))

            rows = cursor.fetchall()
            conn.close()

            return [dict(row) for row in rows]

        except Exception as e:
            logger.error(f"Error getting phishing emails: {e}")
            return []

    def get_legitimate_emails(self, limit: int = 100) -> List[Dict]:
        """Get legitimate emails from database"""
        try:
            conn = sqlite3.connect(self.db_path)
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()

            cursor.execute('''
                SELECT * FROM emails 
                WHERE is_phishing = 0 
                ORDER BY timestamp DESC 
                LIMIT ?
            ''', (limit,))

            rows = cursor.fetchall()
            conn.close()

            return [dict(row) for row in rows]

        except Exception as e:
            logger.error(f"Error getting legitimate emails: {e}")
            return []

    def get_email_by_id(self, email_id: int) -> Optional[Dict]:
        """Get email by database ID"""
        try:
            conn = sqlite3.connect(self.db_path)
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()

            cursor.execute('''
                SELECT * FROM emails WHERE id = ?
            ''', (email_id,))

            row = cursor.fetchone()
            conn.close()

            if row:
                return dict(row)
            return None

        except Exception as e:
            logger.error(f"Error getting email by id: {e}")
            return None

    def mark_email_read(self, email_id: int) -> bool:
        """Mark email as read"""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()

            cursor.execute('''
                UPDATE emails 
                SET read_status = 1 
                WHERE id = ?
            ''', (email_id,))

            conn.commit()
            conn.close()
            logger.info(f"Marked email {email_id} as read")
            return True

        except Exception as e:
            logger.error(f"Error marking email as read: {e}")
            return False

    def get_statistics(self) -> Dict:
        """Get database statistics"""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()

            # Total emails
            cursor.execute('SELECT COUNT(*) FROM emails')
            total_emails = cursor.fetchone()[0]

            # Phishing emails
            cursor.execute('SELECT COUNT(*) FROM emails WHERE is_phishing = 1')
            phishing_emails = cursor.fetchone()[0]

            # Legitimate emails
            cursor.execute('SELECT COUNT(*) FROM emails WHERE is_phishing = 0')
            legitimate_emails = cursor.fetchone()[0]

            # Average risk score
            cursor.execute('SELECT AVG(risk_score) FROM emails')
            avg_risk = cursor.fetchone()[0] or 0.0

            conn.close()

            return {
                'total_emails': total_emails,
                'phishing_emails': phishing_emails,
                'legitimate_emails': legitimate_emails,
                'average_risk_score': avg_risk
            }

        except Exception as e:
            logger.error(f"Error getting statistics: {e}")
            return {
                'total_emails': 0,
                'phishing_emails': 0,
                'legitimate_emails': 0,
                'average_risk_score': 0.0
            }

    def delete_all_emails(self) -> bool:
        """Delete all emails from database"""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()

            cursor.execute('DELETE FROM emails')

            conn.commit()
            conn.close()
            logger.info("Deleted all emails from database")
            return True

        except Exception as e:
            logger.error(f"Error deleting all emails: {e}")
            return False

    def delete_email(self, email_id: int) -> bool:
        """Delete specific email from database"""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()

            cursor.execute('DELETE FROM emails WHERE id = ?', (email_id,))

            conn.commit()
            conn.close()
            logger.info(f"Deleted email {email_id} from database")
            return True

        except Exception as e:
            logger.error(f"Error deleting email: {e}")
            return False

    def search_emails(self, search_term: str, limit: int = 100) -> List[Dict]:
        """Search emails by sender or subject"""
        try:
            conn = sqlite3.connect(self.db_path)
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()

            search_pattern = f"%{search_term}%"
            cursor.execute('''
                SELECT * FROM emails 
                WHERE sender LIKE ? OR subject LIKE ?
                ORDER BY timestamp DESC 
                LIMIT ?
            ''', (search_pattern, search_pattern, limit))

            rows = cursor.fetchall()
            conn.close()

            return [dict(row) for row in rows]

        except Exception as e:
            logger.error(f"Error searching emails: {e}")
            return []

    def get_emails_by_date_range(self, start_date: str, end_date: str, limit: int = 100) -> List[Dict]:
        """Get emails within date range"""
        try:
            conn = sqlite3.connect(self.db_path)
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()

            cursor.execute('''
                SELECT * FROM emails 
                WHERE timestamp BETWEEN ? AND ?
                ORDER BY timestamp DESC 
                LIMIT ?
            ''', (start_date, end_date, limit))

            rows = cursor.fetchall()
            conn.close()

            return [dict(row) for row in rows]

        except Exception as e:
            logger.error(f"Error getting emails by date range: {e}")
            return []

    def get_emails_by_risk_level(self, min_risk: float, max_risk: float, limit: int = 100) -> List[Dict]:
        """Get emails within risk score range"""
        try:
            conn = sqlite3.connect(self.db_path)
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()

            cursor.execute('''
                SELECT * FROM emails 
                WHERE risk_score BETWEEN ? AND ?
                ORDER BY risk_score DESC, timestamp DESC 
                LIMIT ?
            ''', (min_risk, max_risk, limit))

            rows = cursor.fetchall()
            conn.close()

            return [dict(row) for row in rows]

        except Exception as e:
            logger.error(f"Error getting emails by risk level: {e}")
            return []

    def update_email_classification(self, email_id: int, is_phishing: bool,
                                    risk_score: float = None) -> bool:
        """Update email classification (for user feedback)"""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()

            if risk_score is not None:
                cursor.execute('''
                    UPDATE emails 
                    SET is_phishing = ?, risk_score = ?
                    WHERE id = ?
                ''', (1 if is_phishing else 0, risk_score, email_id))
            else:
                cursor.execute('''
                    UPDATE emails 
                    SET is_phishing = ?
                    WHERE id = ?
                ''', (1 if is_phishing else 0, email_id))

            conn.commit()
            conn.close()
            logger.info(f"Updated classification for email {email_id}")
            return True

        except Exception as e:
            logger.error(f"Error updating email classification: {e}")
            return False

    def get_recent_phishing_count(self, hours: int = 24) -> int:
        """Get count of phishing emails in last N hours"""
        try:
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()

            time_threshold = (datetime.now() - timedelta(hours=hours)).isoformat()

            cursor.execute('''
                SELECT COUNT(*) FROM emails 
                WHERE is_phishing = 1 AND timestamp >= ?
            ''', (time_threshold,))

            count = cursor.fetchone()[0]
            conn.close()

            return count

        except Exception as e:
            logger.error(f"Error getting recent phishing count: {e}")
            return 0

    def close(self):
        """Close database connection (cleanup)"""
        logger.info("Database closed")


# Import timedelta for recent_phishing_count method
from datetime import timedelta