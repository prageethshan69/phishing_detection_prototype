"""
Add ml_explanation column to existing database
"""
import sqlite3
from pathlib import Path
import logging

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


def migrate():
    """Add ml_explanation column to emails table"""

    project_root = Path(__file__).parent.parent
    db_path = project_root / 'data' / 'emails.db'

    if not db_path.exists():
        logger.warning(f"Database not found at {db_path}")
        logger.info("Database will be created on first email analysis")
        return

    try:
        conn = sqlite3.connect(db_path)
        cursor = conn.cursor()

        # Check if column exists
        cursor.execute("PRAGMA table_info(emails)")
        columns = [col[1] for col in cursor.fetchall()]

        if 'ml_explanation' in columns:
            logger.info("✓ ml_explanation column already exists")
        else:
            logger.info("Adding ml_explanation column...")
            cursor.execute('''
                ALTER TABLE emails ADD COLUMN ml_explanation TEXT
            ''')
            conn.commit()
            logger.info("✓ ml_explanation column added successfully")

        conn.close()

    except sqlite3.OperationalError as e:
        logger.error(f"Database error: {e}")
    except Exception as e:
        logger.error(f"Unexpected error: {e}")


if __name__ == "__main__":
    print("=" * 60)
    print("Database Migration: Adding ML Explanation Support")
    print("=" * 60)
    migrate()
    print("=" * 60)
    print("Migration complete!")
    print("=" * 60)