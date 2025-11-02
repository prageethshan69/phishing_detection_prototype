"""
Check if explanations are in database
"""
import sqlite3
from pathlib import Path


def check():
    db_path = Path(__file__).parent.parent / 'data' / 'emails.db'

    if not db_path.exists():
        print("Database not found")
        return

    conn = sqlite3.connect(db_path)
    cursor = conn.cursor()

    # Check if columns exist
    cursor.execute("PRAGMA table_info(emails)")
    columns = cursor.fetchall()

    print("=" * 70)
    print("DATABASE COLUMNS:")
    print("=" * 70)
    for col in columns:
        print(f"  {col[1]} ({col[2]})")

    # Check for explanation and recommendation columns
    column_names = [col[1] for col in columns]

    has_explanation = 'explanation' in column_names
    has_recommendation = 'recommendation' in column_names

    print(f"\nHas 'explanation' column: {has_explanation}")
    print(f"Has 'recommendation' column: {has_recommendation}")

    if not (has_explanation and has_recommendation):
        print("\n⚠️ Missing columns! Database needs to be updated.")
        print("The columns may have different names. Check above.")

    # Get recent emails with explanations
    print("\n" + "=" * 70)
    print("RECENT EMAILS WITH EXPLANATIONS:")
    print("=" * 70)

    cursor.execute("""
        SELECT gmail_id, subject, explanation, recommendation 
        FROM emails 
        ORDER BY analyzed_at DESC 
        LIMIT 5
    """)

    emails = cursor.fetchall()

    for i, email in enumerate(emails, 1):
        gmail_id, subject, explanation, recommendation = email

        print(f"\n{i}. {subject[:50]}")
        print(f"   Gmail ID: {gmail_id}")
        print(f"   Has Explanation: {bool(explanation and len(explanation) > 10)}")
        print(f"   Has Recommendation: {bool(recommendation and len(recommendation) > 10)}")

        if explanation:
            print(f"   Explanation preview: {explanation[:100]}...")
        else:
            print(f"   Explanation: EMPTY")

    conn.close()


if __name__ == "__main__":
    check()