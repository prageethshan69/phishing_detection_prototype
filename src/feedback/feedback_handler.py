import json
from pathlib import Path
from datetime import datetime


class FeedbackHandler:
    def __init__(self):
        self.feedback_file = Path('data/user_feedback.jsonl')
        self.feedback_file.parent.mkdir(exist_ok=True)

    def record_feedback(self, email_id: str, gmail_id: str,
                        predicted_phishing: bool, actual_phishing: bool,
                        user_comment: str = ""):
        """Record user feedback on classification"""

        feedback = {
            'timestamp': datetime.now().isoformat(),
            'email_id': email_id,
            'gmail_id': gmail_id,
            'predicted_phishing': predicted_phishing,
            'actual_phishing': actual_phishing,
            'correct': predicted_phishing == actual_phishing,
            'user_comment': user_comment
        }

        with open(self.feedback_file, 'a') as f:
            f.write(json.dumps(feedback) + '\n')

        return feedback

    def get_accuracy_stats(self):
        """Calculate accuracy from user feedback"""
        if not self.feedback_file.exists():
            return None

        feedback_list = []
        with open(self.feedback_file, 'r') as f:
            for line in f:
                feedback_list.append(json.loads(line))

        if not feedback_list:
            return None

        correct = sum(1 for f in feedback_list if f['correct'])
        total = len(feedback_list)

        false_positives = sum(1 for f in feedback_list
                              if f['predicted_phishing'] and not f['actual_phishing'])
        false_negatives = sum(1 for f in feedback_list
                              if not f['predicted_phishing'] and f['actual_phishing'])

        return {
            'accuracy': correct / total,
            'total_feedback': total,
            'correct': correct,
            'false_positives': false_positives,
            'false_negatives': false_negatives
        }