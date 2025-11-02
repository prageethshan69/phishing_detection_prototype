from src.unified.detection_engine import UnifiedDetectionEngine

# Initialize engine
engine = UnifiedDetectionEngine()

# Sample email data
email_data = {
    'gmail_id': 'test123',
    'sender': 'test@example.com',
    'subject': 'Test Email',
    'body': 'This is a test email body',
    'timestamp': '2025-10-21T10:00:00',
    'urls': []
}

# Analyze
result = engine.analyze_email('test_user', email_data)

# Print all attributes
print("\n=== UnifiedDetectionResult Attributes ===")
print(f"Type: {type(result)}")
print(f"\nAll attributes: {dir(result)}")
print(f"\nObject dict:")
if hasattr(result, '__dict__'):
    for key, value in vars(result).items():
        print(f"  {key}: {value}")
else:
    print("  No __dict__ attribute")

print("\n=== Trying to access common attributes ===")
attrs_to_check = [
    'risk_score', 'final_risk_score', 'overall_risk_score',
    'is_phishing', 'classification', 'phishing',
    'ai_confidence', 'confidence',
    'behavioral_risk_score', 'behavioral_score',
    'explanation', 'recommendation', 'threat_level'
]

for attr in attrs_to_check:
    value = getattr(result, attr, 'NOT FOUND')
    print(f"{attr}: {value}")