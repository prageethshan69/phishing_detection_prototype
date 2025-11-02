"""
Compare training features vs runtime features
"""
import sys
from pathlib import Path
import pandas as pd
import joblib

sys.path.append(str(Path(__file__).parent.parent / "src"))

from src.unified.detection_engine import UnifiedDetectionEngine
from config.settings import config


def compare():
    print("=" * 70)
    print("COMPARING TRAINING VS RUNTIME FEATURES")
    print("=" * 70)

    # Load model
    model_path = config.MODELS_DIR / "ensemble_model.pkl"
    if not model_path.exists():
        print("Model not found")
        return

    model_data = joblib.load(model_path)
    training_features = model_data.get('feature_columns', [])

    print(f"\nTraining features ({len(training_features)}):")
    for i, f in enumerate(training_features, 1):
        print(f"  {i:2d}. {f}")

    # Get runtime features
    engine = UnifiedDetectionEngine()

    test_email = {
        'gmail_id': 'test',
        'sender': 'test@test.com',
        'subject': 'Test',
        'body': 'Test body',
        'urls': [],
        'timestamp': '2025-10-31T12:00:00'
    }

    features_df = engine._extract_features_for_model(test_email)
    runtime_features = list(features_df.columns)

    print(f"\nRuntime features ({len(runtime_features)}):")
    for i, f in enumerate(runtime_features, 1):
        print(f"  {i:2d}. {f}")

    # Find differences
    print("\n" + "=" * 70)
    print("DIFFERENCES:")
    print("=" * 70)

    missing_in_runtime = set(training_features) - set(runtime_features)
    extra_in_runtime = set(runtime_features) - set(training_features)

    if missing_in_runtime:
        print(f"\n⚠️ Missing in runtime ({len(missing_in_runtime)}):")
        for f in missing_in_runtime:
            print(f"  - {f}")

    if extra_in_runtime:
        print(f"\n⚠️ Extra in runtime ({len(extra_in_runtime)}):")
        for f in extra_in_runtime:
            print(f"  + {f}")

    if not missing_in_runtime and not extra_in_runtime:
        print("\n✓ Features match perfectly!")
        print("The issue is likely with feature VALUES, not names")
        print("Model needs retraining with current feature extraction")


if __name__ == "__main__":
    compare()