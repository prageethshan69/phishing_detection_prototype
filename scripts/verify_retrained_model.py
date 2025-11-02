"""
Verify the retrained model
"""
import sys
from pathlib import Path
import joblib
import pandas as pd
import numpy as np

sys.path.append(str(Path(__file__).parent.parent / "src"))

from config.settings import config


def verify():
    print("=" * 70)
    print("VERIFYING RETRAINED MODEL")
    print("=" * 70)

    model_path = config.MODELS_DIR / "ensemble_model.pkl"

    if not model_path.exists():
        print("❌ Model file not found!")
        return

    # Check file modification time
    import os
    import time

    mod_time = os.path.getmtime(model_path)
    mod_datetime = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(mod_time))

    print(f"\n📅 Model file last modified: {mod_datetime}")

    # Check if modified recently (within last hour)
    time_diff = time.time() - mod_time
    if time_diff < 3600:
        print(f"✓ Model was modified {time_diff / 60:.1f} minutes ago (recently retrained)")
    else:
        print(f"⚠️ Model was modified {time_diff / 3600:.1f} hours ago (may not be retrained)")

    # Load model
    print("\n📦 Loading model...")
    model_data = joblib.load(model_path)

    # Check metrics
    if 'test_metrics' in model_data:
        metrics = model_data['test_metrics']
        print("\n📊 Training Metrics:")
        print(f"  Accuracy: {metrics.get('accuracy', 0):.2%}")
        print(f"  Precision: {metrics.get('precision', 0):.2%}")
        print(f"  Recall: {metrics.get('recall', 0):.2%}")
        print(f"  F1-Score: {metrics.get('f1_score', 0):.2%}")

    # Test with different inputs
    ensemble = model_data.get('ensemble')
    feature_columns = model_data.get('feature_columns', [])

    print(f"\n🧪 Testing model with different inputs...")
    print(f"Features expected: {len(feature_columns)}")

    # Create test vectors
    # All zeros
    zeros = pd.DataFrame(np.zeros((1, len(feature_columns))), columns=feature_columns)
    pred_zeros = ensemble.predict_proba(zeros)[0][1]

    # All ones
    ones = pd.DataFrame(np.ones((1, len(feature_columns))), columns=feature_columns)
    pred_ones = ensemble.predict_proba(ones)[0][1]

    # Random values
    random_vals = pd.DataFrame(np.random.rand(1, len(feature_columns)), columns=feature_columns)
    pred_random = ensemble.predict_proba(random_vals)[0][1]

    # High values (simulating suspicious)
    high_vals = pd.DataFrame(np.ones((1, len(feature_columns))) * 5, columns=feature_columns)
    pred_high = ensemble.predict_proba(high_vals)[0][1]

    print(f"\n  All zeros:  {pred_zeros:.4f} ({pred_zeros:.1%})")
    print(f"  All ones:   {pred_ones:.4f} ({pred_ones:.1%})")
    print(f"  Random:     {pred_random:.4f} ({pred_random:.1%})")
    print(f"  High vals:  {pred_high:.4f} ({pred_high:.1%})")

    # Check if model gives different predictions
    predictions = [pred_zeros, pred_ones, pred_random, pred_high]
    unique_predictions = len(set([round(p, 2) for p in predictions]))

    print(f"\n📈 Unique predictions: {unique_predictions}/4")

    if unique_predictions == 1:
        print("❌ PROBLEM: Model gives same prediction for all inputs!")
        print("   Model may not be properly trained")
    elif unique_predictions >= 3:
        print("✓ Model gives different predictions for different inputs")
    else:
        print("⚠️ Model has limited variation in predictions")

    print("\n" + "=" * 70)


if __name__ == "__main__":
    verify()