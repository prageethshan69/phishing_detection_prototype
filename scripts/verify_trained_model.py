"""
Verify the trained model and check its structure
"""
import sys
from pathlib import Path
import joblib

# Add src to path
sys.path.append(str(Path(__file__).parent.parent / "src"))

from config.settings import config


def verify_model():
    """Check the trained model file"""

    model_path = config.MODELS_DIR / "ensemble_model.pkl"

    print("=== Checking Trained Model ===\n")

    if not model_path.exists():
        print(f"❌ Model file not found at: {model_path}")
        print("\nPlease train the model first:")
        print("  python scripts/train_models.py")
        return False

    print(f"✓ Model file found: {model_path}")
    print(f"  Size: {model_path.stat().st_size / 1024:.2f} KB\n")

    try:
        # Load the model
        print("Loading model...")
        model_data = joblib.load(model_path)

        print("✓ Model loaded successfully\n")

        # Check structure
        print("Model structure:")
        for key in model_data.keys():
            print(f"  • {key}: {type(model_data[key]).__name__}")

        # Check ensemble details
        if 'ensemble' in model_data:
            ensemble = model_data['ensemble']
            print(f"\nEnsemble details:")
            print(f"  Models: {list(ensemble.models.keys())}")
            print(f"  Weights: {ensemble.model_weights}")

        # Check training metrics
        if 'test_metrics' in model_data:
            metrics = model_data['test_metrics']
            print(f"\nTest Performance:")
            print(f"  Accuracy: {metrics['accuracy']:.1%}")
            print(f"  Precision: {metrics['precision']:.1%}")
            print(f"  Recall: {metrics['recall']:.1%}")
            print(f"  F1-Score: {metrics['f1_score']:.1%}")

        # Check features
        if 'feature_columns' in model_data:
            features = model_data['feature_columns']
            print(f"\nFeatures used: {len(features)}")
            print(f"  First 10: {features[:10]}")

        print("\n✅ Model is ready for integration!")
        return True

    except Exception as e:
        print(f"❌ Error loading model: {e}")
        return False


if __name__ == "__main__":
    verify_model()