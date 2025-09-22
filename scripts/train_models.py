# scripts/train_models.py
import sys
from pathlib import Path
import pandas as pd
import numpy as np
import time
import logging

# Add src to path
sys.path.append(str(Path(__file__).parent.parent / "src"))

from config.settings import config
from src.models.ensemble_model import EnsemblePhishingDetector
from src.models.data_preprocessor import DataPreprocessor

# Set up logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)


def load_spamassassin_data():
    """Load SpamAssassin processed features"""
    spamassassin_file = config.PROCESSED_DATA_DIR / "spamassassin_features.csv"
    sample_file = config.PROCESSED_DATA_DIR / "extracted_features.csv"

    dataframes = []

    # Load SpamAssassin data if available
    if spamassassin_file.exists():
        df_spam = pd.read_csv(spamassassin_file)
        print(f"   Loaded SpamAssassin: {len(df_spam)} emails")
        dataframes.append(df_spam)

    # Load sample data if available
    if sample_file.exists():
        df_sample = pd.read_csv(sample_file)
        print(f"   Loaded sample data: {len(df_sample)} emails")
        dataframes.append(df_sample)

    if dataframes:
        # Combine all datasets
        combined_df = pd.concat(dataframes, ignore_index=True)

        # Remove duplicates based on email_id if present
        if 'email_id' in combined_df.columns:
            initial_count = len(combined_df)
            combined_df = combined_df.drop_duplicates(subset=['email_id'])
            removed_count = initial_count - len(combined_df)
            if removed_count > 0:
                print(f"   Removed {removed_count} duplicate emails")

        print(f"   Combined dataset: {len(combined_df)} emails")
        print(f"   Label distribution:")
        print(f"   {combined_df['label'].value_counts()}")

        return combined_df
    else:
        return None


def train_phishing_detector():
    """Train the phishing detection ensemble"""

    print("=== Phishing Detection Model Training ===\n")

    print("1. Loading data...")
    df = load_spamassassin_data()

    if df is None or len(df) < 10:
        print("❌ Insufficient data for training. Need at least 10 emails.")
        print("Make sure spamassassin_features.csv exists and has data.")
        return False

    # Check if we have labels
    if 'label' not in df.columns:
        print("❌ No labels found in data. Cannot train supervised model.")
        return False

    # Check class distribution
    label_counts = df['label'].value_counts()
    min_samples = label_counts.min()

    if min_samples < 5:
        print(f"⚠️  Warning: Minimum class has only {min_samples} samples.")
        print("This may affect training quality.")

    # Prepare data
    print("\n2. Preprocessing data...")
    preprocessor = DataPreprocessor()

    try:
        # Use smaller test size for smaller datasets
        test_size = 0.2 if len(df) >= 100 else 0.3

        # Remove non-feature columns before preprocessing
        feature_columns = [col for col in df.columns if col not in ['label', 'email_id']]
        X = df[feature_columns].copy()
        y = df['label'].copy()

        print(f"   Dataset: {len(X)} samples, {len(feature_columns)} features")
        print(f"   Using test size: {test_size}")

        X_train, X_test, y_train, y_test = preprocessor.prepare_data(
            df, target_column='label', test_size=test_size
        )

        print(f"   Training set: {len(X_train)} samples")
        print(f"   Test set: {len(X_test)} samples")

    except Exception as e:
        print(f"❌ Error preprocessing data: {e}")
        return False

    # Train ensemble
    print("\n3. Training ensemble models...")

    # Use lightweight models for faster training
    ensemble = EnsemblePhishingDetector(
        use_models=['random_forest', 'gradient_boosting', 'logistic_regression']
    )

    start_time = time.time()

    try:
        training_results = ensemble.train(X_train, y_train)
        training_time = time.time() - start_time

        print(f"   Training completed in {training_time:.2f} seconds")

        # Display individual model performance
        print("\n   Individual model training performance:")
        for model_name, metrics in training_results.items():
            print(f"   {model_name}:")
            print(f"     Accuracy: {metrics['accuracy']:.3f}")
            print(f"     Precision: {metrics['precision']:.3f}")
            print(f"     Recall: {metrics['recall']:.3f}")
            print(f"     F1-Score: {metrics['f1_score']:.3f}")

    except Exception as e:
        print(f"❌ Error training ensemble: {e}")
        return False

    # Evaluate on test set
    print("\n4. Evaluating on test set...")

    try:
        test_metrics = ensemble.evaluate(X_test, y_test)

        print("   Ensemble test performance:")
        print(f"   Accuracy: {test_metrics['accuracy']:.3f}")
        print(f"   Precision: {test_metrics['precision']:.3f}")
        print(f"   Recall: {test_metrics['recall']:.3f}")
        print(f"   F1-Score: {test_metrics['f1_score']:.3f}")

        # Model weights
        print(f"\n   Model weights:")
        for model_name, weight in ensemble.model_weights.items():
            print(f"   {model_name}: {weight:.3f}")

    except Exception as e:
        print(f"❌ Error evaluating ensemble: {e}")
        return False

    # Test prediction on sample emails
    print("\n5. Testing predictions on sample emails...")

    # Test with different types of emails
    sample_indices = [0, 1] if len(X_test) >= 2 else [0]

    for idx in sample_indices:
        sample_X = X_test.iloc[idx:idx + 1]
        sample_y = y_test.iloc[idx]

        prediction = ensemble.predict(sample_X)[0]
        probability = ensemble.predict_proba(sample_X)[0]

        print(f"   Sample {idx + 1}:")
        print(f"     True label: {sample_y}")
        print(f"     Predicted: {'phishing' if prediction == 1 else 'legitimate'}")
        print(f"     Confidence: {probability[prediction]:.3f}")

        # Show model contributions
        contributions = ensemble.get_model_contributions(sample_X)
        print(f"     Model contributions:")
        for model_name, contrib in contributions.items():
            print(f"       {model_name}: {contrib[0]:.3f}")

    # Save models (optional)
    models_dir = config.MODELS_DIR
    models_dir.mkdir(exist_ok=True)
    ensemble_path = models_dir / "ensemble_model.pkl"

    try:
        # Save ensemble metadata
        import joblib
        ensemble_data = {
            'ensemble': ensemble,
            'preprocessor': preprocessor,
            'feature_columns': X_train.columns.tolist(),
            'training_metrics': training_results,
            'test_metrics': test_metrics
        }

        joblib.dump(ensemble_data, ensemble_path)
        print(f"\n✓ Model saved to: {ensemble_path}")

    except Exception as e:
        print(f"⚠️  Warning: Could not save model: {e}")

    # Performance summary
    print("\n=== Training Summary ===")
    print(f"✓ Successfully trained ensemble with {len(ensemble.models)} models")
    print(f"✓ Test accuracy: {test_metrics['accuracy']:.1%}")
    print(f"✓ Training time: {training_time:.2f} seconds")
    print(f"✓ Dataset size: {len(df)} emails")
    print(f"✓ Ready for Sprint 3: Behavioral Profiling Component")

    return True


if __name__ == "__main__":
    success = train_phishing_detector()
    if not success:
        sys.exit(1)