# src/models/base_model.py
from abc import ABC, abstractmethod
import pickle
from pathlib import Path
import numpy as np
import pandas as pd
from typing import Dict, List, Tuple, Any
import logging
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix
import joblib


class BasePhishingModel(ABC):
    """Abstract base class for phishing detection models"""

    def __init__(self, model_name: str):
        self.model_name = model_name
        self.model = None
        self.is_trained = False
        self.feature_columns = None
        self.logger = logging.getLogger(__name__)

    @abstractmethod
    def _create_model(self):
        """Create the specific model instance"""
        pass

    def train(self, X: pd.DataFrame, y: pd.Series) -> Dict[str, float]:
        """Train the model and return performance metrics"""
        self.feature_columns = X.columns.tolist()
        self.model = self._create_model()

        try:
            self.model.fit(X, y)
            self.is_trained = True

            # Calculate training metrics
            train_pred = self.model.predict(X)
            metrics = self._calculate_metrics(y, train_pred)

            self.logger.info(f"{self.model_name} training completed. Accuracy: {metrics['accuracy']:.3f}")
            return metrics

        except Exception as e:
            self.logger.error(f"Error training {self.model_name}: {e}")
            raise

    def predict(self, X: pd.DataFrame) -> np.ndarray:
        """Make predictions on new data"""
        if not self.is_trained:
            raise ValueError(f"Model {self.model_name} must be trained before making predictions")

        # Ensure feature columns match training data
        if self.feature_columns:
            X = X[self.feature_columns]

        return self.model.predict(X)

    def predict_proba(self, X: pd.DataFrame) -> np.ndarray:
        """Get prediction probabilities"""
        if not self.is_trained:
            raise ValueError(f"Model {self.model_name} must be trained before making predictions")

        if self.feature_columns:
            X = X[self.feature_columns]

        if hasattr(self.model, 'predict_proba'):
            return self.model.predict_proba(X)
        else:
            # For models without predict_proba, return binary predictions as probabilities
            predictions = self.model.predict(X)
            proba = np.zeros((len(predictions), 2))
            proba[predictions == 0, 0] = 1.0  # Legitimate
            proba[predictions == 1, 1] = 1.0  # Phishing
            return proba

    def evaluate(self, X: pd.DataFrame, y: pd.Series) -> Dict[str, float]:
        """Evaluate model performance"""
        predictions = self.predict(X)
        return self._calculate_metrics(y, predictions)

    def _calculate_metrics(self, y_true: pd.Series, y_pred: np.ndarray) -> Dict[str, float]:
        """Calculate performance metrics"""
        return {
            'accuracy': accuracy_score(y_true, y_pred),
            'precision': precision_score(y_true, y_pred, average='weighted', zero_division=0),
            'recall': recall_score(y_true, y_pred, average='weighted', zero_division=0),
            'f1_score': f1_score(y_true, y_pred, average='weighted', zero_division=0)
        }

    def save_model(self, path: Path):
        """Save trained model to file"""
        if not self.is_trained:
            raise ValueError("Cannot save untrained model")

        model_data = {
            'model': self.model,
            'model_name': self.model_name,
            'feature_columns': self.feature_columns,
            'is_trained': self.is_trained
        }

        joblib.dump(model_data, path)
        self.logger.info(f"Model saved to {path}")

    def load_model(self, path: Path):
        """Load trained model from file"""
        model_data = joblib.load(path)

        self.model = model_data['model']
        self.model_name = model_data['model_name']
        self.feature_columns = model_data['feature_columns']
        self.is_trained = model_data['is_trained']

        self.logger.info(f"Model loaded from {path}")