# src/models/ensemble_model.py
import numpy as np
import pandas as pd
from typing import Dict, List, Tuple
import logging
from sklearn.model_selection import cross_val_score
from .base_model import BasePhishingModel
from .individual_models import (
    RandomForestModel, GradientBoostingModel, NeuralNetworkModel,
    SVMModel, LogisticRegressionModel
)


class EnsemblePhishingDetector:
    """Ensemble model combining multiple algorithms for phishing detection"""

    def __init__(self, use_models: List[str] = None):
        self.logger = logging.getLogger(__name__)

        # Available models
        self.available_models = {
            'random_forest': RandomForestModel,
            'gradient_boosting': GradientBoostingModel,
            'neural_network': NeuralNetworkModel,
            'svm': SVMModel,
            'logistic_regression': LogisticRegressionModel
        }

        # Default to lightweight models for better performance
        if use_models is None:
            use_models = ['random_forest', 'gradient_boosting', 'logistic_regression']

        self.models = {}
        self.model_weights = {}
        self.is_trained = False

        # Initialize selected models
        for model_name in use_models:
            if model_name in self.available_models:
                self.models[model_name] = self.available_models[model_name]()
            else:
                self.logger.warning(f"Unknown model: {model_name}")

    def train(self, X: pd.DataFrame, y: pd.Series) -> Dict[str, Dict[str, float]]:
        """Train all models in the ensemble"""
        results = {}

        # Encode labels: 'phishing' -> 1, 'legitimate' -> 0
        y_encoded = self._encode_labels(y)

        self.logger.info(f"Training ensemble with {len(self.models)} models...")

        for model_name, model in self.models.items():
            self.logger.info(f"Training {model_name}...")

            try:
                # Train individual model
                metrics = model.train(X, y_encoded)
                results[model_name] = metrics

                # Calculate model weight based on cross-validation score
                cv_scores = cross_val_score(model.model, X, y_encoded, cv=3, scoring='f1')
                self.model_weights[model_name] = np.mean(cv_scores)

                self.logger.info(f"{model_name} - CV F1: {self.model_weights[model_name]:.3f}")

            except Exception as e:
                self.logger.error(f"Error training {model_name}: {e}")
                # Remove failed model
                del self.models[model_name]

        # Normalize weights
        total_weight = sum(self.model_weights.values())
        if total_weight > 0:
            self.model_weights = {k: v / total_weight for k, v in self.model_weights.items()}

        self.is_trained = True
        self.logger.info("Ensemble training completed")

        return results

    def predict(self, X: pd.DataFrame) -> np.ndarray:
        """Make ensemble predictions"""
        if not self.is_trained:
            raise ValueError("Ensemble must be trained before making predictions")

        # Get predictions from all models
        predictions = {}
        for model_name, model in self.models.items():
            predictions[model_name] = model.predict_proba(X)[:, 1]  # Probability of phishing

        # Weighted voting
        ensemble_proba = np.zeros(len(X))
        for model_name, proba in predictions.items():
            weight = self.model_weights.get(model_name, 1.0 / len(self.models))
            ensemble_proba += weight * proba

        # Convert probabilities to binary predictions (threshold = 0.5)
        return (ensemble_proba > 0.5).astype(int)

    def predict_proba(self, X: pd.DataFrame) -> np.ndarray:
        """Get ensemble prediction probabilities"""
        if not self.is_trained:
            raise ValueError("Ensemble must be trained before making predictions")

        # Get predictions from all models
        predictions = {}
        for model_name, model in self.models.items():
            predictions[model_name] = model.predict_proba(X)[:, 1]  # Probability of phishing

        # Weighted voting for probabilities
        ensemble_proba = np.zeros(len(X))
        for model_name, proba in predictions.items():
            weight = self.model_weights.get(model_name, 1.0 / len(self.models))
            ensemble_proba += weight * proba

        # Return as [prob_legitimate, prob_phishing] format
        result = np.column_stack([1 - ensemble_proba, ensemble_proba])
        return result

    def evaluate(self, X: pd.DataFrame, y: pd.Series) -> Dict[str, float]:
        """Evaluate ensemble performance"""
        y_encoded = self._encode_labels(y)
        predictions = self.predict(X)

        return self._calculate_metrics(y_encoded, predictions)

    def get_model_contributions(self, X: pd.DataFrame) -> Dict[str, np.ndarray]:
        """Get individual model contributions to predictions"""
        contributions = {}

        for model_name, model in self.models.items():
            proba = model.predict_proba(X)[:, 1]  # Probability of phishing
            weight = self.model_weights.get(model_name, 1.0 / len(self.models))
            contributions[model_name] = proba * weight

        return contributions

    def _encode_labels(self, y: pd.Series) -> pd.Series:
        """Encode string labels to binary"""
        if y.dtype == 'object':
            return y.map({'legitimate': 0, 'phishing': 1})
        return y

    def _calculate_metrics(self, y_true: pd.Series, y_pred: np.ndarray) -> Dict[str, float]:
        """Calculate performance metrics"""
        from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score

        return {
            'accuracy': accuracy_score(y_true, y_pred),
            'precision': precision_score(y_true, y_pred, zero_division=0),
            'recall': recall_score(y_true, y_pred, zero_division=0),
            'f1_score': f1_score(y_true, y_pred, zero_division=0)
        }