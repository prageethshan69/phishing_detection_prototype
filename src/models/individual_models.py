# src/models/individual_models.py
from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier
from sklearn.neural_network import MLPClassifier
from sklearn.svm import SVC
from sklearn.linear_model import LogisticRegression
from .base_model import BasePhishingModel


class RandomForestModel(BasePhishingModel):
    """Random Forest model for phishing detection"""

    def __init__(self, n_estimators=100, max_depth=10, random_state=42):
        super().__init__("RandomForest")
        self.n_estimators = n_estimators
        self.max_depth = max_depth
        self.random_state = random_state

    def _create_model(self):
        return RandomForestClassifier(
            n_estimators=self.n_estimators,
            max_depth=self.max_depth,
            random_state=self.random_state,
            n_jobs=-1  # Use all available cores
        )


class GradientBoostingModel(BasePhishingModel):
    """Gradient Boosting model for phishing detection"""

    def __init__(self, n_estimators=100, learning_rate=0.1, max_depth=6, random_state=42):
        super().__init__("GradientBoosting")
        self.n_estimators = n_estimators
        self.learning_rate = learning_rate
        self.max_depth = max_depth
        self.random_state = random_state

    def _create_model(self):
        return GradientBoostingClassifier(
            n_estimators=self.n_estimators,
            learning_rate=self.learning_rate,
            max_depth=self.max_depth,
            random_state=self.random_state
        )


class NeuralNetworkModel(BasePhishingModel):
    """Neural Network model for phishing detection"""

    def __init__(self, hidden_layer_sizes=(100, 50), max_iter=500, random_state=42):
        super().__init__("NeuralNetwork")
        self.hidden_layer_sizes = hidden_layer_sizes
        self.max_iter = max_iter
        self.random_state = random_state

    def _create_model(self):
        return MLPClassifier(
            hidden_layer_sizes=self.hidden_layer_sizes,
            max_iter=self.max_iter,
            random_state=self.random_state,
            early_stopping=True,
            validation_fraction=0.1
        )


class SVMModel(BasePhishingModel):
    """Support Vector Machine model for phishing detection"""

    def __init__(self, kernel='rbf', C=1.0, probability=True, random_state=42):
        super().__init__("SVM")
        self.kernel = kernel
        self.C = C
        self.probability = probability
        self.random_state = random_state

    def _create_model(self):
        return SVC(
            kernel=self.kernel,
            C=self.C,
            probability=self.probability,
            random_state=self.random_state
        )


class LogisticRegressionModel(BasePhishingModel):
    """Logistic Regression model for phishing detection"""

    def __init__(self, C=1.0, max_iter=1000, random_state=42):
        super().__init__("LogisticRegression")
        self.C = C
        self.max_iter = max_iter
        self.random_state = random_state

    def _create_model(self):
        return LogisticRegression(
            C=self.C,
            max_iter=self.max_iter,
            random_state=self.random_state
        )