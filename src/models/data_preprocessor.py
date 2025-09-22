# src/models/data_preprocessor.py
import pandas as pd
import numpy as np
from sklearn.preprocessing import StandardScaler, LabelEncoder
from sklearn.model_selection import train_test_split
from sklearn.impute import SimpleImputer
from typing import Tuple, Dict, List
import logging


class DataPreprocessor:
    """Preprocess data for machine learning models"""

    def __init__(self):
        self.scaler = StandardScaler()
        self.imputer = SimpleImputer(strategy='median')
        self.feature_columns = None
        self.is_fitted = False
        self.logger = logging.getLogger(__name__)

    def prepare_data(self, df: pd.DataFrame, target_column: str = 'label',
                     test_size: float = 0.2, random_state: int = 42) -> Tuple[
        pd.DataFrame, pd.DataFrame, pd.Series, pd.Series]:
        """Prepare data for training and testing"""

        # Separate features and target
        if target_column not in df.columns:
            raise ValueError(f"Target column '{target_column}' not found in DataFrame")

        # Remove non-feature columns
        feature_columns = [col for col in df.columns if col not in [target_column, 'email_id']]
        X = df[feature_columns].copy()
        y = df[target_column].copy()

        self.logger.info(f"Preparing data: {len(X)} samples, {len(feature_columns)} features")

        # Handle missing values
        X = self._handle_missing_values(X)

        # Handle infinite values
        X = self._handle_infinite_values(X)

        # Split data
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=test_size, random_state=random_state, stratify=y
        )

        # Fit preprocessors on training data only
        X_train_scaled = self._fit_transform(X_train)
        X_test_scaled = self._transform(X_test)

        self.logger.info(f"Data split: {len(X_train)} train, {len(X_test)} test")

        return X_train_scaled, X_test_scaled, y_train, y_test

    def _handle_missing_values(self, X: pd.DataFrame) -> pd.DataFrame:
        """Handle missing values in features"""
        # Check for missing values
        missing_counts = X.isnull().sum()
        if missing_counts.sum() > 0:
            self.logger.info(f"Found {missing_counts.sum()} missing values, imputing...")

            # Fit imputer if not already fitted
            if not hasattr(self.imputer, 'statistics_'):
                X_imputed = pd.DataFrame(
                    self.imputer.fit_transform(X),
                    columns=X.columns,
                    index=X.index
                )
            else:
                X_imputed = pd.DataFrame(
                    self.imputer.transform(X),
                    columns=X.columns,
                    index=X.index
                )
            return X_imputed

        return X

    def _handle_infinite_values(self, X: pd.DataFrame) -> pd.DataFrame:
        """Handle infinite values in features"""
        X_clean = X.copy()

        # Replace infinite values with NaN first
        X_clean = X_clean.replace([np.inf, -np.inf], np.nan)

        # For each column, replace NaN with median of finite values
        for column in X_clean.columns:
            if X_clean[column].isnull().any():
                # Calculate median only from finite values
                finite_values = X_clean[column][np.isfinite(X_clean[column])]
                if len(finite_values) > 0:
                    median_value = finite_values.median()
                else:
                    median_value = 0.0  # Fallback if no finite values

                X_clean[column].fillna(median_value, inplace=True)

        # Double-check: ensure no infinite or NaN values remain
        X_clean = X_clean.replace([np.inf, -np.inf], 0.0)
        X_clean = X_clean.fillna(0.0)

        return X_clean

    def _fit_transform(self, X: pd.DataFrame) -> pd.DataFrame:
        """Fit preprocessors and transform data"""
        self.feature_columns = X.columns.tolist()

        # Handle any remaining infinite/NaN values before scaling
        X_clean = self._handle_infinite_values(X)

        # Scale features
        X_scaled = pd.DataFrame(
            self.scaler.fit_transform(X_clean),
            columns=X_clean.columns,
            index=X_clean.index
        )

        self.is_fitted = True
        return X_scaled

    def _transform(self, X: pd.DataFrame) -> pd.DataFrame:
        """Transform data using fitted preprocessors"""
        if not self.is_fitted:
            raise ValueError("Preprocessor must be fitted before transforming data")

        # Ensure columns match training data
        if self.feature_columns:
            X = X[self.feature_columns]

        # Scale features
        X_scaled = pd.DataFrame(
            self.scaler.transform(X),
            columns=X.columns,
            index=X.index
        )

        return X_scaled

    def get_feature_importance_analysis(self, X: pd.DataFrame) -> Dict[str, float]:
        """Analyze feature characteristics"""
        analysis = {}

        for column in X.columns:
            analysis[f"{column}_mean"] = X[column].mean()
            analysis[f"{column}_std"] = X[column].std()
            analysis[f"{column}_missing_ratio"] = X[column].isnull().mean()

        return analysis