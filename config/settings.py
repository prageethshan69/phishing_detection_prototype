# config/settings.py
import os
from pathlib import Path


class Config:
    """Main configuration class"""

    # Base paths
    BASE_DIR = Path(__file__).parent.parent
    DATA_DIR = BASE_DIR / "data"
    RAW_DATA_DIR = DATA_DIR / "raw"
    PROCESSED_DATA_DIR = DATA_DIR / "processed"
    MODELS_DIR = DATA_DIR / "models"
    LOGS_DIR = BASE_DIR / "logs"

    # Create directories if they don't exist
    for directory in [DATA_DIR, RAW_DATA_DIR, PROCESSED_DATA_DIR, MODELS_DIR, LOGS_DIR]:
        directory.mkdir(parents=True, exist_ok=True)

    # Email processing settings
    MAX_EMAIL_SIZE = 10 * 1024 * 1024  # 10MB
    SUPPORTED_FORMATS = ['.eml', '.msg', '.txt']

    # Feature extraction settings
    MAX_URLS_PER_EMAIL = 50
    MAX_TEXT_LENGTH = 100000

    # Model settings
    RANDOM_STATE = 42
    TEST_SIZE = 0.2
    VALIDATION_SIZE = 0.1

    # Performance settings
    BATCH_SIZE = 100
    MAX_WORKERS = 4

    # Logging configuration
    LOG_LEVEL = "INFO"
    LOG_FORMAT = "%(asctime)s - %(name)s - %(levelname)s - %(message)s"


class DevelopmentConfig(Config):
    """Development configuration"""
    DEBUG = True
    LOG_LEVEL = "DEBUG"


class ProductionConfig(Config):
    """Production configuration"""
    DEBUG = False
    LOG_LEVEL = "WARNING"


# Default configuration
config = DevelopmentConfig()