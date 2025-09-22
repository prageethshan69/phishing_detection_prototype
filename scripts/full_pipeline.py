# scripts/full_pipeline.py
import subprocess
import sys
from pathlib import Path


def run_script(script_path: str, description: str) -> bool:
    """Run a Python script and return success status"""
    print(f"\n{'=' * 50}")
    print(f"Running: {description}")
    print(f"{'=' * 50}")

    try:
        result = subprocess.run([sys.executable, script_path], check=True)
        print(f"✓ {description} completed successfully")
        return True
    except subprocess.CalledProcessError as e:
        print(f"❌ {description} failed with exit code {e.returncode}")
        return False


def main():
    """Run complete pipeline from download to training"""
    base_path = Path(__file__).parent

    steps = [
        (str(base_path / "download_spamassassin.py"), "Download SpamAssassin Dataset"),
        (str(base_path / "process_spamassassin.py"), "Process Emails to Features"),
        (str(base_path / "train_models.py"), "Train AI Models")
    ]

    print("🚀 Starting Complete Phishing Detection Pipeline")

    for script_path, description in steps:
        if not run_script(script_path, description):
            print(f"\n❌ Pipeline failed at: {description}")
            return False

    print(f"\n🎉 Complete pipeline executed successfully!")
    print("Your phishing detection model is ready!")

    return True


if __name__ == "__main__":
    main()