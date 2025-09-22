# scripts/download_spamassassin.py
import requests
import tarfile
import bz2
import shutil
from pathlib import Path
import sys
import os

# Add src to path
sys.path.append(str(Path(__file__).parent.parent / "src"))
from config.settings import config


class SpamAssassinDownloader:
    """Download and extract SpamAssassin Public Corpus"""

    def __init__(self):
        self.base_url = "https://spamassassin.apache.org/old/publiccorpus/"
        self.download_dir = config.RAW_DATA_DIR / "spamassassin"
        self.extracted_dir = self.download_dir / "extracted"

        # Create directories
        self.download_dir.mkdir(parents=True, exist_ok=True)
        self.extracted_dir.mkdir(parents=True, exist_ok=True)

        # Dataset files to download
        self.datasets = {
            "20021010_easy_ham.tar.bz2": "legitimate",  # Easy legitimate emails
            "20021010_hard_ham.tar.bz2": "legitimate",  # Hard legitimate emails
            "20021010_spam.tar.bz2": "phishing",  # Spam emails (treat as phishing)
            "20030228_easy_ham.tar.bz2": "legitimate",
            "20030228_spam.tar.bz2": "phishing"
        }

    def download_file(self, filename: str) -> bool:
        """Download a single file"""
        url = self.base_url + filename
        local_path = self.download_dir / filename

        if local_path.exists():
            print(f"✓ {filename} already exists")
            return True

        try:
            print(f"Downloading {filename}...")
            response = requests.get(url, stream=True)
            response.raise_for_status()

            total_size = int(response.headers.get('content-length', 0))
            downloaded = 0

            with open(local_path, 'wb') as f:
                for chunk in response.iter_content(chunk_size=8192):
                    if chunk:
                        f.write(chunk)
                        downloaded += len(chunk)

                        # Show progress
                        if total_size > 0:
                            progress = (downloaded / total_size) * 100
                            print(f"\r  Progress: {progress:.1f}%", end="", flush=True)

            print(f"\n✓ Downloaded {filename}")
            return True

        except Exception as e:
            print(f"\n❌ Error downloading {filename}: {e}")
            return False

    def extract_file(self, filename: str, label: str) -> bool:
        """Extract a tar.bz2 file"""
        file_path = self.download_dir / filename

        if not file_path.exists():
            print(f"❌ File not found: {filename}")
            return False

        try:
            print(f"Extracting {filename}...")

            # Create label-specific directory
            extract_path = self.extracted_dir / label / filename.replace('.tar.bz2', '')
            extract_path.mkdir(parents=True, exist_ok=True)

            # Extract tar.bz2 file
            with tarfile.open(file_path, 'r:bz2') as tar:
                tar.extractall(path=extract_path)

            print(f"✓ Extracted {filename} to {extract_path}")
            return True

        except Exception as e:
            print(f"❌ Error extracting {filename}: {e}")
            return False

    def download_all(self) -> bool:
        """Download all SpamAssassin datasets"""
        print("=== SpamAssassin Dataset Download ===\n")

        success_count = 0
        total_count = len(self.datasets)

        for filename, label in self.datasets.items():
            print(f"\n{success_count + 1}/{total_count}: Processing {filename}")

            # Download
            if self.download_file(filename):
                # Extract
                if self.extract_file(filename, label):
                    success_count += 1
                else:
                    print(f"⚠️  Extraction failed for {filename}")
            else:
                print(f"⚠️  Download failed for {filename}")

        print(f"\n=== Download Summary ===")
        print(f"Successfully processed: {success_count}/{total_count} datasets")

        if success_count > 0:
            print(f"✓ Datasets available in: {self.extracted_dir}")
            return True
        else:
            print("❌ No datasets successfully downloaded")
            return False


def main():
    """Main download function"""
    downloader = SpamAssassinDownloader()
    success = downloader.download_all()

    if success:
        print("\n🎉 SpamAssassin datasets ready for processing!")
        print("Next step: Run the email processor to convert to features")
    else:
        print("\n❌ Download failed. Check your internet connection.")


if __name__ == "__main__":
    main()