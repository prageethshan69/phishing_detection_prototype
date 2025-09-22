# scripts/debug_spamassassin.py
import sys
from pathlib import Path
import os

# Add src to path
sys.path.append(str(Path(__file__).parent.parent / "src"))
from config.settings import config


def check_downloads():
    """Check what was actually downloaded and extracted"""
    print("=== SpamAssassin Download Debug ===\n")

    download_dir = config.RAW_DATA_DIR / "spamassassin"
    extracted_dir = download_dir / "extracted"

    print(f"Download directory: {download_dir}")
    print(f"Extracted directory: {extracted_dir}")

    # Check downloaded files
    print("\n1. Downloaded files:")
    if download_dir.exists():
        for file in download_dir.iterdir():
            if file.is_file():
                size_mb = file.stat().st_size / (1024 * 1024)
                print(f"   {file.name} ({size_mb:.1f} MB)")
    else:
        print("   Download directory doesn't exist!")
        return

    # Check extracted structure
    print("\n2. Extracted structure:")
    if extracted_dir.exists():
        for root, dirs, files in os.walk(extracted_dir):
            level = root.replace(str(extracted_dir), '').count(os.sep)
            indent = ' ' * 2 * level
            print(f"{indent}{os.path.basename(root)}/")
            subindent = ' ' * 2 * (level + 1)
            for file in files[:5]:  # Show first 5 files
                print(f"{subindent}{file}")
            if len(files) > 5:
                print(f"{subindent}... and {len(files) - 5} more files")
    else:
        print("   Extracted directory doesn't exist!")


if __name__ == "__main__":
    check_downloads()