# scripts/inspect_spamassassin_files.py
import tarfile
import sys
from pathlib import Path
import os

# Add src to path
sys.path.append(str(Path(__file__).parent.parent / "src"))
from config.settings import config


def inspect_tar_contents():
    """Inspect the actual contents of SpamAssassin tar files"""
    print("=== Detailed SpamAssassin File Inspection ===\n")

    download_dir = config.RAW_DATA_DIR / "spamassassin"

    tar_files = [
        "20021010_easy_ham.tar.bz2",
        "20021010_hard_ham.tar.bz2",
        "20021010_spam.tar.bz2"
    ]

    for tar_filename in tar_files:
        tar_path = download_dir / tar_filename

        if not tar_path.exists():
            print(f"File not found: {tar_filename}")
            continue

        print(f"\n--- Inspecting {tar_filename} ---")

        try:
            with tarfile.open(tar_path, 'r:bz2') as tar:
                members = tar.getmembers()
                print(f"Total files in archive: {len(members)}")

                # Show first 10 files with details
                print("First 10 files:")
                for i, member in enumerate(members[:10]):
                    print(f"  {member.name} (size: {member.size} bytes, type: {'file' if member.isfile() else 'dir'})")

                # Look for email-like files
                email_files = []
                for member in members:
                    if member.isfile() and member.size > 100:  # Files with some content
                        name = os.path.basename(member.name)
                        # Check various patterns that might be email files
                        if (name.isdigit() or
                                name.startswith('msg') or
                                '.' not in name or
                                name.endswith('.txt')):
                            email_files.append(member)

                print(f"Potential email files found: {len(email_files)}")

                if email_files:
                    print("Sample email files:")
                    for i, member in enumerate(email_files[:5]):
                        print(f"  {member.name} ({member.size} bytes)")

                    # Extract and show content of first email file
                    if email_files:
                        first_email = email_files[0]
                        print(f"\n--- Sample content from {first_email.name} ---")
                        try:
                            f = tar.extractfile(first_email)
                            if f:
                                content = f.read(500).decode('utf-8', errors='ignore')  # First 500 chars
                                print(content)
                                print("...")
                        except Exception as e:
                            print(f"Error reading file: {e}")

        except Exception as e:
            print(f"Error inspecting {tar_filename}: {e}")


if __name__ == "__main__":
    inspect_tar_contents()