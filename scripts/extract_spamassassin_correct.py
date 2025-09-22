# scripts/extract_spamassassin_correct.py
import tarfile
import sys
from pathlib import Path
import os
import shutil

# Add src to path
sys.path.append(str(Path(__file__).parent.parent / "src"))
from config.settings import config


def extract_spamassassin_correctly():
    """Extract SpamAssassin files with correct pattern matching"""
    print("=== Corrected SpamAssassin Extraction ===\n")

    download_dir = config.RAW_DATA_DIR / "spamassassin"
    extracted_dir = download_dir / "extracted"

    # Clean and recreate extracted directory
    if extracted_dir.exists():
        shutil.rmtree(extracted_dir)
    extracted_dir.mkdir(parents=True, exist_ok=True)

    # Files and their labels based on your inspection
    files_to_extract = {
        "20021010_easy_ham.tar.bz2": ("legitimate", "easy_ham"),
        "20021010_hard_ham.tar.bz2": ("legitimate", "hard_ham"),
        "20021010_spam.tar.bz2": ("phishing", "spam"),
        "20030228_easy_ham.tar.bz2": ("legitimate", "easy_ham"),
        "20030228_spam.tar.bz2": ("phishing", "spam")
    }

    total_emails = 0

    for filename, (label, expected_dir) in files_to_extract.items():
        file_path = download_dir / filename

        if not file_path.exists():
            print(f"⚠️  {filename} not found, skipping...")
            continue

        print(f"Extracting {filename}...")

        try:
            # Create destination directory
            dest_dir = extracted_dir / label / filename.replace('.tar.bz2', '')
            dest_dir.mkdir(parents=True, exist_ok=True)

            # Extract and process emails
            with tarfile.open(file_path, 'r:bz2') as tar:
                members = tar.getmembers()
                email_count = 0

                for member in members:
                    # Check if it's a file in the expected directory with reasonable size
                    if (member.isfile() and
                            member.size > 500 and  # At least 500 bytes (reasonable email size)
                            expected_dir in member.name):

                        # Extract the file content
                        f = tar.extractfile(member)
                        if f:
                            content = f.read()

                            # Save with a clean filename
                            clean_filename = f"email_{email_count:04d}.txt"
                            dest_file = dest_dir / clean_filename

                            with open(dest_file, 'wb') as output_file:
                                output_file.write(content)

                            email_count += 1

                total_emails += email_count
                print(f"  ✓ Extracted {email_count} {label} emails")

        except Exception as e:
            print(f"  ❌ Error extracting {filename}: {e}")
            continue

    print(f"\n=== Extraction Complete ===")
    print(f"Total emails extracted: {total_emails}")

    # Verify extraction
    print("\nVerifying extraction:")
    for label in ["legitimate", "phishing"]:
        label_dir = extracted_dir / label
        if label_dir.exists():
            email_files = []
            for subdir in label_dir.iterdir():
                if subdir.is_dir():
                    email_files.extend(list(subdir.glob("email_*.txt")))
            print(f"  {label}: {len(email_files)} emails")
        else:
            print(f"  {label}: 0 emails")

    return total_emails > 0


if __name__ == "__main__":
    success = extract_spamassassin_correctly()
    if success:
        print("\n✓ Extraction successful! You can now run process_spamassassin_fixed.py")
    else:
        print("\n❌ Extraction failed. Check the error messages above.")