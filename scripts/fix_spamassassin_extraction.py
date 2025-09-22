# scripts/fix_spamassassin_extraction.py
import tarfile
import sys
from pathlib import Path
import os
import shutil

# Add src to path
sys.path.append(str(Path(__file__).parent.parent / "src"))
from config.settings import config


def fix_extraction():
    """Fix SpamAssassin extraction to proper structure"""
    print("=== Fixing SpamAssassin Extraction ===\n")

    download_dir = config.RAW_DATA_DIR / "spamassassin"
    extracted_dir = download_dir / "extracted"

    # Clean and recreate extracted directory
    if extracted_dir.exists():
        shutil.rmtree(extracted_dir)
    extracted_dir.mkdir(parents=True, exist_ok=True)

    # Files and their labels
    files_to_extract = {
        "20021010_easy_ham.tar.bz2": "legitimate",
        "20021010_hard_ham.tar.bz2": "legitimate",
        "20021010_spam.tar.bz2": "phishing",
        "20030228_easy_ham.tar.bz2": "legitimate",
        "20030228_spam.tar.bz2": "phishing"
    }

    total_emails = 0

    for filename, label in files_to_extract.items():
        file_path = download_dir / filename

        if not file_path.exists():
            print(f"⚠️  {filename} not found, skipping...")
            continue

        print(f"Extracting {filename}...")

        try:
            # Create destination directory
            dest_dir = extracted_dir / label / filename.replace('.tar.bz2', '')
            dest_dir.mkdir(parents=True, exist_ok=True)

            # Extract the tar.bz2 file
            with tarfile.open(file_path, 'r:bz2') as tar:
                # Extract to a temporary location first
                temp_extract = extracted_dir / "temp"
                temp_extract.mkdir(exist_ok=True)

                tar.extractall(path=temp_extract)

                # Find the actual email files and move them
                email_count = 0
                for root, dirs, files in os.walk(temp_extract):
                    for file in files:
                        source_file = Path(root) / file

                        # SpamAssassin emails are usually just numbered files or specific patterns
                        if (file.isdigit() or
                                (file.startswith('0') and file[1:].isdigit()) or
                                ('.' not in file and file != 'cmds' and len(file) < 10)):
                            # Copy to destination
                            dest_file = dest_dir / f"email_{email_count:04d}"
                            shutil.copy2(source_file, dest_file)
                            email_count += 1

                # Clean up temp directory
                shutil.rmtree(temp_extract)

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
                    email_files.extend(list(subdir.glob("email_*")))
            print(f"  {label}: {len(email_files)} emails")
        else:
            print(f"  {label}: 0 emails")

    return total_emails > 0


if __name__ == "__main__":
    success = fix_extraction()
    if success:
        print("\n✓ Extraction fixed! You can now run process_spamassassin.py")
    else:
        print("\n❌ Extraction still failed. Check downloaded files.")