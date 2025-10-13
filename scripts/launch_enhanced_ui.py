#!/usr/bin/env python3
"""
Launch script for Enhanced Phishing Detection UI
"""

import os
import sys
import subprocess
from pathlib import Path


def setup_environment():
    """Setup the required environment and directories"""

    # Get project root directory
    project_root = Path(__file__).parent.parent

    # Create required directories
    directories = [
        "data/behavioral_profiles",
        "data/email_samples",
        "logs",
        "src/data",  # Additional data directory in src
    ]

    for directory in directories:
        dir_path = project_root / directory
        dir_path.mkdir(parents=True, exist_ok=True)
        print(f"✅ Created directory: {dir_path}")

    # Check if Streamlit is installed
    try:
        import streamlit
        print("✅ Streamlit is installed")
    except ImportError:
        print("❌ Streamlit not found. Installing...")
        subprocess.run([sys.executable, "-m", "pip", "install", "streamlit", "plotly"])
        print("✅ Streamlit and Plotly installed")

    # Check other required packages
    required_packages = ['pandas', 'numpy', 'plotly', 'matplotlib', 'seaborn']
    for package in required_packages:
        try:
            __import__(package)
            print(f"✅ {package} is available")
        except ImportError:
            print(f"❌ {package} not found. Installing...")
            subprocess.run([sys.executable, "-m", "pip", "install", package])


def main():
    """Main launcher function"""

    print("🚀 Starting Enhanced Phishing Detection UI...")
    print("=" * 50)

    # Setup environment
    setup_environment()

    # Get the path to the UI file (updated path)
    project_root = Path(__file__).parent.parent
    ui_file = project_root / "src" / "UI" / "enhanced_phishing_ui.py"

    if not ui_file.exists():
        print(f"❌ UI file not found: {ui_file}")
        print("Please make sure enhanced_phishing_ui.py exists in src/UI/ directory")

        # Check for other possible locations
        possible_locations = [
            project_root / "src" / "ui" / "enhanced_phishing_ui.py",
            project_root / "UI" / "enhanced_phishing_ui.py",
            project_root / "ui" / "enhanced_phishing_ui.py"
        ]

        print("\nChecking other possible locations:")
        for loc in possible_locations:
            if loc.exists():
                print(f"✅ Found UI file at: {loc}")
                ui_file = loc
                break
            else:
                print(f"❌ Not found: {loc}")

        if not ui_file.exists():
            print("\nPlease create the enhanced_phishing_ui.py file with the provided code.")
            return

    print(f"📁 Project root: {project_root}")
    print(f"🎯 UI file: {ui_file}")
    print("=" * 50)

    # Change to project directory
    os.chdir(project_root)

    # Add src directory to Python path so imports work
    src_path = str(project_root / "src")
    if src_path not in sys.path:
        sys.path.insert(0, src_path)

    # Launch Streamlit
    try:
        print("🌐 Launching Streamlit application...")
        print("📍 URL: http://localhost:8501")
        print("⏹️  Press Ctrl+C to stop the server")
        print("=" * 50)

        # Set environment variable for data directory
        os.environ['PHISHING_DATA_DIR'] = str(project_root / "data")

        subprocess.run([
            "streamlit", "run", str(ui_file),
            "--server.port", "8501",
            "--server.address", "localhost",
            "--browser.gatherUsageStats", "false"
        ])

    except KeyboardInterrupt:
        print("\n🛑 Server stopped by user")
    except Exception as e:
        print(f"❌ Error launching Streamlit: {e}")
        print(f"Try running manually: streamlit run {ui_file}")


if __name__ == "__main__":
    main()