# scripts/launch_ui_demo.py
import subprocess
import sys
from pathlib import Path
import webbrowser
import time


def launch_demo():
    """Launch the UI demonstration"""
    print("🚀 Launching Phishing Detection Prototype Demo")
    print("=" * 50)

    # Check if streamlit is installed
    try:
        import streamlit
        print("✓ Streamlit found")
    except ImportError:
        print("Installing Streamlit...")
        subprocess.check_call([sys.executable, "-m", "pip", "install", "streamlit"])
        print("✓ Streamlit installed")

    # Path to the dashboard
    dashboard_path = Path(__file__).parent.parent / "src" / "ui" / "main_dashboard.py"

    if not dashboard_path.exists():
        print(f"❌ Dashboard file not found: {dashboard_path}")
        return

    print(f"📂 Dashboard location: {dashboard_path}")
    print("🌐 Starting web server...")
    print("\n" + "=" * 50)
    print("DEMO INSTRUCTIONS:")
    print("=" * 50)
    print("1. Use the 'Email Analysis' tab to test detection")
    print("2. Try different email examples to see behavioral profiling")
    print("3. Check 'User Profiles' to see learning in action")
    print("4. View 'System Performance' for metrics")
    print("5. Explore 'Research Demo' for academic contributions")
    print("=" * 50)

    # Launch streamlit
    try:
        subprocess.run([
            sys.executable, "-m", "streamlit", "run",
            str(dashboard_path),
            "--server.port", "8501",
            "--server.headless", "false"
        ])
    except KeyboardInterrupt:
        print("\n👋 Demo stopped by user")
    except Exception as e:
        print(f"❌ Error launching demo: {e}")


if __name__ == "__main__":
    launch_demo()