import os
import sys
import subprocess


def print_header():
    """Print application header"""
    print("\n" + "╔" + "═" * 55 + "╗")
    print("║" + " " * 55 + "║")
    print("║   Gmail Phishing Detection System" + " " * 20 + "║")
    print("║   Automated Email Analysis & Protection" + " " * 14 + "║")
    print("║" + " " * 55 + "║")
    print("╚" + "═" * 55 + "╝")
    print()


def check_package(package_name, import_name=None):
    """Check if a package is installed"""
    if import_name is None:
        import_name = package_name.replace('-', '_')

    try:
        __import__(import_name)
        return True
    except ImportError:
        return False


def install_package(package_name):
    """Install a package using pip"""
    print(f"📦 Installing {package_name}...")
    try:
        subprocess.check_call([sys.executable, "-m", "pip", "install", package_name])
        print(f"✓ {package_name} installed successfully")
        return True
    except subprocess.CalledProcessError as e:
        print(f"❌ Failed to install {package_name}: {e}")
        return False


def check_and_install_dependencies():
    """Check and optionally install required dependencies"""
    print("=" * 50)
    print("🚀 Launching Gmail Phishing Detection System")
    print("=" * 50)

    print("\nChecking prerequisites...")

    # Check credentials file
    if os.path.exists('credentials.json'):
        print("✓ credentials.json found")
    else:
        print("✗ credentials.json not found")
        print("\n⚠️  Warning: You need credentials.json to use Gmail API")
        print("   Download it from Google Cloud Console")
        print("   Place it in:", os.getcwd())

    # Required packages with their import names
    required_packages = {
        'streamlit': 'streamlit',
        'google-auth-oauthlib': 'google_auth_oauthlib',
        'google-api-python-client': 'googleapiclient',
        'google-auth': 'google.auth',
        'google-auth-httplib2': 'google_auth_httplib2',
        'plotly': 'plotly',
        'pandas': 'pandas',
    }

    missing_packages = []

    # Check all packages
    for package, import_name in required_packages.items():
        if check_package(package, import_name):
            print(f"✓ {package} installed")
        else:
            print(f"✗ {package} not installed")
            missing_packages.append(package)

    # Handle missing packages
    if missing_packages:
        print(f"\n❌ Missing packages: {', '.join(missing_packages)}")

        # Ask user if they want to auto-install
        response = input("\n🤔 Would you like to install missing packages now? (y/n): ").lower().strip()

        if response == 'y' or response == 'yes':
            print("\n📦 Installing missing packages...\n")
            all_installed = True

            for package in missing_packages:
                if not install_package(package):
                    all_installed = False

            if all_installed:
                print("\n✅ All packages installed successfully!")
                return True
            else:
                print("\n❌ Some packages failed to install")
                print("Please install manually with:")
                print(f"pip install {' '.join(missing_packages)}")
                return False
        else:
            print("\nPlease install manually with:")
            print(f"pip install {' '.join(missing_packages)}")
            return False

    return True


def launch_streamlit():
    """Launch the Streamlit application"""
    print("\n" + "=" * 50)
    print("✅ All prerequisites met!")
    print("=" * 50)
    print("\n🌐 Starting Streamlit application...")
    print("📝 The app will open in your default browser")
    print("⌨️  Press Ctrl+C to stop the application\n")
    print("=" * 50 + "\n")

    try:
        # Launch streamlit
        subprocess.run([sys.executable, "-m", "streamlit", "run", "gmail_phishing_ui.py"])
    except KeyboardInterrupt:
        print("\n\n👋 Application stopped by user")
    except Exception as e:
        print(f"\n❌ Error launching Streamlit: {e}")
        print("\nTry running manually:")
        print("streamlit run gmail_phishing_ui.py")


def main():
    """Main function"""
    print_header()

    # Check and install dependencies
    if check_and_install_dependencies():
        # Launch the application
        launch_streamlit()
    else:
        print("\n❌ Launch failed. Please fix the errors above and try again.")
        sys.exit(1)


if __name__ == "__main__":
    main()