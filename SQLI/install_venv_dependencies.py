import subprocess
import sys
import os

def install_package(package):
    """Install a package using pip in virtual environment"""
    try:
        # Use the current Python executable (which should be from venv if activated)
        subprocess.check_call([sys.executable, "-m", "pip", "install", package])
        print(f"✓ Successfully installed {package}")
        return True
    except subprocess.CalledProcessError as e:
        print(f"✗ Failed to install {package}: {e}")
        return False

def check_venv():
    """Check if we're in a virtual environment"""
    in_venv = hasattr(sys, 'real_prefix') or (hasattr(sys, 'base_prefix') and sys.base_prefix != sys.prefix)
    if in_venv:
        print("✓ Virtual environment detected")
        print(f"Python executable: {sys.executable}")
    else:
        print("⚠ Warning: Not in a virtual environment")
    return in_venv

def main():
    """Install all required packages for the SQL injection scanner in venv"""
    print("SQL Injection Scanner - Virtual Environment Setup")
    print("=" * 55)
    
    # Check virtual environment
    check_venv()
    print()
    
    # Essential packages only
    packages = [
        "requests",
        "beautifulsoup4", 
        "urllib3",
        "lxml"
    ]
    
    print("Installing essential packages...")
    print("-" * 35)
    
    failed_packages = []
    for package in packages:
        if not install_package(package):
            failed_packages.append(package)
    
    print("\n" + "=" * 55)
    if failed_packages:
        print(f"❌ Failed to install: {', '.join(failed_packages)}")
        print("Please try installing these manually:")
        for pkg in failed_packages:
            print(f"  pip install {pkg}")
    else:
        print("✅ All dependencies installed successfully!")
        print("\nYou can now run:")
        print("  python advanced_sqli_scanner.py")
        print("  python sqli_scanner.py")

if __name__ == "__main__":
    main()
