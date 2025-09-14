import subprocess
import sys

def install_package(package):
    """Install a package using pip"""
    try:
        subprocess.check_call([sys.executable, "-m", "pip", "install", package])
        print(f"✓ Successfully installed {package}")
        return True
    except subprocess.CalledProcessError:
        print(f"✗ Failed to install {package}")
        return False

def main():
    """Install all required packages for the SQL injection scanner"""
    packages = [
        "requests==2.31.0",
        "beautifulsoup4==4.12.2", 
        "Pillow==10.0.1",
        "opencv-python==4.8.1.78",
        "urllib3==2.0.7",
        "lxml==4.9.3"
    ]
    
    print("Installing SQL Injection Scanner Dependencies...")
    print("=" * 50)
    
    failed_packages = []
    for package in packages:
        if not install_package(package):
            failed_packages.append(package)
    
    print("\n" + "=" * 50)
    if failed_packages:
        print(f"Failed to install: {', '.join(failed_packages)}")
        print("Please install these manually.")
    else:
        print("All dependencies installed successfully!")
        print("You can now run: python sqli_scanner.py")

if __name__ == "__main__":
    main()
