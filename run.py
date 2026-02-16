"""
Quick start script to install dependencies and run the system.
"""

import subprocess
import sys
import os

def main():
    print("=" * 70)
    print("Cyber Incident Response System - Quick Setup")
    print("=" * 70)
    
    # Check if in virtual environment
    in_venv = hasattr(sys, 'real_prefix') or (hasattr(sys, 'base_prefix') and sys.base_prefix != sys.prefix)
    
    if not in_venv:
        print("\n⚠️  WARNING: Not running in a virtual environment!")
        print("Consider creating one with: python -m venv .venv")
        print("Then activate it and run this script again.\n")
    
    # Install dependencies
    print("\nInstalling dependencies...")
    print("-" * 70)
    
    try:
        subprocess.check_call([
            sys.executable, "-m", "pip", "install", "-r", "requirements.txt"
        ])
        print("\n✅ Dependencies installed successfully!")
    except subprocess.CalledProcessError as e:
        print(f"\n❌ Error installing dependencies: {e}")
        print("\nTry installing manually:")
        print(f"  {sys.executable} -m pip install -r requirements.txt")
        return 1
    
    # Run the system
    print("\n" + "=" * 70)
    print("Starting Cyber Incident Response System...")
    print("=" * 70 + "\n")
    
    try:
        subprocess.check_call([sys.executable, "main.py"])
    except subprocess.CalledProcessError as e:
        print(f"\n❌ Error running system: {e}")
        return 1
    except KeyboardInterrupt:
        print("\n\n👋 Shutdown initiated by user")
    
    return 0

if __name__ == "__main__":
    sys.exit(main())
