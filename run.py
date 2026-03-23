#!/usr/bin/env python3
"""
Cross-platform launcher for the Network Diagnostics tool.
Creates a venv, installs dependencies, and starts the web server.
Works on Windows, Linux, and macOS.
"""

import os
import platform
import subprocess
import sys
import webbrowser
import time
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
VENV_DIR = BASE_DIR / "venv"
REQUIREMENTS = BASE_DIR / "requirements.txt"
APP_SCRIPT = BASE_DIR / "app.py"
PORT = 9999


def find_python():
    """Find a working Python 3 interpreter."""
    candidates = ["python3", "python", "py"]
    if platform.system() == "Windows":
        candidates = ["py", "python", "python3"]
    for cmd in candidates:
        try:
            result = subprocess.run(
                [cmd, "--version"], capture_output=True, text=True, timeout=10,
            )
            if result.returncode == 0 and "Python 3" in result.stdout:
                return cmd
        except (FileNotFoundError, subprocess.TimeoutExpired):
            continue
    return None


def create_venv():
    """Create a virtual environment if it doesn't exist."""
    if (VENV_DIR / "pyvenv.cfg").exists():
        print(f"[OK] Virtual environment exists at {VENV_DIR}")
        return

    print(f"[..] Creating virtual environment at {VENV_DIR}")
    python = find_python() or sys.executable
    subprocess.run([python, "-m", "venv", str(VENV_DIR)], check=True)
    print("[OK] Virtual environment created.")


def get_venv_python():
    """Return the path to the venv's Python interpreter."""
    if platform.system() == "Windows":
        return str(VENV_DIR / "Scripts" / "python.exe")
    return str(VENV_DIR / "bin" / "python")


def get_venv_pip():
    """Return the path to the venv's pip."""
    if platform.system() == "Windows":
        return str(VENV_DIR / "Scripts" / "pip.exe")
    return str(VENV_DIR / "bin" / "pip")


def install_deps():
    """Install Python dependencies into the venv."""
    print("[..] Installing dependencies...")
    subprocess.run(
        [get_venv_pip(), "install", "-q", "-r", str(REQUIREMENTS)],
        check=True,
    )
    print("[OK] Dependencies installed.")


def main():
    print("=" * 60)
    print("  Network Diagnostics Tool — Launcher")
    print("=" * 60)
    print(f"  Platform: {platform.system()} {platform.release()}")
    print(f"  Python:   {sys.version.split()[0]}")
    print()

    create_venv()
    install_deps()

    print()
    print(f"[>>] Starting server on http://localhost:{PORT}")
    print(f"     Press Ctrl+C to stop.\n")

    # Open browser after a short delay
    def open_browser():
        time.sleep(1.5)
        webbrowser.open(f"http://localhost:{PORT}")

    import threading
    threading.Thread(target=open_browser, daemon=True).start()

    # Launch the app
    try:
        subprocess.run(
            [get_venv_python(), str(APP_SCRIPT)],
            cwd=str(BASE_DIR),
        )
    except KeyboardInterrupt:
        print("\n[OK] Server stopped.")


if __name__ == "__main__":
    main()
