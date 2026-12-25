@echo off
setlocal EnableDelayedExpansion
title NetSentry - Installer

echo ==================================================
echo   NetSentry Windows Installation Script
echo ==================================================
echo.

cd /d "%~dp0\.."

echo [1/5] Checking Python 3 installation...
where python >nul 2>nul
if errorlevel 1 (
    echo [ERROR] Python is not installed or not on PATH.
    echo Install Python 3.10+ from https://www.python.org/downloads/
    exit /b 1
)
python --version

echo.
echo [2/5] Preparing project directories...
if not exist "data\sample" mkdir "data\sample"
if not exist "data\captures" mkdir "data\captures"
if not exist "data\exports" mkdir "data\exports"
if not exist "logs" mkdir "logs"
if not exist "ml\artifacts" mkdir "ml\artifacts"

echo.
echo [3/5] Creating virtual environment (.venv)...
if not exist ".venv\Scripts\python.exe" (
    python -m venv .venv
    if errorlevel 1 (
        echo [ERROR] Failed to create virtual environment.
        exit /b 1
    )
) else (
    echo Virtual environment already exists.
)

echo.
echo [4/5] Installing Python dependencies...
".venv\Scripts\python.exe" -m pip install --upgrade pip
".venv\Scripts\python.exe" -m pip install -r backend\requirements.txt
if errorlevel 1 (
    echo [ERROR] Dependency installation failed.
    exit /b 1
)

echo.
echo [5/5] Verifying Npcap availability...
if exist "C:\Windows\System32\Npcap\wpcap.dll" (
    echo [OK] Npcap detected at C:\Windows\System32\Npcap\wpcap.dll
    sc query npcap | findstr /I "RUNNING" >nul
    if errorlevel 1 (
        echo [WARN] Npcap service may not be running. Try: net start npcap
    ) else (
        echo [OK] Npcap service is RUNNING.
    )
) else (
    echo [WARN] Npcap was NOT found.
    echo For live Windows packet capture, install Npcap from https://npcap.com/
    echo Enable "Install Npcap in WinPcap API-compatible Mode" during setup.
    echo Offline sample datasets and PCAP replay will still work without Npcap.
)

echo.
echo Generating sample datasets and offline PCAP (if Scapy is available)...
".venv\Scripts\python.exe" data\sample\generate_sample_data.py

echo.
echo ==================================================
echo   Installation Complete!
echo   Run scripts\run.bat to launch NetSentry.
echo   Run scripts\test.bat to execute unit tests.
echo ==================================================
endlocal
