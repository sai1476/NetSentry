@echo off
setlocal
title NetSentry - Network Intrusion Detection System

cd /d "%~dp0\.."

if exist ".venv\Scripts\activate.bat" (
    call ".venv\Scripts\activate.bat"
    set "PY_CMD=python"
) else (
    echo [WARN] Virtual environment (.venv) not found; using system Python.
    set "PY_CMD=python"
)

echo ==================================================
echo   Starting NetSentry Backend and SOC Dashboard
echo   URL: http://127.0.0.1:5000
echo   NOTE: For live Windows capture, run this script
echo         as Administrator if Npcap requires elevation.
echo ==================================================
echo.

"%PY_CMD%" backend\app.py
endlocal
