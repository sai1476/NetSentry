@echo off
setlocal
title NetSentry - Automated Tests

cd /d "%~dp0\.."

if exist ".venv\Scripts\python.exe" (
    set "PY_CMD=.venv\Scripts\python.exe"
) else (
    set "PY_CMD=python"
)

echo Running NetSentry Pytest suite (offline fixtures)...
echo.
"%PY_CMD%" -m pytest -v tests
set "RC=%ERRORLEVEL%"
echo.
if "%RC%"=="0" (
    echo [OK] All tests passed.
) else (
    echo [FAIL] Test suite exited with code %RC%.
)
exit /b %RC%
