@echo off
setlocal
cd /d "%~dp0"
if not exist ".venv-sentinel\Scripts\python.exe" (
    echo Set up Sentinel Desk first:
    echo python -m venv .venv-sentinel
    echo .venv-sentinel\Scripts\python.exe -m pip install -e .
    pause
    exit /b 1
)
".venv-sentinel\Scripts\python.exe" -m sentinel %*
if errorlevel 1 pause
