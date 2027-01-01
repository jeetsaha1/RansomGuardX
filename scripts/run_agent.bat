@echo off
setlocal
cd /d "%~dp0.."
if not defined RANSOMGUARD_PYTHON (
    if exist ".venv\Scripts\python.exe" (
        set "RANSOMGUARD_PYTHON=.venv\Scripts\python.exe"
    ) else (
        set "RANSOMGUARD_PYTHON=python"
    )
)
"%RANSOMGUARD_PYTHON%" -m uvicorn src.api.main:app --host 127.0.0.1 --port 8000
endlocal
