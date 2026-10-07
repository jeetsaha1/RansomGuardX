@echo off
setlocal
cd /d "%~dp0.."
if not defined RANSOMGUARD_PYTHON set "RANSOMGUARD_PYTHON=D:\Program Files\python.exe"
if not exist "%RANSOMGUARD_PYTHON%" (
    echo Python interpreter not found: %RANSOMGUARD_PYTHON%
    echo Set RANSOMGUARD_PYTHON to a working Python executable and try again.
    exit /b 1
)
"%RANSOMGUARD_PYTHON%" -m streamlit run src\dashboard\app.py
endlocal
