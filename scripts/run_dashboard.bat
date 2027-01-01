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
"%RANSOMGUARD_PYTHON%" -m streamlit run src\dashboard\app.py --server.port 8501
endlocal
