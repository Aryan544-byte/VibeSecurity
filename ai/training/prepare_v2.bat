@echo off
rem Downloads, unpacks and cleans the version 2 data, then stops so it can be checked.
setlocal
cd /d "%~dp0"
venv\Scripts\python prepare_v2.py || exit /b 1
echo.
echo Data is ready. Check data\v2\audit.json and audit_examples.txt, then run train_v2.bat.
