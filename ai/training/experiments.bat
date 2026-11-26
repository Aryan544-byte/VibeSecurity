@echo off
rem Tries four setups, picks the best on validation data, tests that one. Safe to run again.
setlocal
cd /d "%~dp0"
venv\Scripts\python experiments.py
if errorlevel 4 goto :failed
if errorlevel 3 goto :eof
if errorlevel 1 goto :failed
echo.
echo Finished. See runs\experiments.json and the chosen run's test_report.json
goto :eof

:failed
echo.
echo Stopped. Read the message above. Running experiments.bat again continues.
exit /b 1
