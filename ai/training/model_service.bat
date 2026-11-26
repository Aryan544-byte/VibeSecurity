@echo off
rem Runs the code model as a small server on this computer, for the live
rem website to reach through a tunnel. Keep this window open while it is in use.
setlocal
cd /d "%~dp0"

if not exist venv\Scripts\python.exe (
  echo The training environment is missing. Run train.bat once first.
  exit /b 1
)
venv\Scripts\python -c "import fastapi, uvicorn, httpx" 2>nul
if errorlevel 1 (
  echo Installing the small web server library...
  venv\Scripts\python -m pip install "fastapi>=0.110" "uvicorn[standard]>=0.30" "httpx>=0.27" || exit /b 1
)

if "%MODEL_SERVICE_TOKEN%"=="" (
  echo.
  echo MODEL_SERVICE_TOKEN is not set in this window.
  echo Set it once per window before running this script, for example:
  echo   $env:MODEL_SERVICE_TOKEN = "paste-your-long-random-password-here"
  echo.
  exit /b 1
)

echo Starting the model service on http://127.0.0.1:8800
echo Leave this window open. Start your tunnel in a different window.
venv\Scripts\python -m uvicorn model_service:app --host 127.0.0.1 --port 8800
