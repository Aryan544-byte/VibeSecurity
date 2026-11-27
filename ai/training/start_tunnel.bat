@echo off
rem Opens a temporary public address that forwards to the model service on
rem this computer (127.0.0.1:8800). Needs cloudflared installed separately
rem (see RUN_MODEL_ON_YOUR_PC.md). Run model_service.bat FIRST, in its own window.
setlocal
where cloudflared >nul 2>nul
if errorlevel 1 (
  echo cloudflared is not installed. See Step 2 in RUN_MODEL_ON_YOUR_PC.md
  echo in this folder, then run this script again.
  exit /b 1
)

echo Starting a temporary tunnel to http://127.0.0.1:8800
echo.
echo Look for a line below containing a link like:
echo   https://two-three-random-words.trycloudflare.com
echo That changing address is what you put in MODEL_SERVICE_URL on your website's
echo server. It stops working when you close this window. Leave it open.
echo.
cloudflared tunnel --protocol http2 --url http://127.0.0.1:8800
