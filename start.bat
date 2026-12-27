@echo off
cd /d "%~dp0"
echo ==========================================
echo    Starting Vibe Security Servers
echo ==========================================
echo.

echo [1/2] Starting Backend (Python/FastAPI)...
start "Vibe Security Backend" cmd /k "cd backend && call venv\Scripts\activate.bat && uvicorn main:app --reload --port 8000"

echo [2/2] Starting Frontend (React/Vite)...
start "Vibe Security Frontend" cmd /k "cd frontend && npm run dev"

echo.
echo Servers are booting up in new windows!
echo - Frontend: http://localhost:5173
echo - Backend: http://localhost:8000
echo.
pause
