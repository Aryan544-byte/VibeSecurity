@echo off
rem Prepares everything, trains, then tests. Safe to run again: it continues.
setlocal
cd /d "%~dp0"

if not exist venv\Scripts\python.exe (
  echo Creating the training environment...
  python -m venv venv || goto :failed
)
venv\Scripts\python -c "import torch, transformers; assert torch.cuda.is_available()" 2>nul
if errorlevel 1 (
  echo Installing PyTorch and Transformers...
  venv\Scripts\python -m pip install torch --index-url https://download.pytorch.org/whl/cu126 || goto :failed
  venv\Scripts\python -m pip install -r requirements.txt || goto :failed
)

venv\Scripts\python prepare_data.py || goto :failed
venv\Scripts\python train.py %*
if errorlevel 4 goto :failed
if errorlevel 3 goto :eof
if errorlevel 1 goto :failed
venv\Scripts\python evaluate.py %* || goto :failed
echo.
echo Finished. Everything is in the runs folder.
goto :eof

:failed
echo.
echo Stopped with an error. Read the message above, then run train.bat again.
exit /b 1
