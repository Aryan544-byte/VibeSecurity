@echo off
rem Version 2: cleaner data, less memorising. Safe to run again: it continues.
setlocal
cd /d "%~dp0"

if not exist venv\Scripts\python.exe (
  echo Run train.bat once first to create the training environment.
  exit /b 1
)

venv\Scripts\python prepare_v2.py || goto :failed
set OPTIONS=--name codebert-v2 --data v2 --epochs 4 --freeze-layers 8 --weight-decay 0.1 --lr 3e-5 --batch 4 --accumulate 4 --save-every 50
venv\Scripts\python train.py %OPTIONS% %*
if errorlevel 4 goto :failed
if errorlevel 3 goto :eof
if errorlevel 1 goto :failed
venv\Scripts\python evaluate.py --name codebert-v2 --data v2 %* || goto :failed
echo.
echo Finished. See runs\codebert-v2\test_report.json
goto :eof

:failed
echo.
echo Stopped. Read the message above. Running train_v2.bat again continues.
exit /b 1
