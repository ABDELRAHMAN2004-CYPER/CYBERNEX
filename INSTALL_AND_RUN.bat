@echo off
cd /d "%~dp0"
echo === CYBERNEX Install and Run ===
powershell -ExecutionPolicy Bypass -File "%~dp0SETUP_CYBERNEX.ps1"
if errorlevel 1 (
  echo Setup failed.
  pause
  exit /b 1
)
call "%~dp0RUN_CYBERNEX.bat"
