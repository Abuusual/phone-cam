@echo off
setlocal
cd /d "%~dp0"

if not exist ".venv" (
  echo Creating Python virtual environment...
  python -m venv .venv
)

call ".venv\Scripts\activate.bat"

python -c "import aiohttp, cryptography, segno" >nul 2>&1
if errorlevel 1 (
  echo Installing dependencies...
  pip install --quiet -r requirements.txt
)

python server.py %*
pause
