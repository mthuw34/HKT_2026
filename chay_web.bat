@echo off
chcp 65001 >nul
cd /d "%~dp0backend"
echo Dang cai thu vien (lan dau hoi lau)...
python -m pip install -q -r requirements.txt
echo Mo trinh duyet: http://localhost:8000
start "" http://localhost:8000
python -m uvicorn app.main:app --port 8000
pause
