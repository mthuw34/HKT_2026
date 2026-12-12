@echo off
chcp 65001 >nul
cd /d "%~dp0backend"
python -m pip install -q -r requirements.txt
echo ==========================================================
echo  May chu cho APP dien thoai. Dien IP Wi-Fi duoi day vao app:
ipconfig ^| findstr /i "IPv4"
echo  (dien thoai va may tinh phai chung 1 mang Wi-Fi)
echo  Ma OTP dang nhap se hien trong cua so nay (dong DEMO).
echo ==========================================================
python -m uvicorn app.main:app --host 0.0.0.0 --port 8000
pause
