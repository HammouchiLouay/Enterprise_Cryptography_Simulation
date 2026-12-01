@echo off
setlocal
rem Run the Enterprise Simulator as a LAN hub, so Raspberry Pi and Android clients can join.
cd /d "%~dp0"

set "PY=.venv\Scripts\python.exe"
if not exist "%PY%" (
    echo No .venv found. Creating one and installing requirements...
    py -m venv .venv || python -m venv .venv || goto :fail
    "%PY%" -m pip install -r requirements.txt || goto :fail
)

"%PY%" Hub_Setup.py --out certs/lan || goto :fail
echo.
echo Fictive worker accounts (Partner accounts sign in through the Corvane SAML IdP):
"%PY%" Enterprise_App.py --show-accounts || goto :fail
echo.
echo Other devices need inbound TCP port 55443 allowed in Windows Firewall. See ENTERPRISE_README.md.
echo Opening https://localhost:55443 ... press Ctrl+C here to stop the hub.
start "" cmd /c "timeout /t 2 /nobreak >nul & start https://localhost:55443"
"%PY%" Enterprise_App.py --host 0.0.0.0 --cert certs/lan/server.crt --key-file certs/lan/server.key
goto :eof

:fail
echo.
echo Launch failed. See the message above.
pause
exit /b 1
