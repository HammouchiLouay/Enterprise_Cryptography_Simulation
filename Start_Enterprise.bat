@echo off
setlocal
rem Launch the Enterprise Simulator (TLS 1.3, https://localhost:55443).
cd /d "%~dp0"

set "PY=.venv\Scripts\python.exe"
if not exist "%PY%" (
    echo No .venv found. Creating one and installing requirements...
    py -m venv .venv || python -m venv .venv || goto :fail
    "%PY%" -m pip install -r requirements.txt || goto :fail
)

if not exist "certs\server.crt" (
    echo Creating a local TLS certificate...
    "%PY%" Generate_TLS_Cert.py || goto :fail
)

echo.
echo Fictive worker accounts (Partner accounts sign in through the Corvane SAML IdP):
"%PY%" Enterprise_App.py --show-accounts || goto :fail
echo.
echo Opening https://localhost:55443 ... press Ctrl+C here to stop the server.
start "" cmd /c "timeout /t 2 /nobreak >nul & start https://localhost:55443"
"%PY%" Enterprise_App.py
goto :eof

:fail
echo.
echo Launch failed. See the message above.
pause
exit /b 1
