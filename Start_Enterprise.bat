@echo off
setlocal
rem Meridian Secure Workspace for Windows: finds the hub on the network, or becomes the hub.
rem Options are passed on, e.g.  Start_Enterprise.bat --hub   or   Start_Enterprise.bat --join
cd /d "%~dp0"
title Meridian Secure Workspace

set "PY=.venv\Scripts\python.exe"
if not exist "%PY%" (
    echo First start: creating .venv and installing requirements...
    py -m venv .venv || python -m venv .venv || goto :fail
)
"%PY%" -c "import zeroconf, signxml" 2>nul || (
    "%PY%" -m pip install -q -r requirements.txt || goto :fail
)

"%PY%" Meridian_App.py %* || goto :fail
goto :eof

:fail
echo.
echo Meridian Secure Workspace stopped with an error. See the message above.
pause
exit /b 1
