@echo off
color 02
setlocal
cd /d "%~dp0"
where python >nul 2>nul
if errorlevel 1 (
    echo Python not found. Open CMD in your working bot environment.
    pause
    exit /b 1
)
python "%~dp0start_calamity.py" %*
set "result=%errorlevel%"
if not "%result%"=="0" pause
exit /b %result%
