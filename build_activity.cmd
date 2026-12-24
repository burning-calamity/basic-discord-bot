@echo off
setlocal
cd /d "%~dp0activity" || goto :failed
where node >nul 2>nul || (echo Install Node.js LTS, reopen CMD, and try again. & goto :failed)
where npm >nul 2>nul || (echo npm not found. Install Node.js LTS. & goto :failed)
call npm install --no-audit --no-fund
if errorlevel 1 goto :failed
call npm run build
if errorlevel 1 goto :failed
if not exist "dist\build-info.json" goto :failed
echo Build complete. Start the Python bot from the main folder.
exit /b 0
:failed
echo Activity build failed. Review the errors above before starting CALAMITY.
pause
exit /b 1
