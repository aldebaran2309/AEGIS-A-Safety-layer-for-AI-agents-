@echo off
setlocal
title AEGIS Restart
set ROOT=C:\Users\rohini.nandan\Documents\AEGIS

echo.
echo ============================================
echo    AEGIS restart (reloads backend code)
echo ============================================
echo.
echo [..] Stopping whatever is on port 8002...
powershell -NoProfile -Command "Get-NetTCPConnection -LocalPort 8002 -ErrorAction SilentlyContinue | Select-Object -ExpandProperty OwningProcess -Unique | ForEach-Object { Write-Host ('    stopping PID ' + $_); Stop-Process -Id $_ -Force -ErrorAction SilentlyContinue }"
timeout /t 3 /nobreak >nul

netstat -ano | findstr LISTENING | findstr /c:":8002 " >nul 2>&1
if errorlevel 1 goto portfree
echo.
echo [!!] Port 8002 is STILL occupied - the old backend refused to die.
echo      Close every window titled "AEGIS Backend" manually, then run this again.
echo.
pause
exit /b 1

:portfree
echo [ok] Port 8002 is free - starting fresh with the latest code...
echo.
call "%ROOT%\START_AEGIS.bat"
