@echo off
setlocal
title AEGIS Launcher
set ROOT=C:\Users\rohini.nandan\Documents\AEGIS

echo.
echo ============================================
echo    AEGIS one-click launcher
echo ============================================
echo.

rem --- 1) stable JWT secret so logins survive backend restarts ---
findstr /b /c:"AEGIS_JWT_SECRET=" "%ROOT%\backend\.env" >nul 2>&1
if not errorlevel 1 goto secretok
echo.>>"%ROOT%\backend\.env"
echo AEGIS_JWT_SECRET=aegis-stable-dev-secret-w7k4m9q2xz>>"%ROOT%\backend\.env"
echo [ok] Added stable AEGIS_JWT_SECRET to backend\.env
:secretok

rem --- 1b) turn ON the data-boundary gate (gate 5) in dev ---
findstr /b /c:"AEGIS_ENFORCE_DATA_BOUNDARY=" "%ROOT%\backend\.env" >nul 2>&1
if not errorlevel 1 goto boundaryok
echo.>>"%ROOT%\backend\.env"
echo AEGIS_ENFORCE_DATA_BOUNDARY=true>>"%ROOT%\backend\.env"
echo AEGIS_ENFORCE_DATA_BOUNDARY_NON_PROD=true>>"%ROOT%\backend\.env"
echo [ok] Enabled data-boundary enforcement in backend\.env
:boundaryok

rem --- 2) backend: reuse if healthy, otherwise free the port and start ---
curl -s http://127.0.0.1:8002/api/health | findstr /c:"healthy" >nul 2>&1
if not errorlevel 1 goto backendok_already

echo [..] Backend not answering - freeing port 8002...
for /f "tokens=5" %%p in ('netstat -ano ^| findstr LISTENING ^| findstr /c:":8002 "') do taskkill /PID %%p /F >nul 2>&1

echo [..] Starting backend in its own window (leave it open)...
start "AEGIS Backend - DO NOT CLOSE" cmd /k "cd /d %ROOT%\backend && .venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8002"

echo [..] Waiting for backend to come up...
set /a tries=0
:waithealth
set /a tries+=1
timeout /t 2 /nobreak >nul
curl -s http://127.0.0.1:8002/api/health | findstr /c:"healthy" >nul 2>&1
if not errorlevel 1 goto backendok
if %tries% lss 30 goto waithealth
echo [!!] Backend did not come up after 60s - look at the "AEGIS Backend" window for the error.
goto frontend

:backendok_already
echo [ok] Backend already running on port 8002
goto frontend

:backendok
echo [ok] Backend is UP  -  http://127.0.0.1:8002/api/health

:frontend
rem --- 3) frontend: reuse if already on 5173, otherwise start it ---
netstat -ano | findstr LISTENING | findstr /c:":5173 " >nul 2>&1
if not errorlevel 1 goto frontendok
echo [..] Starting frontend in its own window (leave it open)...
start "AEGIS Frontend - DO NOT CLOSE" cmd /k "cd /d %ROOT%\frontend && npm run dev"
timeout /t 6 /nobreak >nul
goto openpage

:frontendok
echo [ok] Frontend already running on port 5173

:openpage
echo [..] Opening the dashboard...
start http://localhost:5173
echo.
echo Done. Keep the two server windows open while you use AEGIS.
echo.
pause
