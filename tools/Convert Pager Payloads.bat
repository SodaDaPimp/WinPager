@echo off
rem Converts Hak5 Pager payloads (payload.sh) into WinPager Lua payloads.
rem Drag a payload.sh or a folder of payloads onto this file, or double-click it and type a path.
rem WinPager - Created by SodaDaPimp - Copyright 2026. Not affiliated with Hak5.
setlocal
cd /d "%~dp0"
if "%~1"=="" (
    powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0convert_payload.ps1"
) else (
    powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0convert_payload.ps1" -Path "%~1" %2 %3 %4 %5 %6
)
set RC=%ERRORLEVEL%
echo.
pause
exit /b %RC%
