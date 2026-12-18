@echo off
setlocal EnableExtensions
title Build WinPager
cd /d "%~dp0"
rem Builds WinPager.exe, runs its tests, and copies it to the "WIN PAGER" folder
rem on your Desktop (made if missing). "Build WinPager.bat msvc" uses Visual Studio.
rem Needs cmake + ninja + a C++ compiler. The easiest way to get all three:
rem   winget install BrechtSanders.WinLibs.POSIX.UCRT

set "WINLIBS=%LOCALAPPDATA%\Microsoft\WinGet\Packages\BrechtSanders.WinLibs.POSIX.UCRT_Microsoft.Winget.Source_8wekyb3d8bbwe\mingw64\bin"
if exist "%WINLIBS%\g++.exe" set "PATH=%WINLIBS%;%PATH%"
where cmake >nul 2>nul || goto :nocmake
where ninja >nul 2>nul || goto :nocmake

if /i "%~1"=="msvc" goto :msvc
where g++ >nul 2>nul || goto :msvc
echo Building with MinGW g++ ...
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_C_COMPILER=gcc -DCMAKE_CXX_COMPILER=g++ -DCMAKE_RC_COMPILER=windres || goto :fail
ninja -C build || goto :fail
set "OUT=build"
goto :tests

:msvc
set "VCVARS="
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if exist "%VSWHERE%" for /f "usebackq delims=" %%i in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -find VC\Auxiliary\Build\vcvars64.bat`) do set "VCVARS=%%i"
if not defined VCVARS goto :nocompiler
echo Building with Visual Studio ...
call "%VCVARS%" >nul || goto :fail
cmake -S . -B build-msvc -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_C_COMPILER=cl -DCMAKE_CXX_COMPILER=cl -DCMAKE_RC_COMPILER=rc || goto :fail
ninja -C build-msvc || goto :fail
set "OUT=build-msvc"

:tests
echo.
echo Running tests ...
"%OUT%\test_core.exe" || goto :fail

for /f "usebackq delims=" %%d in (`powershell -NoProfile -Command "[Environment]::GetFolderPath('Desktop')"`) do set "DESK=%%d"
if not defined DESK set "DESK=%USERPROFILE%\Desktop"
set "DEST=%DESK%\WIN PAGER"
if not exist "%DEST%\assets" mkdir "%DEST%\assets"
copy /y "%OUT%\WinPager.exe" "%DEST%\WinPager.exe" >nul || goto :inuse
rem Keep a vendor list that Settings > Recon > Update already made newer.
if not exist "%DEST%\assets\oui.txt" copy /y "assets\oui.txt" "%DEST%\assets\oui.txt" >nul
copy /y "HOW TO USE WINPAGER.txt" "%DEST%\HOW TO USE WINPAGER.txt" >nul
copy /y "THIRD-PARTY NOTICES.txt" "%DEST%\THIRD-PARTY NOTICES.txt" >nul
copy /y "tools\convert_payload.ps1" "%DEST%\convert_payload.ps1" >nul
copy /y "tools\Convert Pager Payloads.bat" "%DEST%\Convert Pager Payloads.bat" >nul
rem WIDS SIEM / Linux extras that HOW TO points at (Wazuh rules, webhook, Linux sensor).
xcopy /y /e /i "tools\wids" "%DEST%\tools\wids" >nul
echo.
echo Done: "%DEST%\WinPager.exe"
goto :end

:inuse
echo.
echo Could not replace "%DEST%\WinPager.exe" - close WinPager and run this again.
goto :fail
:nocmake
echo cmake and ninja were not found. Install them with:
echo   winget install BrechtSanders.WinLibs.POSIX.UCRT
goto :fail
:nocompiler
echo No C++ compiler found. Install one with:
echo   winget install BrechtSanders.WinLibs.POSIX.UCRT
echo or Visual Studio 2022 with "Desktop development with C++".
goto :fail
:fail
echo.
echo BUILD FAILED
if not defined WINPAGER_NOPAUSE pause
exit /b 1
:end
if not defined WINPAGER_NOPAUSE pause
exit /b 0
