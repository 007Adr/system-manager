@echo off
REM Sample Windows service install via NSSM (https://nssm.cc/)
REM Run this script from an elevated Command Prompt after building daemon.spec.
REM
REM Prerequisites:
REM   1. nssm.exe on PATH
REM   2. dist\SystemManagerDaemon\SystemManagerDaemon.exe built via:
REM        pyinstaller --noconfirm daemon.spec

setlocal
set SERVICE_NAME=SystemManagerDaemon
set EXE_PATH=%~dp0..\dist\SystemManagerDaemon\SystemManagerDaemon.exe

if not exist "%EXE_PATH%" (
  echo ERROR: %EXE_PATH% not found. Build with: pyinstaller --noconfirm daemon.spec
  exit /b 1
)

nssm install %SERVICE_NAME% "%EXE_PATH%"
nssm set %SERVICE_NAME% AppDirectory "%~dp0..\dist\SystemManagerDaemon"
nssm set %SERVICE_NAME% DisplayName "System Manager Daemon"
nssm set %SERVICE_NAME% Description "Privileged JSON-RPC service for System Manager GUI"
nssm set %SERVICE_NAME% Start SERVICE_AUTO_START
nssm set %SERVICE_NAME% AppStdout "%USERPROFILE%\.system_manager\logs\daemon-stdout.log"
nssm set %SERVICE_NAME% AppStderr "%USERPROFILE%\.system_manager\logs\daemon-stderr.log"
nssm set %SERVICE_NAME% AppRotateFiles 1
nssm set %SERVICE_NAME% AppRotateBytes 1048576

echo.
echo Service %SERVICE_NAME% installed. Start with:
echo   nssm start %SERVICE_NAME%
echo Or:
echo   sc start %SERVICE_NAME%
echo.
echo Uninstall:
echo   nssm stop %SERVICE_NAME%
echo   nssm remove %SERVICE_NAME% confirm
endlocal
