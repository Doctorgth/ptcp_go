@echo off
setlocal

cd /d "%~dp0"

if not exist aptcp_client.exe (
    echo [INFO] Binary not found, building first...
    call build.bat
    if not exist aptcp_client.exe (
        exit /b 1
    )
)

echo Starting APTCP Client...
aptcp_client.exe config.json
pause