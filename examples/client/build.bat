@echo off
setlocal

echo Checking Go installation...
where go >nul 2>nul
if %ERRORLEVEL% neq 0 (
    echo [ERROR] Go compiler not found in PATH!
    echo Please install Go from https://go.dev/dl/
    pause
    exit /b 1
)

cd /d "%~dp0"

if not exist go.mod (
    echo [*] Initializing go.mod...
    go mod init aptcp_client
)

echo [*] Downloading dependencies directly from GitHub (bypassing proxy cache)...
set GOPROXY=direct
go get github.com/Doctorgth/ptcp_go@latest
go mod tidy

echo [*] Building aptcp_client.exe...
go build -ldflags="-s -w" -o aptcp_client.exe main.go
if %ERRORLEVEL% neq 0 (
    echo [ERROR] Build failed!
    pause
    exit /b 1
)

echo [OK] Build successful: aptcp_client.exe
echo Run "aptcp_client.exe" or use "run.bat"
pause