@echo off
setlocal

where go >nul 2>nul
if errorlevel 1 (
    echo [ERROR] Go compiler not found in PATH.
    exit /b 1
)

where gcc >nul 2>nul
if %errorlevel%==0 (
    echo Running APTCP test suite with race detector...
    go test -v -race ./...
) else (
    echo [INFO] gcc not found in PATH; running tests without -race.
    go test -v ./...
)

set EXIT_CODE=%errorlevel%
if %EXIT_CODE%==0 (
    echo.
    echo [OK] All tests passed.
) else (
    echo.
    echo [FAIL] Tests failed with exit code %EXIT_CODE%.
)

pause
exit /b %EXIT_CODE%
