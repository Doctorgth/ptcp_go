@echo off
setlocal

where go >nul 2>nul
if errorlevel 1 goto :no_go

echo ========================================
echo        Running APTCP Tests (Go)
echo ========================================
echo.

where gcc >nul 2>nul
if errorlevel 1 goto :no_gcc

echo [INFO] GCC found. Running tests with race detector:
set CGO_ENABLED=1
go test -v -race -count=1 ./...
goto :done

:no_gcc
echo [INFO] GCC not found. Running standard tests without race detector:
go test -v -count=1 ./...
goto :done

:no_go
echo [ERROR] Go not found in PATH. Please install Go.
set TEST_EXIT=1
goto :exit

:done
set TEST_EXIT=%errorlevel%
echo.
if %TEST_EXIT% equ 0 (
    echo [OK] All tests passed successfully!
) else (
    echo [FAIL] Test execution failed with exit code: %TEST_EXIT%
)

:exit
echo.
pause
exit /b %TEST_EXIT%