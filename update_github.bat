@echo off
setlocal

cd /d "%~dp0"

echo ========================================
echo    Updating APTCP Repository on GitHub
echo ========================================
echo.

:: 1. Проверяем изменения
git status --short

:: 2. Индексируем всё (включая папку examples)
git add -A

:: 3. Создаем коммит
git commit -m "Add working client and server examples in examples/"
if %ERRORLEVEL% neq 0 (
    echo [INFO] No new changes to commit.
) else (
    echo [OK] Changes committed.
)

:: 4. Отправляем ветку main на GitHub
echo.
echo [*] Pushing main branch to origin...
git push origin main
if %ERRORLEVEL% neq 0 (
    echo [ERROR] Git push failed!
    pause
    exit /b 1
)

:: 5. Создаем и отправляем новый тег релиза v1.0.2
echo.
echo [*] Tagging new release v1.0.2...
git tag -d v1.0.2 2>nul
git push origin :refs/tags/v1.0.2 2>nul
git tag v1.0.2
git push origin v1.0.2 --force

echo.
echo ========================================
echo [OK] Successfully pushed to GitHub!
echo Release v1.0.2 is live at:
echo https://github.com/Doctorgth/ptcp_go
echo ========================================
echo.
pause
