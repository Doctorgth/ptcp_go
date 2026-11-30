@echo off
setlocal enabledelayedexpansion

cd /d "%~dp0"

echo ========================================
echo   Fixing invalid file names in Git repo
echo ========================================
echo.

:: 1. Удаляем файлы с апострофом/тильдой в имени из Git и с диска
git rm --cached -f "*bufferSizeLimit*" 2>nul
del /f /q "*bufferSizeLimit*" 2>nul

:: Проверяем, есть ли другие странные файлы
for /f "delims=" %%F in ('git ls-files "*`*" 2^>nul') do (
    echo [INFO] Removing invalid file: %%F
    git rm -f "%%F" 2>nul
    del /f /q "%%F" 2>nul
)

:: 2. Добавляем изменения и коммитим
git add -A
git commit -m "Fix invalid file path in module zip" 2>nul

echo [*] Pushing main branch to GitHub...
git push origin main
if %ERRORLEVEL% neq 0 (
    echo [ERROR] Failed to push to main branch!
    pause
    exit /b 1
)

echo.
echo [*] Updating Git tags (v1.0.0 and v1.0.1)...

:: Удаляем старый тег v1.0.0 на remote и локально
git tag -d v1.0.0 2>nul
git push origin :refs/tags/v1.0.0 2>nul

:: Ставим свежие теги
git tag v1.0.0
git tag v1.0.1

:: Пушим обновленные теги
git push origin v1.0.0 --force
git push origin v1.0.1 --force

echo.
echo ========================================
echo [OK] Fixed! Released version v1.0.1
echo ========================================
echo.
echo You can now run your client build script.
pause
