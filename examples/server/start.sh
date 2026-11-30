#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

PID_FILE="server.pid"
LOG_FILE="server.log"
BINARY_NAME="aptcp_server"

if [ -f "$PID_FILE" ]; then
    PID=$(cat "$PID_FILE")
    if ps -p "$PID" > /dev/null 2>&1; then
        echo "[!] Сервер уже запущен с PID: $PID"
        exit 0
    else
        rm -f "$PID_FILE"
    fi
fi

if [ ! -f "go.mod" ]; then
    echo "[*] Инициализация go.mod для сервера..."
    go mod init aptcp_server
fi

echo "[*] Загрузка зависимостей напрямую с GitHub (в обход кэша proxy)..."
export GOPROXY=direct
go get github.com/Doctorgth/ptcp_go@latest
go mod tidy

echo "[*] Сборка сервера..."
go build -o "$BINARY_NAME" main.go

echo "[*] Запуск сервера в фоновом режиме..."
nohup ./"$BINARY_NAME" config.json > "$LOG_FILE" 2>&1 &
NEW_PID=$!
echo "$NEW_PID" > "$PID_FILE"

sleep 1
if ps -p "$NEW_PID" > /dev/null 2>&1; then
    echo "[✓] Сервер успешно запущен. PID: $NEW_PID"
    echo "[*] Логи пишутся в: $SCRIPT_DIR/$LOG_FILE"
else
    echo "[x] Ошибка запуска сервера. Проверьте $LOG_FILE"
    exit 1
fi
