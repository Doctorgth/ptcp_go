#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

PID_FILE="server.pid"

if [ ! -f "$PID_FILE" ]; then
    echo "[!] Файл $PID_FILE не найден. Сервер, вероятно, не запущен."
    exit 0
fi

PID=$(cat "$PID_FILE")

if ! ps -p "$PID" > /dev/null 2>&1; then
    echo "[!] Процесс с PID $PID не найден. Удаляю устаревший $PID_FILE."
    rm -f "$PID_FILE"
    exit 0
fi

echo "[*] Остановка сервера (PID: $PID)..."
kill -SIGTERM "$PID" || true

# Ожидание остановки процесса до 10 секунд
for _ in {1..10}; do
    if ! ps -p "$PID" > /dev/null 2>&1; then
        break
    fi
    sleep 1
done

if ps -p "$PID" > /dev/null 2>&1; then
    echo "[!] Сервер не остановился вовремя, принудительное завершение (SIGKILL)..."
    kill -SIGKILL "$PID" || true
fi

rm -f "$PID_FILE"
echo "[✓] Сервер успешно остановлен."
