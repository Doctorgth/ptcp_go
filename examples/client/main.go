package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/Doctorgth/ptcp_go"
)

type Config struct {
	TargetIP              string `json:"target_ip"`
	Port                  int    `json:"port"`
	SessionTimeoutSeconds int    `json:"session_timeout_seconds"`
}

func loadConfig(path string) (*Config, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	var cfg Config
	decoder := json.NewDecoder(file)
	if err := decoder.Decode(&cfg); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func main() {
	configPath := "config.json"
	if len(os.Args) > 1 {
		configPath = os.Args[1]
	}

	cfg, err := loadConfig(configPath)
	if err != nil {
		log.Fatalf("[Клиент] Ошибка чтения конфигурации (%s): %v", configPath, err)
	}

	timeout := time.Duration(cfg.SessionTimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = 30 * time.Second
	}

	fmt.Printf("[Клиент] Подключение к %s:%d...\n", cfg.TargetIP, cfg.Port)

	client, err := aptcp.NewClient(cfg.TargetIP, cfg.Port, timeout, nil)
	if err != nil {
		log.Fatalf("[Клиент] Не удалось инициализировать сокет: %v", err)
	}

	if err := client.Connect(); err != nil {
		log.Fatalf("[Клиент] Ошибка подключения: %v", err)
	}
	defer client.Close()

	fmt.Printf("[Клиент] Соединение установлено! Session ID: %x\n", client.SessionID())
	fmt.Println("Введите сообщение и нажмите Enter (для выхода введите 'exit' или 'quit'):")

	// Перехват сигналов завершения
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigChan
		fmt.Println("\n[Клиент] Завершение работы...")
		_ = client.Close()
		os.Exit(0)
	}()

	scanner := bufio.NewScanner(os.Stdin)

	for {
		fmt.Print("> ")
		if !scanner.Scan() {
			break
		}

		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}

		if line == "exit" || line == "quit" {
			fmt.Println("[Клиент] Закрытие сессии...")
			break
		}

		// Отправка сообщения (поддерживает UTF-8 кириллицу)
		ok, err := client.Send([]byte(line))
		if !ok || err != nil {
			fmt.Printf("[Клиент] Ошибка отправки: %v\n", err)
			break
		}

		// Получение ответа от сервера
		resp, err := client.Recv(4096)
		if err != nil {
			if errors.Is(err, io.EOF) {
				fmt.Println("[Клиент] Сервер закрыл соединение.")
			} else {
				fmt.Printf("[Клиент] Ошибка чтения ответа: %v\n", err)
			}
			break
		}

		fmt.Printf("< %s\n", string(resp))
	}

	if err := scanner.Err(); err != nil {
		fmt.Printf("[Клиент] Ошибка ввода: %v\n", err)
	}
}
