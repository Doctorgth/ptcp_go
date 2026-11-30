package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Doctorgth/ptcp_go"
)

type Config struct {
	Host                  string `json:"host"`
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

func handleClient(session *aptcp.Socket) {
	defer session.Close()

	sessionHex := fmt.Sprintf("%x", session.SessionID())
	log.Printf("[Сервер] Новая сессия: %s\n", sessionHex)

	for {
		data, err := session.Recv(4096)
		if err != nil {
			if errors.Is(err, io.EOF) {
				log.Printf("[Сервер] Сессия %s закрыта клиентом.\n", sessionHex)
			} else {
				log.Printf("[Сервер] Ошибка сессии %s: %v\n", sessionHex, err)
			}
			return
		}

		receiveTime := time.Now().Format("2006-01-02 15:04:05")
		msgText := string(data)
		log.Printf("[Сервер] [%s] Получено от %s: %s\n", receiveTime, sessionHex, msgText)

		// Формируем ответ: время, текст и подтверждение
		reply := fmt.Sprintf("[%s] Получено: \"%s\" — сообщение получено", receiveTime, msgText)

		if _, err := session.Send([]byte(reply)); err != nil {
			log.Printf("[Сервер] Ошибка отправки ответа в %s: %v\n", sessionHex, err)
			return
		}
	}
}

func main() {
	configPath := "config.json"
	if len(os.Args) > 1 {
		configPath = os.Args[1]
	}

	cfg, err := loadConfig(configPath)
	if err != nil {
		log.Fatalf("[Сервер] Ошибка загрузки конфига: %v", err)
	}

	timeout := time.Duration(cfg.SessionTimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = 30 * time.Second
	}

	srv := aptcp.NewServer(cfg.Host, cfg.Port, timeout, nil)
	if err := srv.Start(); err != nil {
		log.Fatalf("[Сервер] Не удалось запустить сервер: %v", err)
	}
	defer srv.Close()

	log.Printf("[Сервер] APTCP-сервер слушает на %s:%d (таймаут сессии: %v)\n", cfg.Host, cfg.Port, timeout)

	// Обработка сигналов остановки процесса
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM)

	go func() {
		<-sigChan
		log.Println("[Сервер] Получен сигнал завершения. Остановка сервера...")
		srv.Close()
		os.Exit(0)
	}()

	for {
		session, err := srv.Accept()
		if err != nil {
			if errors.Is(err, aptcp.ErrServerClosed) {
				log.Println("[Сервер] Листенер закрыт.")
				return
			}
			log.Printf("[Сервер] Ошибка Accept: %v\n", err)
			continue
		}

		go handleClient(session)
	}
}
