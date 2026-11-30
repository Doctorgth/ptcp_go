package main

import (
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/Doctorgth/ptcp_go"
)

func writeToLog(logFile, sessionID string, data []byte) {
	timestamp := time.Now().Format("2006-01-02 15:04:05")
	var payload string
	if utf8.Valid(data) {
		payload = string(data)
	} else {
		payload = fmt.Sprintf("<binary data: %s>", hex.EncodeToString(data))
	}

	entry := fmt.Sprintf("[%s] [Session: %s] Payload: %s\n", timestamp, sessionID, payload)
	f, err := os.OpenFile(logFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err == nil {
		_, _ = f.WriteString(entry)
		_ = f.Close()
	}
	fmt.Print(entry)
}

func handleClient(sock *aptcp.Socket, logFile string) {
	defer sock.Close()
	sessHex := hex.EncodeToString(sock.SessionID())
	if len(sessHex) > 8 {
		sessHex = sessHex[:8]
	}
	log.Printf("Start handling logic for session %s...", sessHex)

	for {
		data, err := sock.Recv(1024)
		if err != nil {
			if errors.Is(err, io.EOF) {
				log.Printf("Session %s closed.", sessHex)
			} else {
				log.Printf("Error handling client %s: %v", sessHex, err)
			}
			return
		}
		writeToLog(logFile, sessHex, data)
	}
}

func main() {
	host := flag.String("host", "0.0.0.0", "Host to bind")
	port := flag.Int("port", 8888, "Port to bind")
	timeout := flag.Duration("timeout", 30*time.Second, "Session timeout")
	logFile := flag.String("log", "logs.txt", "Log file path")
	flag.Parse()

	srv := aptcp.NewServer(*host, *port, *timeout, nil)
	if err := srv.Start(); err != nil {
		log.Fatalf("Failed to start server: %v", err)
	}
	defer srv.Close()

	log.Printf("Server is up and waiting for connections... Logs will be written to %s", *logFile)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigCh
		log.Println("Server shutting down.")
		_ = srv.Close()
	}()

	for {
		sock, err := srv.Accept()
		if err != nil {
			if errors.Is(err, aptcp.ErrServerClosed) {
				return
			}
			log.Printf("Accept error: %v", err)
			return
		}
		go handleClient(sock, *logFile)
	}
}
