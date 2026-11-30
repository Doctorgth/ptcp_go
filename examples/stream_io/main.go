package main

import (
	"bufio"
	"fmt"
	"log"
	"net"
	"time"

	"github.com/Doctorgth/ptcp_go"
)

// Демонстрация использования aptcp.Socket и aptcp.Client как стандартного io.ReadWriteCloser.
func main() {
	srv := aptcp.NewServer("127.0.0.1", 0, 10*time.Second, nil)
	if err := srv.Start(); err != nil {
		log.Fatal(err)
	}
	defer srv.Close()

	port := srv.Addr().(*net.TCPAddr).Port

	go func() {
		sock, err := srv.Accept()
		if err != nil {
			return
		}
		defer sock.Close()

		// Оборачиваем aptcp.Socket в обычный bufio.Reader
		reader := bufio.NewReader(sock)
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				return
			}
			fmt.Printf("[Сервер] Прочитал строку: %s", line)
			// Пишем обратно через стандартный fmt.Fprintf
			_, _ = fmt.Fprintf(sock, "OK: %s", line)
		}
	}()

	client, err := aptcp.NewClient("127.0.0.1", port, 10*time.Second, nil)
	if err != nil {
		log.Fatal(err)
	}
	if err := client.Connect(); err != nil {
		log.Fatal(err)
	}
	defer client.Close()

	// Отправляем строки через fmt.Fprintln (использует client.Write)
	_, _ = fmt.Fprintln(client, "Первая строка")
	_, _ = fmt.Fprintln(client, "Вторая строка")

	clientReader := bufio.NewReader(client)
	for i := 0; i < 2; i++ {
		resp, err := clientReader.ReadString('\n')
		if err != nil {
			log.Fatal(err)
		}
		fmt.Printf("[Клиент] Ответ: %s", resp)
	}
}
