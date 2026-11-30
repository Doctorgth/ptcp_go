package main

import (
	"fmt"
	"io"
	"log"
	"net"
	"time"

	"github.com/Doctorgth/ptcp_go"
)

func main() {
	// 1. Запускаем сервер на случайном свободном порту (0)
	srv := aptcp.NewServer("127.0.0.1", 0, 10*time.Second, nil)
	if err := srv.Start(); err != nil {
		log.Fatal(err)
	}
	defer srv.Close()

	port := srv.Addr().(*net.TCPAddr).Port
	fmt.Printf("Сервер запущен на 127.0.0.1:%d\n", port)

	// Запускаем обработчик входящих сессий
	serverDone := make(chan struct{})
	go func() {
		defer close(serverDone)

		sock, err := srv.Accept()
		if err != nil {
			log.Println("Accept error:", err)
			return
		}
		defer sock.Close()

		fmt.Printf("[Сервер] Новая сессия: %x\n", sock.SessionID())

		for {
			data, err := sock.Recv(1024)
			if err != nil {
				if err == io.EOF {
					fmt.Println("[Сервер] Клиент корректно закрыл соединение.")
				} else {
					fmt.Println("[Сервер] Ошибка чтения:", err)
				}
				return
			}
			fmt.Printf("[Сервер] Получил: %q\n", string(data))

			// Отправляем ответ клиенту
			_, _ = sock.Send([]byte("echo: " + string(data)))
		}
	}()

	// 2. Подключаемся клиентом
	client, err := aptcp.NewClient("127.0.0.1", port, 10*time.Second, nil)
	if err != nil {
		log.Fatal(err)
	}
	if err := client.Connect(); err != nil {
		log.Fatal(err)
	}
	fmt.Printf("[Клиент] Подключен! Состояние: %s, Сессия: %x\n", client.State(), client.SessionID())

	// 3. Обычная отправка сообщения
	_, _ = client.Send([]byte("Сообщение 1 (до обрыва)"))
	reply, err := client.Recv(1024)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("[Клиент] Ответ сервера: %q\n", string(reply))

	// 4. Эмулируем обрыв физического TCP-соединения
	fmt.Println("\n--- Эмулируем обрыв сети ---")
	client.SimulateDisconnect()
	fmt.Printf("[Клиент] Состояние после обрыва: %s\n", client.State())

	// Отправляем данные, пока сети нет — они безопасно лягут в буфер
	_, _ = client.Send([]byte("Сообщение 2 (отправлено в оффлайне)"))

	// Ждём пока клиент автоматически переподключится и дошлёт буфер
	reply2, err := client.Recv(1024)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("[Клиент] После авто-реконнекта! Ответ сервера: %q\n", string(reply2))

	// 5. Корректно закрываем клиентский сокет
	fmt.Println("\n--- Закрытие сокета ---")
	if err := client.Close(); err != nil {
		log.Fatal(err)
	}
	<-serverDone
	fmt.Println("Готово!")
}
