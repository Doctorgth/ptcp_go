**Disclaimer:** This document includes an English translation alongside the primary Russian documentation. While care was taken to maintain consistency, the Russian version remains the primary reference.

---

# ptcp_go — Go Implementation of the APTCP Protocol

The `ptcp_go` library (package `aptcp`) is an idiomatic, concurrency-safe Go implementation of the **APTCP** session-layer protocol (running on top of standard transport TCP and optionally TLS).

The **APTCP** protocol is designed to ensure logical connection persistence during short-term network disruptions, interface handovers (Wi-Fi to LTE), or IP address changes.

> **Reference & Terminology Note:**
> * The network protocol itself is called **APTCP** (see [`SPECIFICATION.md`](SPECIFICATION.md)).
> * Reference Python implementation (`aioptcp`): https://github.com/Doctorgth/PTCP
> * This repository provides the Go library (`github.com/Doctorgth/ptcp_go`), importing package `aptcp`.

---

## Architecture and Features

* **Transparency for Application Code:** When a physical TCP connection drops, the logical socket transitions into `StateDisconnectedWaiting`. Outgoing data is buffered, and `Recv()`/`Read()` block without returning spurious disconnect errors. Once the connection is re-established, the APTCP session automatically resumes without any data loss or duplication.
* **Built-in Flow Control & Backpressure:** Retransmission and receive buffer limits prevent uncontrolled RAM consumption. `Send()`/`Write()` automatically block when the retransmission buffer limit is reached, and reading from the underlying socket pauses when the receive buffer is full.
* **Standard Go Interfaces:** `*aptcp.Socket` and `*aptcp.Client` implement `io.ReadWriteCloser`, so they work seamlessly with `bufio`, `io.Copy`, `fmt.Fprintln`, etc., alongside explicit `Send()` / `Recv()` methods.
* **Secure Session Resumption:** Session resumption uses a mutual 3-way Challenge-Response handshake (`RESUME_INIT` $\rightarrow$ `RESUME_CHALLENGE` $\rightarrow$ `RESUME_RESPONSE` $\rightarrow$ `RESUME_ACK`) with HMAC-SHA256 signatures derived from a Diffie-Hellman shared secret (2048-bit MODP Group, RFC 3526).
* **Authenticated Graceful Shutdown:** The `CLOSE` frame carries a session-bound HMAC-SHA256 signature, preventing MitM attackers from injecting unauthorized teardown frames.
* **Native TLS Support:** Pass any standard `*tls.Config` to `NewClient` or `NewServer` to encrypt the underlying transport.

---

## Installation

```bash
go get github.com/Doctorgth/ptcp_go
```

Import in your Go code:

```go
import "github.com/Doctorgth/ptcp_go"
// or with explicit package alias:
// import aptcp "github.com/Doctorgth/ptcp_go"
```

---

## Quick Start Guide

### 1. Running an APTCP Server

```go
package main

import (
	"errors"
	"fmt"
	"io"
	"log"
	"time"

	"github.com/Doctorgth/ptcp_go"
)

func handleClient(session *aptcp.Socket) {
	defer session.Close()
	fmt.Printf("[Server] APTCP session %x established.\n", session.SessionID())

	for {
		data, err := session.Recv(1024)
		if err != nil {
			if errors.Is(err, io.EOF) {
				fmt.Printf("[Server] Session %x closed gracefully by client.\n", session.SessionID())
			} else {
				fmt.Printf("[Server] Error in session %x: %v\n", session.SessionID(), err)
			}
			return
		}

		fmt.Printf("[Server] Received: %s\n", string(data))
		_, _ = session.Send(append([]byte("Echo: "), data...))
	}
}

func main() {
	srv := aptcp.NewServer("127.0.0.1", 8888, 30*time.Second, nil)
	if err := srv.Start(); err != nil {
		log.Fatal(err)
	}
	defer srv.Close()

	fmt.Println("[Server] APTCP server started, waiting for connections...")
	for {
		session, err := srv.Accept()
		if err != nil {
			if errors.Is(err, aptcp.ErrServerClosed) {
				return
			}
			log.Fatal(err)
		}
		go handleClient(session)
	}
}
```

### 2. Running an APTCP Client

```go
package main

import (
	"fmt"
	"log"
	"time"

	"github.com/Doctorgth/ptcp_go"
)

func main() {
	client, err := aptcp.NewClient("127.0.0.1", 8888, 30*time.Second, nil)
	if err != nil {
		log.Fatal(err)
	}

	if err := client.Connect(); err != nil {
		log.Fatalf("[Client] Connect failed: %v", err)
	}
	defer client.Close()

	fmt.Printf("[Client] Logical connection established. Session ID: %x\n", client.SessionID())

	for i := 1; i <= 5; i++ {
		msg := fmt.Sprintf("Message %d", i)
		if ok, err := client.Send([]byte(msg)); !ok || err != nil {
			log.Fatalf("[Client] Send error: %v", err)
		}

		resp, err := client.Recv(1024)
		if err != nil {
			log.Fatalf("[Client] Recv error: %v", err)
		}
		fmt.Printf("[Client] Server response: %s\n", string(resp))
		time.Sleep(2 * time.Second)
	}
}
```

---

## API Reference

### `aptcp.Socket`
The core logical socket struct, embedded in `Client` and returned by `Server.Accept()`. Implements `io.ReadWriteCloser`.

* **`State() State`**: Returns current state: `StateConnecting` (1), `StateEstablished` (2), `StateDisconnectedWaiting` (3), `StateResuming` (4), `StateClosed` (5).
* **`SessionID() []byte`**: 16-byte unique session ID.
* **`SessionKey() []byte`**: 32-byte Diffie-Hellman derived session key.
* **`Send(data []byte) (bool, error)` / `Write(p []byte) (int, error)`**: Reliably buffers and sends data. Blocks on backpressure if `RetransBufferSize() >= bufferSizeLimit`. Returns `ErrClosed` if closed.
* **`Recv(size int) ([]byte, error)` / `Read(p []byte) (int, error)`**: Reads from the inbound logical stream. Returns `(nil, io.EOF)` / `(0, io.EOF)` when the peer closes the session gracefully.
* **`Close() error`**: Sends an authenticated `CLOSE` frame, closes the underlying connection, wakes all blocked readers/writers, and cleans up session memory.
* **`SetBufferSizeLimit(limit int)`**: Sets the send/receive buffer limit (default: 5 MB). Pass `<= 0` for unlimited.
* **`IsTLS() bool`**: Reports whether the active transport uses TLS.

### `aptcp.Client`
* **`NewClient(host string, port int, timeout time.Duration, tlsConfig *tls.Config) (*Client, error)`**
* **`Connect() error` / `ConnectContext(ctx context.Context) error`**
* **`Close() error`**

### `aptcp.Server`
* **`NewServer(host string, port int, timeout time.Duration, tlsConfig *tls.Config) *Server`**
* **`Start() error`**: Starts listening and launches the background session garbage collector.
* **`Accept() (*Socket, error)` / `AcceptContext(ctx context.Context) (*Socket, error)`**
* **`Close() error`**

---

## AI Integration Guidelines

1. **Do not implement application-level reconnect logic.** Do not recreate `Client` or call `Connect()` again on network drops. Background reconnection and retransmission are automatic.
2. **Detect graceful close via `io.EOF`.** Check `errors.Is(err, io.EOF)` when calling `Recv()` or `Read()`.
3. **Spawn a goroutine per accepted session.** Call `srv.Accept()` in a loop and handle each `*aptcp.Socket` with `go handleClient(session)`.
4. **Always close sessions.** Use `defer session.Close()` in handlers to immediately free server session memory and file descriptors.
5. **TLS support.** Pass a standard `*tls.Config` to `NewClient` / `NewServer` when transport encryption is required.

---
---

# ptcp_go — Go-реализация протокола APTCP

Библиотека `ptcp_go` (пакет `aptcp`) — это потокобезопасная реализация сеансового протокола **APTCP** на языке Go (работающего поверх стандартного TCP и опционально TLS).

Протокол **APTCP** обеспечивает непрерывность логического соединения при кратковременных обрывах сети, переключениях между интерфейсами (Wi-Fi/LTE) или смене IP-адресов.

> **Ссылки и терминология:**
> * Спецификация протокола **APTCP**: [`SPECIFICATION.md`](SPECIFICATION.md).
> * Эталонная Python-реализация (`aioptcp`): https://github.com/Doctorgth/PTCP
> * Данный репозиторий содержит Go-библиотеку (`github.com/Doctorgth/ptcp_go`, имя пакета — `aptcp`).

---

## Архитектура и особенности

* **Прозрачность для прикладного кода:** При падении физического TCP-соединения логический сокет переходит в состояние `StateDisconnectedWaiting`. Исходящие данные буферизируются, а вызовы `Recv()`/`Read()` не падают с ошибками обрыва сети. После восстановления канала сессия автоматически возобновляется без потерь и дублирования данных.
* **Встроенный Flow Control и Backpressure:** Ограничение буфера переотправки (по умолчанию 5 МБ) защищает от бесконечного расхода ОЗУ. `Send()`/`Write()` автоматически блокируются при заполнении буфера до прихода `ACK`, а чтение из сокета приостанавливается, если приложение не забирает входящие данные.
* **Стандартные интерфейсы Go:** `*aptcp.Socket` и `*aptcp.Client` реализуют `io.ReadWriteCloser`, поэтому их можно напрямую использовать с `bufio`, `io.Copy`, `fmt.Fprintln` и другими инструментами стандартной библиотеки, а также через привычные методы `Send()` / `Recv()`.
* **Безопасность возобновления сессий:** Используется 3-этапное взаимное Challenge-Response рукопожатие (`RESUME_INIT` $\rightarrow$ `RESUME_CHALLENGE` $\rightarrow$ `RESUME_RESPONSE` $\rightarrow$ `RESUME_ACK`) с подписями HMAC-SHA256 на базе общего ключа Диффи-Хеллмана (2048-bit MODP Group, RFC 3526).
* **Авторизованное закрытие сокета:** Кадр `CLOSE` подписывается HMAC-SHA256, что защищает от подмены и принудительного сброса сессии через MitM-инъекцию.
* **Нативная поддержка TLS:** Достаточно передать настроенный `*tls.Config` в `NewClient` или `NewServer`.

---

## Установка и импорт

```bash
go get github.com/Doctorgth/ptcp_go
```

Подключение в коде:

```go
import "github.com/Doctorgth/ptcp_go"
```

---

## Пошаговое руководство: как открыть, использовать и закрыть сокет

### 1. Запуск APTCP-сервера и приём подключений

```go
package main

import (
	"errors"
	"fmt"
	"io"
	"log"
	"time"

	"github.com/Doctorgth/ptcp_go"
)

func handleClient(session *aptcp.Socket) {
	// Закрываем сокет при выходе из обработчика (отправит CLOSE и освободит память сервера)
	defer session.Close()

	fmt.Printf("[Сервер] Сессия %x установлена.\n", session.SessionID())

	for {
		// Читаем данные из логического сокета
		data, err := session.Recv(1024)
		if err != nil {
			if errors.Is(err, io.EOF) {
				fmt.Printf("[Сервер] Клиент %x штатно закрыл соединение.\n", session.SessionID())
			} else {
				fmt.Printf("[Сервер] Ошибка в сессии %x: %v\n", session.SessionID(), err)
			}
			return
		}

		fmt.Printf("[Сервер] Получено: %s\n", string(data))

		// Отправляем ответ клиенту
		_, _ = session.Send(append([]byte("Echo: "), data...))
	}
}

func main() {
	// Создаём сервер на 127.0.0.1:8888 с таймаутом удержания сессии 30 секунд (без TLS)
	srv := aptcp.NewServer("127.0.0.1", 8888, 30*time.Second, nil)
	if err := srv.Start(); err != nil {
		log.Fatal(err)
	}
	defer srv.Close()

	fmt.Println("[Сервер] APTCP-сервер запущен и ждёт подключений...")

	for {
		// Принимаем новое логическое подключение
		session, err := srv.Accept()
		if err != nil {
			if errors.Is(err, aptcp.ErrServerClosed) {
				return
			}
			log.Fatal(err)
		}
		// Запускаем обработку каждой сессии в отдельной горутине
		go handleClient(session)
	}
}
```

### 2. Открытие клиентского сокета, обмен данными и закрытие

```go
package main

import (
	"fmt"
	"log"
	"time"

	"github.com/Doctorgth/ptcp_go"
)

func main() {
	// 1. Создаём клиентский сокет (таймаут удержания сессии 30 секунд, без TLS)
	client, err := aptcp.NewClient("127.0.0.1", 8888, 30*time.Second, nil)
	if err != nil {
		log.Fatal(err)
	}

	// 2. Открываем соединение (TCP + Diffie-Hellman рукопожатие)
	if err := client.Connect(); err != nil {
		log.Fatalf("[Клиент] Ошибка подключения: %v", err)
	}

	// 3. Штатно закрываем сокет при завершении (отправит подписанный кадр CLOSE)
	defer client.Close()

	fmt.Printf("[Клиент] Подключен! ID сессии: %x\n", client.SessionID())

	// 4. Отправляем и читаем данные
	for i := 1; i <= 5; i++ {
		msg := fmt.Sprintf("Message %d", i)
		ok, err := client.Send([]byte(msg))
		if !ok || err != nil {
			log.Fatalf("[Клиент] Ошибка отправки: %v", err)
		}

		resp, err := client.Recv(1024)
		if err != nil {
			log.Fatalf("[Клиент] Ошибка чтения: %v", err)
		}
		fmt.Printf("[Клиент] Ответ сервера: %s\n", string(resp))
		time.Sleep(2 * time.Second)
	}
}
```

---

## Справочник по API (кратко)

### Открытие сокетов
* **Клиент:** `aptcp.NewClient(host, port, timeout, tlsConfig)` $\rightarrow$ `client.Connect()` или `client.ConnectContext(ctx)`.
* **Сервер:** `aptcp.NewServer(host, port, timeout, tlsConfig)` $\rightarrow$ `srv.Start()` $\rightarrow$ `srv.Accept()` / `srv.AcceptContext(ctx)`.

### Чтение и запись
* `sock.Send(data []byte) (bool, error)` / `sock.Write(p []byte) (int, error)` — буферизируют и отправляют данные; при обрыве связи данные сохраняются и уходят после авто-реконнекта.
* `sock.Recv(size int) ([]byte, error)` / `sock.Read(p []byte) (int, error)` — читают поток данных; при штатном закрытии удалённой стороной возвращают `io.EOF`.

### Закрытие сокета и сервера
* `sock.Close()` (или `client.Close()`) — отправляет подписанный кадр `CLOSE`, закрывает физический канал, переводит сокет в `StateClosed`, разблокирует все ожидающие вызовы `Recv`/`Send` и удаляет сессию из памяти сервера. Метод безопасен при повторном вызове.
* `srv.Close()` — останавливает листенер и фоновые воркеры сервера.

### Включение TLS
Передайте `*tls.Config` четвёртым аргументом в `NewServer` / `NewClient`:
```go
cert, _ := tls.LoadX509KeyPair("cert.pem", "key.pem")
srvTLS := &tls.Config{Certificates: []tls.Certificate{cert}}
srv := aptcp.NewServer("0.0.0.0", 8888, 30*time.Second, srvTLS)
```

### Диагностика
* `sock.State()` — `StateConnecting`, `StateEstablished`, `StateDisconnectedWaiting`, `StateResuming`, `StateClosed`.
* `sock.SessionID()` / `sock.SessionKey()` — идентификатор и ключ сессии.
* `sock.IsTLS()` — используется ли TLS поверх текущего канала.
* `sock.SetBufferSizeLimit(bytes)` — настройка лимита буфера (по умолчанию 5 МБ, `<= 0` отключает лимит).

---

## Примеры и запуск тестов

В репозитории доступны готовые примеры:

```bash
# Базовый пример: клиент, сервер и восстановление после обрыва связи
go run ./examples/basic_echo

# Работа через стандартный интерфейс io.ReadWriteCloser (bufio, fmt)
go run ./examples/stream_io

# Защищённое соединение с TLS
go run ./examples/tls_echo

# Консольные сервер и клиент
go run ./cmd/server -port 8888
go run ./cmd/client -host 127.0.0.1 -port 8888
```

Запуск полного набора тестов (включая `-race`):

```bash
go test -v -race ./...
```

На Windows можно также просто запустить `run_tests.bat`.

---

## Инструкции для ИИ (AI Integration Guidelines)

1. **Не реализуйте логику повторного подключения на уровне приложения.** При падении сети не нужно заново создавать `Client` и вызывать `Connect()` — библиотека сама восстановит соединение и переотправит потерянные данные.
2. **Определяйте закрытие сокета по `io.EOF`.** Проверяйте `errors.Is(err, io.EOF)` при вызове `Recv()` / `Read()`.
3. **Обрабатывайте каждую сессию в отдельной горутине.** Вызывайте `srv.Accept()` в цикле и передавайте `*aptcp.Socket` в `go handleClient(session)`.
4. **Освобождайте ресурсы.** Всегда вызывайте `defer session.Close()` в обработчиках.
5. **TLS:** Передавайте `*tls.Config` в `NewClient` и `NewServer` для шифрования прикладного трафика.