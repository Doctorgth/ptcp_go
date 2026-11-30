package main

import (
	"bufio"
	"flag"
	"fmt"
	"log"
	"os"
	"strings"
	"time"

	"github.com/Doctorgth/ptcp_go"
)

func main() {
	host := flag.String("host", "127.0.0.1", "Server host")
	port := flag.Int("port", 8888, "Server port")
	timeout := flag.Duration("timeout", 120*time.Second, "Session timeout")
	flag.Parse()

	fmt.Printf("Connecting to APTCP Server %s:%d...\n", *host, *port)

	client, err := aptcp.NewClient(*host, *port, *timeout, nil)
	if err != nil {
		log.Fatalf("Failed to create client: %v", err)
	}

	if err := client.Connect(); err != nil {
		log.Fatalf("Failed to connect: %v", err)
	}
	defer func() {
		_ = client.Close()
		fmt.Println("Socket closed.")
	}()

	fmt.Println("Connection established! Type your message and press Enter (or 'quit' to exit):")

	scanner := bufio.NewScanner(os.Stdin)
	for scanner.Scan() {
		msg := strings.TrimSpace(scanner.Text())
		if strings.EqualFold(msg, "quit") {
			break
		}
		if msg == "" {
			continue
		}

		ok, err := client.Send([]byte(msg))
		if ok && err == nil {
			fmt.Println("[+] Data pushed to send buffer.")
		} else {
			fmt.Printf("[-] Failed to send (%v).\n", err)
			break
		}
	}
}
