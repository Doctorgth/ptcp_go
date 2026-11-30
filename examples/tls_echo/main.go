package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"log"
	"math/big"
	"net"
	"time"

	"github.com/Doctorgth/ptcp_go"
)

func generateSelfSignedCert() (tls.Certificate, *x509.CertPool, error) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}, pool, nil
}

func main() {
	tlsCert, certPool, err := generateSelfSignedCert()
	if err != nil {
		log.Fatal(err)
	}

	srvTLS := &tls.Config{
		Certificates: []tls.Certificate{tlsCert},
		MinVersion:   tls.VersionTLS12,
	}
	clientTLS := &tls.Config{
		RootCAs:    certPool,
		ServerName: "127.0.0.1",
		MinVersion: tls.VersionTLS12,
	}

	srv := aptcp.NewServer("127.0.0.1", 0, 10*time.Second, srvTLS)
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

		data, err := sock.Recv(1024)
		if err != nil {
			return
		}
		fmt.Printf("[TLS-Сервер] (IsTLS=%v) Получено: %q\n", sock.IsTLS(), string(data))
		_, _ = sock.Send([]byte("Зашифрованный привет обратно!"))
	}()

	client, err := aptcp.NewClient("127.0.0.1", port, 10*time.Second, clientTLS)
	if err != nil {
		log.Fatal(err)
	}
	if err := client.Connect(); err != nil {
		log.Fatal(err)
	}
	defer client.Close()

	fmt.Printf("[TLS-Клиент] Подключен (IsTLS=%v)\n", client.IsTLS())
	_, _ = client.Send([]byte("Секретное сообщение поверх APTCP+TLS"))

	reply, err := client.Recv(1024)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("[TLS-Клиент] Ответ: %q\n", string(reply))
}
