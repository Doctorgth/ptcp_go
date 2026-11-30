package aptcp

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"sync"
	"testing"
	"time"
)

func getFreePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to allocate free port: %v", err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func acceptWithTimeout(t *testing.T, srv *Server, d time.Duration) *Socket {
	t.Helper()
	type res struct {
		sock *Socket
		err  error
	}
	ch := make(chan res, 1)
	go func() {
		s, err := srv.Accept()
		ch <- res{s, err}
	}()
	select {
	case r := <-ch:
		if r.err != nil {
			t.Fatalf("server.Accept failed: %v", r.err)
		}
		return r.sock
	case <-time.After(d):
		t.Fatalf("server.Accept timed out after %v", d)
		return nil
	}
}

func recvWithTimeout(t *testing.T, sock *Socket, size int, d time.Duration) ([]byte, error) {
	t.Helper()
	type res struct {
		data []byte
		err  error
	}
	ch := make(chan res, 1)
	go func() {
		data, err := sock.Recv(size)
		ch <- res{data, err}
	}()
	select {
	case r := <-ch:
		return r.data, r.err
	case <-time.After(d):
		t.Fatalf("sock.Recv timed out after %v", d)
		return nil, nil
	}
}

func recvExactWithTimeout(t *testing.T, sock *Socket, total int, d time.Duration) []byte {
	t.Helper()
	deadline := time.Now().Add(d)
	var out []byte
	for len(out) < total {
		rem := time.Until(deadline)
		if rem <= 0 {
			t.Fatalf("recvExactWithTimeout timed out: got %d/%d bytes", len(out), total)
		}
		chunk, err := recvWithTimeout(t, sock, total-len(out), rem)
		if err != nil {
			t.Fatalf("recvExactWithTimeout failed: %v", err)
		}
		out = append(out, chunk...)
	}
	return out
}

func waitUntil(t *testing.T, d time.Duration, msg string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("condition timed out after %v: %s", d, msg)
}

func generateTestTLSCerts(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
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
		t.Fatalf("x509.CreateCertificate: %v", err)
	}

	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("x509.ParseCertificate: %v", err)
	}

	tlsCert := tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return tlsCert, pool
}

// Test 1: Handshake and Diffie-Hellman key exchange
func TestHandshakeAndDHKeyExchange(t *testing.T) {
	port := getFreePort(t)
	srv := NewServer("127.0.0.1", port, 5*time.Second, nil)
	if err := srv.Start(); err != nil {
		t.Fatalf("srv.Start: %v", err)
	}
	defer srv.Close()

	client, err := NewClient("127.0.0.1", port, 5*time.Second, nil)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if err := client.Connect(); err != nil {
		t.Fatalf("client.Connect: %v", err)
	}
	defer client.Close()

	srvSock := acceptWithTimeout(t, srv, 2*time.Second)
	defer srvSock.Close()

	if client.State() != StateEstablished {
		t.Fatalf("expected client ESTABLISHED, got %s", client.State())
	}
	if srvSock.State() != StateEstablished {
		t.Fatalf("expected server socket ESTABLISHED, got %s", srvSock.State())
	}
	if !bytes.Equal(client.SessionID(), srvSock.SessionID()) || len(client.SessionID()) != 16 {
		t.Fatalf("session ID mismatch or invalid length")
	}
	if !bytes.Equal(client.SessionKey(), srvSock.SessionKey()) || len(client.SessionKey()) != 32 {
		t.Fatalf("session key mismatch or invalid length")
	}
}

// Test 2: Data transfer and ACK buffer cleanup
func TestDataTransferAndAck(t *testing.T) {
	port := getFreePort(t)
	srv := NewServer("127.0.0.1", port, 5*time.Second, nil)
	if err := srv.Start(); err != nil {
		t.Fatalf("srv.Start: %v", err)
	}
	defer srv.Close()

	client, err := NewClient("127.0.0.1", port, 5*time.Second, nil)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if err := client.Connect(); err != nil {
		t.Fatalf("client.Connect: %v", err)
	}
	defer client.Close()

	srvSock := acceptWithTimeout(t, srv, 2*time.Second)
	defer srvSock.Close()

	payload := []byte("hello world")
	ok, err := client.Send(payload)
	if !ok || err != nil {
		t.Fatalf("client.Send failed: ok=%v err=%v", ok, err)
	}

	received := recvExactWithTimeout(t, srvSock, len(payload), 2*time.Second)
	if !bytes.Equal(received, payload) {
		t.Fatalf("expected %q, got %q", payload, received)
	}

	waitUntil(t, 2*time.Second, "client retrans_buffer should clear after ACK", func() bool {
		return client.RetransBufferLen() == 0 && client.RetransBufferSize() == 0
	})
}

// Test 3: Graceful immediate close
func TestCleanImmediateClose(t *testing.T) {
	port := getFreePort(t)
	srv := NewServer("127.0.0.1", port, 5*time.Second, nil)
	if err := srv.Start(); err != nil {
		t.Fatalf("srv.Start: %v", err)
	}
	defer srv.Close()

	client, err := NewClient("127.0.0.1", port, 5*time.Second, nil)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if err := client.Connect(); err != nil {
		t.Fatalf("client.Connect: %v", err)
	}
	srvSock := acceptWithTimeout(t, srv, 2*time.Second)
	defer srvSock.Close()

	if err := client.Close(); err != nil {
		t.Fatalf("client.Close: %v", err)
	}
	if client.State() != StateClosed {
		t.Fatalf("expected client CLOSED, got %s", client.State())
	}

	data, err := recvWithTimeout(t, srvSock, 1024, 1*time.Second)
	if !errors.Is(err, io.EOF) || len(data) != 0 {
		t.Fatalf("expected (nil, io.EOF), got (%v, %v)", data, err)
	}
	if srvSock.State() != StateClosed {
		t.Fatalf("expected server socket CLOSED, got %s", srvSock.State())
	}
}

// Test 4: Session resumption after physical disconnect
func TestSessionResumptionAfterDisconnect(t *testing.T) {
	port := getFreePort(t)
	srv := NewServer("127.0.0.1", port, 5*time.Second, nil)
	if err := srv.Start(); err != nil {
		t.Fatalf("srv.Start: %v", err)
	}
	defer srv.Close()

	client, err := NewClient("127.0.0.1", port, 5*time.Second, nil)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if err := client.Connect(); err != nil {
		t.Fatalf("client.Connect: %v", err)
	}
	defer client.Close()

	srvSock := acceptWithTimeout(t, srv, 2*time.Second)
	defer srvSock.Close()

	client.SimulateDisconnect()
	if client.State() != StateDisconnectedWaiting {
		t.Fatalf("expected DISCONNECTED_WAITING, got %s", client.State())
	}

	offlinePayload := []byte("saved in offline")
	ok, err := client.Send(offlinePayload)
	if !ok || err != nil {
		t.Fatalf("offline client.Send failed: %v", err)
	}
	if client.RetransBufferLen() != 1 {
		t.Fatalf("expected 1 buffered packet, got %d", client.RetransBufferLen())
	}

	waitUntil(t, 5*time.Second, "client should resume session", func() bool {
		return client.State() == StateEstablished
	})

	received := recvExactWithTimeout(t, srvSock, len(offlinePayload), 2*time.Second)
	if !bytes.Equal(received, offlinePayload) {
		t.Fatalf("expected %q, got %q", offlinePayload, received)
	}

	waitUntil(t, 2*time.Second, "retrans buffer should empty after resume ACK", func() bool {
		return client.RetransBufferLen() == 0
	})
}

// Test 5: Backpressure buffer limit
func TestBackpressureBufferLimit(t *testing.T) {
	port := getFreePort(t)
	srv := NewServer("127.0.0.1", port, 5*time.Second, nil)
	if err := srv.Start(); err != nil {
		t.Fatalf("srv.Start: %v", err)
	}
	defer srv.Close()

	client, err := NewClient("127.0.0.1", port, 5*time.Second, nil)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	client.SetBufferSizeLimit(10)
	if err := client.Connect(); err != nil {
		t.Fatalf("client.Connect: %v", err)
	}
	defer client.Close()

	srvSock := acceptWithTimeout(t, srv, 2*time.Second)
	defer srvSock.Close()

	// Point client to a dead port and force disconnect so reconnect fails during backpressure check.
	client.SetPort(getFreePort(t))
	client.SimulateDisconnect()

	if ok, err := client.Send([]byte("123456")); !ok || err != nil {
		t.Fatalf("first send failed: %v", err)
	}
	if ok, err := client.Send([]byte("789012")); !ok || err != nil {
		t.Fatalf("second send failed: %v", err)
	}

	blockedDone := make(chan bool, 1)
	go func() {
		ok, err := client.Send([]byte("blocked"))
		blockedDone <- (ok && err == nil)
	}()

	select {
	case <-blockedDone:
		t.Fatalf("Send() did not block when buffer exceeded limit")
	case <-time.After(500 * time.Millisecond):
	}

	// Restore valid server port and let client reconnect
	client.SetPort(port)
	waitUntil(t, 5*time.Second, "client should reconnect", func() bool {
		return client.State() == StateEstablished
	})

	d1 := recvExactWithTimeout(t, srvSock, 6, 2*time.Second)
	d2 := recvExactWithTimeout(t, srvSock, 6, 2*time.Second)
	if string(d1) != "123456" || string(d2) != "789012" {
		t.Fatalf("unexpected initial data: %q, %q", d1, d2)
	}

	select {
	case ok := <-blockedDone:
		if !ok {
			t.Fatalf("blocked Send returned false")
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("blocked Send did not unblock after ACK")
	}

	d3 := recvExactWithTimeout(t, srvSock, 7, 2*time.Second)
	if string(d3) != "blocked" {
		t.Fatalf("expected 'blocked', got %q", d3)
	}
}

// Test 6: Server garbage collector for timed-out disconnected sessions
func TestServerGarbageCollector(t *testing.T) {
	port := getFreePort(t)
	srv := NewServer("127.0.0.1", port, 1*time.Second, nil)
	if err := srv.Start(); err != nil {
		t.Fatalf("srv.Start: %v", err)
	}
	defer srv.Close()

	client, err := NewClient("127.0.0.1", port, 1*time.Second, nil)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if err := client.Connect(); err != nil {
		t.Fatalf("client.Connect: %v", err)
	}

	srvSock := acceptWithTimeout(t, srv, 2*time.Second)
	defer srvSock.Close()

	sessID := srvSock.SessionID()
	if !srv.HasSession(sessID) {
		t.Fatalf("session not registered on server")
	}

	// Crash client abruptly without sending CLOSE frame
	client.SimulateDisconnect()
	_ = client.Close()

	waitUntil(t, 6*time.Second, "GC should remove timed-out session", func() bool {
		return !srv.HasSession(sessID) && srvSock.State() == StateClosed
	})
}

// Test 7: Malformed / truncated frame boundaries during handshake
func TestMalformedFrameBoundaries(t *testing.T) {
	port := getFreePort(t)
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	defer ln.Close()

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 4+1+256)
		_, _ = io.ReadFull(conn, buf)
		// Send truncated HANDSHAKE_ACK (length 50 instead of 273)
		bad := packFrame(FrameHandshakeAck, bytes.Repeat([]byte("A"), 49))
		_, _ = conn.Write(bad)
	}()

	client, err := NewClient("127.0.0.1", port, 2*time.Second, nil)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer client.Close()

	if err := client.Connect(); err == nil {
		t.Fatalf("expected Connect() to fail on malformed HANDSHAKE_ACK")
	}
	if client.State() != StateClosed {
		t.Fatalf("expected client CLOSED, got %s", client.State())
	}
	if client.HasConn() {
		t.Fatalf("expected client conn to be nil")
	}
}

// Test 8: Strict in-order delivery and deduplication
func TestStrictInOrderAndDeduplication(t *testing.T) {
	port := getFreePort(t)
	srv := NewServer("127.0.0.1", port, 5*time.Second, nil)
	if err := srv.Start(); err != nil {
		t.Fatalf("srv.Start: %v", err)
	}
	defer srv.Close()

	client, err := NewClient("127.0.0.1", port, 5*time.Second, nil)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if err := client.Connect(); err != nil {
		t.Fatalf("client.Connect: %v", err)
	}
	defer client.Close()

	srvSock := acceptWithTimeout(t, srv, 2*time.Second)
	defer srvSock.Close()

	makeData := func(seq uint64, body string) []byte {
		b := make([]byte, 8+len(body))
		binary.BigEndian.PutUint64(b[:8], seq)
		copy(b[8:], body)
		return b
	}

	client.SendFrame(FrameData, makeData(1, "packet_1"))
	client.SendFrame(FrameData, makeData(1, "duplicate_1"))
	client.SendFrame(FrameData, makeData(3, "gap_3"))
	client.SendFrame(FrameData, makeData(2, "packet_2"))

	expected := []byte("packet_1packet_2")
	received := recvExactWithTimeout(t, srvSock, len(expected), 2*time.Second)
	if !bytes.Equal(received, expected) {
		t.Fatalf("expected %q, got %q", expected, received)
	}

	time.Sleep(100 * time.Millisecond)
	if srvSock.AppRecvBufferLen() != 0 {
		t.Fatalf("expected empty recv buffer, got %d bytes", srvSock.AppRecvBufferLen())
	}
}

// Test 9: Server closes connection immediately on unsupported first frame
func TestServerUnsupportedFirstFrameLeakPrevention(t *testing.T) {
	port := getFreePort(t)
	srv := NewServer("127.0.0.1", port, 5*time.Second, nil)
	if err := srv.Start(); err != nil {
		t.Fatalf("srv.Start: %v", err)
	}
	defer srv.Close()

	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 2*time.Second)
	if err != nil {
		t.Fatalf("net.DialTimeout: %v", err)
	}
	defer conn.Close()

	var ackPayload [8]byte
	binary.BigEndian.PutUint64(ackPayload[:], 999)
	if _, err := conn.Write(packFrame(FrameAck, ackPayload[:])); err != nil {
		t.Fatalf("conn.Write: %v", err)
	}

	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 1024)
	n, err := conn.Read(buf)
	if n != 0 || err == nil {
		t.Fatalf("expected immediate EOF from server, got n=%d err=%v", n, err)
	}
}

// Test 10: Server immediately cleans session memory on graceful close
func TestServerMemoryLeakOnGracefulClose(t *testing.T) {
	port := getFreePort(t)
	srv := NewServer("127.0.0.1", port, 5*time.Second, nil)
	if err := srv.Start(); err != nil {
		t.Fatalf("srv.Start: %v", err)
	}
	defer srv.Close()

	client, err := NewClient("127.0.0.1", port, 5*time.Second, nil)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if err := client.Connect(); err != nil {
		t.Fatalf("client.Connect: %v", err)
	}
	srvSock := acceptWithTimeout(t, srv, 2*time.Second)
	defer srvSock.Close()

	sessID := srvSock.SessionID()
	if !srv.HasSession(sessID) {
		t.Fatalf("expected session in server registry")
	}

	if err := client.Close(); err != nil {
		t.Fatalf("client.Close: %v", err)
	}

	waitUntil(t, 2*time.Second, "server should remove session immediately on CLOSE", func() bool {
		return !srv.HasSession(sessID)
	})
}

// Test 11: Concurrency safety under parallel Send calls
func TestParallelSendsConcurrency(t *testing.T) {
	port := getFreePort(t)
	srv := NewServer("127.0.0.1", port, 5*time.Second, nil)
	if err := srv.Start(); err != nil {
		t.Fatalf("srv.Start: %v", err)
	}
	defer srv.Close()

	client, err := NewClient("127.0.0.1", port, 5*time.Second, nil)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if err := client.Connect(); err != nil {
		t.Fatalf("client.Connect: %v", err)
	}
	defer client.Close()

	srvSock := acceptWithTimeout(t, srv, 2*time.Second)
	defer srvSock.Close()

	const numTasks = 50
	payloads := make([][]byte, numTasks)
	totalSize := 0
	for i := 0; i < numTasks; i++ {
		payloads[i] = []byte(fmt.Sprintf("payload_data_chunk_%d", i))
		totalSize += len(payloads[i])
	}

	var wg sync.WaitGroup
	errs := make(chan error, numTasks)
	for _, p := range payloads {
		wg.Add(1)
		go func(data []byte) {
			defer wg.Done()
			ok, err := client.Send(data)
			if !ok || err != nil {
				errs <- fmt.Errorf("Send failed: ok=%v err=%v", ok, err)
			}
		}(p)
	}
	wg.Wait()
	close(errs)

	for err := range errs {
		t.Fatal(err)
	}

	received := recvExactWithTimeout(t, srvSock, totalSize, 3*time.Second)
	if len(received) != totalSize {
		t.Fatalf("expected %d bytes, got %d", totalSize, len(received))
	}

	for _, p := range payloads {
		if !bytes.Contains(received, p) {
			t.Fatalf("missing payload chunk %q in received stream", p)
		}
	}

	waitUntil(t, 2*time.Second, "client retrans buffer should be cleared", func() bool {
		return client.RetransBufferLen() == 0
	})
}

// Test 12: TLS handshake and encrypted data transfer
func TestTLSHandshakeAndDataTransfer(t *testing.T) {
	tlsCert, certPool := generateTestTLSCerts(t)
	port := getFreePort(t)

	srvTLS := &tls.Config{
		Certificates: []tls.Certificate{tlsCert},
		MinVersion:   tls.VersionTLS12,
	}
	clientTLS := &tls.Config{
		RootCAs:    certPool,
		ServerName: "127.0.0.1",
		MinVersion: tls.VersionTLS12,
	}

	srv := NewServer("127.0.0.1", port, 5*time.Second, srvTLS)
	if err := srv.Start(); err != nil {
		t.Fatalf("srv.Start: %v", err)
	}
	defer srv.Close()

	client, err := NewClient("127.0.0.1", port, 5*time.Second, clientTLS)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if err := client.Connect(); err != nil {
		t.Fatalf("client.Connect: %v", err)
	}
	defer client.Close()

	srvSock := acceptWithTimeout(t, srv, 2*time.Second)
	defer srvSock.Close()

	if client.State() != StateEstablished || srvSock.State() != StateEstablished {
		t.Fatalf("expected both sockets ESTABLISHED")
	}
	if !client.IsTLS() || !srvSock.IsTLS() {
		t.Fatalf("expected underlying connections to use TLS")
	}

	payload := []byte("encrypted secure data transfer")
	if ok, err := client.Send(payload); !ok || err != nil {
		t.Fatalf("client.Send: ok=%v err=%v", ok, err)
	}

	received := recvExactWithTimeout(t, srvSock, len(payload), 2*time.Second)
	if !bytes.Equal(received, payload) {
		t.Fatalf("expected %q, got %q", payload, received)
	}
}

// Test 13: TLS client connecting to plain TCP server must fail
func TestTLSMismatchFails(t *testing.T) {
	port := getFreePort(t)
	srv := NewServer("127.0.0.1", port, 5*time.Second, nil)
	if err := srv.Start(); err != nil {
		t.Fatalf("srv.Start: %v", err)
	}
	defer srv.Close()

	clientTLS := &tls.Config{
		InsecureSkipVerify: true,
	}
	client, err := NewClient("127.0.0.1", port, 2*time.Second, clientTLS)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer client.Close()

	if err := client.Connect(); err == nil {
		t.Fatalf("expected TLS client -> plain server Connect() to fail")
	}
}

// Test 14: TLS client rejecting untrusted server certificate
func TestTLSUntrustedCertFails(t *testing.T) {
	tlsCert, _ := generateTestTLSCerts(t)
	port := getFreePort(t)

	srvTLS := &tls.Config{
		Certificates: []tls.Certificate{tlsCert},
	}
	// Default client TLS config without custom RootCAs
	clientTLS := &tls.Config{
		ServerName: "127.0.0.1",
	}

	srv := NewServer("127.0.0.1", port, 5*time.Second, srvTLS)
	if err := srv.Start(); err != nil {
		t.Fatalf("srv.Start: %v", err)
	}
	defer srv.Close()

	client, err := NewClient("127.0.0.1", port, 2*time.Second, clientTLS)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer client.Close()

	if err := client.Connect(); err == nil {
		t.Fatalf("expected untrusted cert Connect() to fail")
	}
}

// Test 15: SetBufferSizeLimit(0) must disable limit (unlimited) instead of deadlocking Send or readLoop
func TestSetBufferSizeLimitZeroNoDeadlock(t *testing.T) {
	port := getFreePort(t)
	srv := NewServer("127.0.0.1", port, 5*time.Second, nil)
	if err := srv.Start(); err != nil {
		t.Fatalf("srv.Start: %v", err)
	}
	defer srv.Close()

	client, err := NewClient("127.0.0.1", port, 5*time.Second, nil)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	client.SetBufferSizeLimit(0)
	if err := client.Connect(); err != nil {
		t.Fatalf("client.Connect: %v", err)
	}
	defer client.Close()

	srvSock := acceptWithTimeout(t, srv, 2*time.Second)
	defer srvSock.Close()
	srvSock.SetBufferSizeLimit(0)

	done := make(chan error, 1)
	go func() {
		for i := 0; i < 5; i++ {
			if ok, err := client.Send([]byte("msg_unlimited_")); !ok || err != nil {
				done <- fmt.Errorf("Send %d failed: ok=%v err=%v", i, ok, err)
				return
			}
		}
		done <- nil
	}()

	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("Send deadlocked with SetBufferSizeLimit(0)")
	}

	expected := bytes.Repeat([]byte("msg_unlimited_"), 5)
	got := recvExactWithTimeout(t, srvSock, len(expected), 2*time.Second)
	if !bytes.Equal(got, expected) {
		t.Fatalf("unexpected received payload")
	}
}

// Test 16: Empty Send/Write must be a no-op without consuming sequence numbers
func TestEmptySendAndWrite(t *testing.T) {
	port := getFreePort(t)
	srv := NewServer("127.0.0.1", port, 5*time.Second, nil)
	if err := srv.Start(); err != nil {
		t.Fatalf("srv.Start: %v", err)
	}
	defer srv.Close()

	client, err := NewClient("127.0.0.1", port, 5*time.Second, nil)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if err := client.Connect(); err != nil {
		t.Fatalf("client.Connect: %v", err)
	}
	defer client.Close()

	srvSock := acceptWithTimeout(t, srv, 2*time.Second)
	defer srvSock.Close()

	if ok, err := client.Send(nil); !ok || err != nil {
		t.Fatalf("Send(nil) failed: ok=%v err=%v", ok, err)
	}
	if ok, err := client.Send([]byte{}); !ok || err != nil {
		t.Fatalf("Send(empty) failed: ok=%v err=%v", ok, err)
	}
	if n, err := client.Write([]byte{}); n != 0 || err != nil {
		t.Fatalf("Write(empty) failed: n=%d err=%v", n, err)
	}
	if client.SendSeq() != 0 {
		t.Fatalf("expected SendSeq=0 after empty sends, got %d", client.SendSeq())
	}

	payload := []byte("real data")
	if ok, err := client.Send(payload); !ok || err != nil {
		t.Fatalf("Send(payload) failed: ok=%v err=%v", ok, err)
	}
	got := recvExactWithTimeout(t, srvSock, len(payload), 2*time.Second)
	if !bytes.Equal(got, payload) {
		t.Fatalf("expected %q, got %q", payload, got)
	}
}

// Test 17: Payloads larger than maxFrameSize (>64 MB) must be chunked cleanly without disconnect loops
func TestLargePayloadChunkingOverMaxFrameSize(t *testing.T) {
	port := getFreePort(t)
	srv := NewServer("127.0.0.1", port, 10*time.Second, nil)
	if err := srv.Start(); err != nil {
		t.Fatalf("srv.Start: %v", err)
	}
	defer srv.Close()

	client, err := NewClient("127.0.0.1", port, 10*time.Second, nil)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if err := client.Connect(); err != nil {
		t.Fatalf("client.Connect: %v", err)
	}
	defer client.Close()

	srvSock := acceptWithTimeout(t, srv, 2*time.Second)
	defer srvSock.Close()

	totalSize := maxFrameSize + 1024
	payload := make([]byte, totalSize)
	for i := range payload {
		payload[i] = byte(i)
	}

	sendErr := make(chan error, 1)
	go func() {
		ok, err := client.Send(payload)
		if !ok || err != nil {
			sendErr <- fmt.Errorf("Send failed: ok=%v err=%v", ok, err)
			return
		}
		sendErr <- nil
	}()

	got := recvExactWithTimeout(t, srvSock, totalSize, 10*time.Second)
	if err := <-sendErr; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("large payload mismatch")
	}
	if client.SendSeq() < 2 {
		t.Fatalf("expected payload > maxFrameSize to be split into >= 2 chunks, got %d", client.SendSeq())
	}
}

// Test 18: Server must reject degenerate DH public keys (0 or 1)
func TestInvalidDHPublicKeyRejected(t *testing.T) {
	port := getFreePort(t)
	srv := NewServer("127.0.0.1", port, 5*time.Second, nil)
	if err := srv.Start(); err != nil {
		t.Fatalf("srv.Start: %v", err)
	}
	defer srv.Close()

	for _, badByte := range []byte{0, 1} {
		conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 2*time.Second)
		if err != nil {
			t.Fatalf("net.DialTimeout: %v", err)
		}
		badPub := make([]byte, dhKeySize)
		badPub[dhKeySize-1] = badByte
		if _, err := conn.Write(packFrame(FrameHandshakeInit, badPub)); err != nil {
			_ = conn.Close()
			t.Fatalf("conn.Write: %v", err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 64)
		n, err := conn.Read(buf)
		_ = conn.Close()
		if n != 0 || err == nil {
			t.Fatalf("expected server to close connection on DH key %d, got n=%d err=%v", badByte, n, err)
		}
	}
}

// Test 19: Calling Connect() after Close() must fail cleanly with ErrClosed
func TestClientConnectAfterCloseFails(t *testing.T) {
	client, err := NewClient("127.0.0.1", getFreePort(t), 2*time.Second, nil)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if err := client.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := client.Connect(); !errors.Is(err, ErrClosed) {
		t.Fatalf("expected ErrClosed, got %v", err)
	}
}

type mockWriteConn struct {
	mu             sync.Mutex
	closed         bool
	closeCh        chan struct{}
	writeDeadline  time.Time
	deadlineNotify chan struct{}
	writeDelay     time.Duration
	stallWrite     bool
}

func newMockWriteConn(writeDelay time.Duration, stallWrite bool) *mockWriteConn {
	return &mockWriteConn{
		closeCh:        make(chan struct{}),
		deadlineNotify: make(chan struct{}, 1),
		writeDelay:     writeDelay,
		stallWrite:     stallWrite,
	}
}

func (m *mockWriteConn) Read([]byte) (int, error) {
	<-m.closeCh
	return 0, io.EOF
}

func (m *mockWriteConn) Write(p []byte) (int, error) {
	if m.writeDelay > 0 {
		timer := time.NewTimer(m.writeDelay)
		defer timer.Stop()
		select {
		case <-m.closeCh:
			return 0, net.ErrClosed
		case <-timer.C:
			return len(p), nil
		}
	}
	if !m.stallWrite {
		return len(p), nil
	}
	for {
		m.mu.Lock()
		closed := m.closed
		wd := m.writeDeadline
		m.mu.Unlock()
		if closed {
			return 0, net.ErrClosed
		}
		if !wd.IsZero() {
			rem := time.Until(wd)
			if rem <= 0 {
				return 0, os.ErrDeadlineExceeded
			}
			timer := time.NewTimer(rem)
			select {
			case <-m.closeCh:
				timer.Stop()
				return 0, net.ErrClosed
			case <-m.deadlineNotify:
				timer.Stop()
			case <-timer.C:
				return 0, os.ErrDeadlineExceeded
			}
		} else {
			select {
			case <-m.closeCh:
				return 0, net.ErrClosed
			case <-m.deadlineNotify:
			}
		}
	}
}

func (m *mockWriteConn) Close() error {
	m.mu.Lock()
	if !m.closed {
		m.closed = true
		close(m.closeCh)
	}
	m.mu.Unlock()
	return nil
}

func (m *mockWriteConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (m *mockWriteConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (m *mockWriteConn) SetDeadline(t time.Time) error    { return m.SetWriteDeadline(t) }
func (m *mockWriteConn) SetReadDeadline(time.Time) error  { return nil }
func (m *mockWriteConn) SetWriteDeadline(t time.Time) error {
	m.mu.Lock()
	m.writeDeadline = t
	m.mu.Unlock()
	select {
	case m.deadlineNotify <- struct{}{}:
	default:
	}
	return nil
}

// Test 20: Server RESUME must close oldConn before locking sendMu when server Send is stalled on oldConn
func TestServerResumeUnblocksStalledOldConnWrite(t *testing.T) {
	port := getFreePort(t)
	srv := NewServer("127.0.0.1", port, 5*time.Second, nil)
	if err := srv.Start(); err != nil {
		t.Fatalf("srv.Start: %v", err)
	}
	defer srv.Close()

	client, err := NewClient("127.0.0.1", port, 5*time.Second, nil)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	// Small recv buffer limit so client readLoop pauses quickly and TCP window fills on server
	client.SetBufferSizeLimit(1024)
	if err := client.Connect(); err != nil {
		t.Fatalf("client.Connect: %v", err)
	}
	defer client.Close()

	srvSock := acceptWithTimeout(t, srv, 2*time.Second)
	defer srvSock.Close()
	// Disable server send backpressure limit so server Send reaches oldConn.Write and stalls there
	srvSock.SetBufferSizeLimit(0)

	chunk := bytes.Repeat([]byte("X"), 1024*1024)
	sentIdx := make(chan int, 128)
	stopSend := make(chan struct{})
	senderDone := make(chan struct{})
	go func() {
		defer close(senderDone)
		for i := 0; i < 128; i++ {
			select {
			case <-stopSend:
				return
			default:
			}
			ok, err := srvSock.Send(chunk)
			if !ok || err != nil {
				return
			}
			select {
			case sentIdx <- i:
			case <-stopSend:
				return
			}
		}
	}()

waitBlocked:
	for {
		select {
		case <-sentIdx:
		case <-senderDone:
			t.Fatalf("server Send completed 128 MB without blocking in oldConn.Write")
		case <-time.After(150 * time.Millisecond):
			break waitBlocked
		}
	}
	close(stopSend)

	drainDone := make(chan struct{})
	go func() {
		defer close(drainDone)
		buf := make([]byte, 64*1024)
		for {
			if _, err := client.Read(buf); err != nil {
				return
			}
		}
	}()

	client.SimulateDisconnect()

	waitUntil(t, 4*time.Second, "client should resume even while server was blocked writing on oldConn", func() bool {
		return client.State() == StateEstablished
	})

	select {
	case <-senderDone:
	case <-time.After(2 * time.Second):
		t.Fatalf("blocked server Send did not unblock after resume")
	}

	_ = client.Close()
	select {
	case <-drainDone:
	case <-time.After(2 * time.Second):
		t.Fatalf("client drain goroutine did not exit after Close")
	}
}

// Test 21: Client Close / ConnectContext cancellation must close pending handshake/resume connections immediately
func TestClientCloseInterruptsPendingHandshakeAndResume(t *testing.T) {
	// Part A: Hanging initial handshake
	ln1, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	defer ln1.Close()
	port1 := ln1.Addr().(*net.TCPAddr).Port

	peerSawEOF1 := make(chan struct{})
	go func() {
		conn, err := ln1.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		hdr := make([]byte, 4+1+dhKeySize)
		_, _ = io.ReadFull(conn, hdr)
		buf := make([]byte, 16)
		_, _ = conn.Read(buf)
		close(peerSawEOF1)
	}()

	c1, err := NewClient("127.0.0.1", port1, 10*time.Second, nil)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()

	if err := c1.ConnectContext(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded, got %v", err)
	}
	select {
	case <-peerSawEOF1:
	case <-time.After(500 * time.Millisecond):
		t.Fatalf("pending handshake connection was not closed immediately on ConnectContext cancel")
	}

	// Part B: Hanging RESUME handshake
	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	defer ln2.Close()
	port2 := ln2.Addr().(*net.TCPAddr).Port

	resumeInitSeen := make(chan struct{})
	resumePeerSawEOF := make(chan struct{})
	go func() {
		// Conn 1: complete initial DH handshake
		conn1, err := ln2.Accept()
		if err != nil {
			return
		}
		ftype, payload, err := readFrame(conn1)
		if err != nil || ftype != FrameHandshakeInit || len(payload) < dhKeySize {
			_ = conn1.Close()
			return
		}
		priv, err := generateDHPrivateKey()
		if err != nil {
			_ = conn1.Close()
			return
		}
		pub := dhPublicKeyBytes(priv)
		ackPayload := make([]byte, sessionIDLen+dhKeySize)
		copy(ackPayload[:sessionIDLen], bytes.Repeat([]byte{0x42}, sessionIDLen))
		copy(ackPayload[sessionIDLen:], pub)
		_, _ = conn1.Write(packFrame(FrameHandshakeAck, ackPayload))

		// Conn 2: read RESUME_INIT and hang without sending RESUME_CHALLENGE
		conn2, err := ln2.Accept()
		if err != nil {
			_ = conn1.Close()
			return
		}
		defer conn2.Close()
		_, _, err = readFrame(conn2)
		if err == nil {
			close(resumeInitSeen)
			buf := make([]byte, 16)
			_, _ = conn2.Read(buf)
			close(resumePeerSawEOF)
		}
		_ = conn1.Close()
	}()

	c2, err := NewClient("127.0.0.1", port2, 10*time.Second, nil)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if err := c2.Connect(); err != nil {
		t.Fatalf("c2.Connect: %v", err)
	}
	c2.SimulateDisconnect()

	select {
	case <-resumeInitSeen:
	case <-time.After(3 * time.Second):
		t.Fatalf("dummy server did not receive RESUME_INIT")
	}

	if err := c2.Close(); err != nil {
		t.Fatalf("c2.Close: %v", err)
	}
	select {
	case <-resumePeerSawEOF:
	case <-time.After(500 * time.Millisecond):
		t.Fatalf("pending resume connection was not closed immediately on Client.Close")
	}
}

// Test 22: Concurrent Close waits until closed and does not hang if SendFrame is stalled in Write
func TestConcurrentCloseWaitsAndDoesNotHangOnStalledWrite(t *testing.T) {
	// Part A: Concurrent Close waits until StateClosed
	sock1 := newSocket(5 * time.Second)
	sock1.conn = newMockWriteConn(150*time.Millisecond, false)
	sock1.connGen = 1
	sock1.setState(StateEstablished)

	done1 := make(chan error, 1)
	go func() {
		done1 <- sock1.Close()
	}()

	time.Sleep(30 * time.Millisecond)

	done2 := make(chan struct{})
	go func() {
		_ = sock1.Close()
		if sock1.State() != StateClosed || sock1.HasConn() {
			t.Errorf("concurrent Close returned before socket reached StateClosed")
		}
		close(done2)
	}()

	select {
	case <-done2:
	case <-time.After(2 * time.Second):
		t.Fatalf("concurrent Close timed out")
	}
	if err := <-done1; err != nil {
		t.Fatalf("first Close failed: %v", err)
	}

	// Part B: Stalled SendFrame must not hang Close beyond write deadline
	sock2 := newSocket(5 * time.Second)
	sock2.conn = newMockWriteConn(0, true)
	sock2.connGen = 1
	sock2.setState(StateEstablished)

	sendDone := make(chan struct{})
	go func() {
		_, _ = sock2.Send([]byte("stalled payload"))
		close(sendDone)
	}()

	time.Sleep(40 * time.Millisecond)

	start := time.Now()
	if err := sock2.Close(); err != nil {
		t.Fatalf("sock2.Close failed: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("Close took too long on stalled write: %v", elapsed)
	}
	if sock2.State() != StateClosed {
		t.Fatalf("expected StateClosed, got %s", sock2.State())
	}
	select {
	case <-sendDone:
	case <-time.After(1 * time.Second):
		t.Fatalf("stalled Send did not return after Close")
	}
}

// Test 23: Server.Close must not leak sockets into appConnections
func TestServerCloseNoSocketLeak(t *testing.T) {
	for i := 0; i < 30; i++ {
		srv := NewServer("127.0.0.1", 0, 5*time.Second, nil)
		if err := srv.Start(); err != nil {
			t.Fatalf("srv.Start: %v", err)
		}
		port := srv.Addr().(*net.TCPAddr).Port

		client, err := NewClient("127.0.0.1", port, 2*time.Second, nil)
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}

		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = client.Connect()
			_ = client.Close()
		}()

		time.Sleep(time.Duration(i%4) * time.Millisecond)
		if err := srv.Close(); err != nil {
			t.Fatalf("srv.Close: %v", err)
		}
		wg.Wait()

		if n := len(srv.appConnections); n != 0 {
			t.Fatalf("iteration %d: leaked %d sockets in appConnections after Server.Close", i, n)
		}
		if n := srv.SessionsCount(); n != 0 {
			t.Fatalf("iteration %d: leaked %d sessions in server registry after Server.Close", i, n)
		}
	}
}

// Test 24: Concurrent Client.Close during Connect must never produce false ErrHandshakeTimeout
func TestConnectContextRaceWithCloseNoFalseTimeout(t *testing.T) {
	for i := 0; i < 20; i++ {
		srv := NewServer("127.0.0.1", 0, 5*time.Second, nil)
		if err := srv.Start(); err != nil {
			t.Fatalf("srv.Start: %v", err)
		}
		port := srv.Addr().(*net.TCPAddr).Port

		client, err := NewClient("127.0.0.1", port, 5*time.Second, nil)
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}

		timer := time.AfterFunc(time.Duration(i%5)*time.Millisecond, func() {
			_ = client.Close()
		})

		err = client.Connect()
		timer.Stop()

		if errors.Is(err, ErrHandshakeTimeout) {
			_ = client.Close()
			_ = srv.Close()
			t.Fatalf("iteration %d: got false ErrHandshakeTimeout on concurrent Close", i)
		}

		_ = client.Close()
		_ = srv.Close()
	}
}

// Test 25: Server RESUME must unblock a stalled tls.Conn.Write and close old TLS conn without deadlocking on close_notify
func TestServerResumeUnblocksStalledTLSWrite(t *testing.T) {
	tlsCert, certPool := generateTestTLSCerts(t)
	port := getFreePort(t)

	srvTLS := &tls.Config{
		Certificates: []tls.Certificate{tlsCert},
		MinVersion:   tls.VersionTLS12,
	}
	clientTLS := &tls.Config{
		RootCAs:    certPool,
		ServerName: "127.0.0.1",
		MinVersion: tls.VersionTLS12,
	}

	srv := NewServer("127.0.0.1", port, 5*time.Second, srvTLS)
	if err := srv.Start(); err != nil {
		t.Fatalf("srv.Start: %v", err)
	}
	defer srv.Close()

	client, err := NewClient("127.0.0.1", port, 5*time.Second, clientTLS)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	client.SetBufferSizeLimit(1024)
	if err := client.Connect(); err != nil {
		t.Fatalf("client.Connect: %v", err)
	}
	defer client.Close()

	srvSock := acceptWithTimeout(t, srv, 2*time.Second)
	defer srvSock.Close()
	srvSock.SetBufferSizeLimit(0)

	chunk := bytes.Repeat([]byte("T"), 1024*1024)
	sentIdx := make(chan int, 128)
	stopSend := make(chan struct{})
	senderDone := make(chan struct{})
	go func() {
		defer close(senderDone)
		for i := 0; i < 128; i++ {
			select {
			case <-stopSend:
				return
			default:
			}
			ok, err := srvSock.Send(chunk)
			if !ok || err != nil {
				return
			}
			select {
			case sentIdx <- i:
			case <-stopSend:
				return
			}
		}
	}()

waitTLSBlocked:
	for {
		select {
		case <-sentIdx:
		case <-senderDone:
			t.Fatalf("server TLS Send completed 128 MB without blocking")
		case <-time.After(150 * time.Millisecond):
			break waitTLSBlocked
		}
	}
	close(stopSend)

	drainDone := make(chan struct{})
	go func() {
		defer close(drainDone)
		buf := make([]byte, 64*1024)
		for {
			if _, err := client.Read(buf); err != nil {
				return
			}
		}
	}()

	client.SimulateDisconnect()

	waitUntil(t, 4*time.Second, "TLS client should resume while server was blocked writing on old TLS conn", func() bool {
		return client.State() == StateEstablished
	})

	select {
	case <-senderDone:
	case <-time.After(2 * time.Second):
		t.Fatalf("blocked server TLS Send did not unblock after resume")
	}

	_ = client.Close()
	select {
	case <-drainDone:
	case <-time.After(2 * time.Second):
		t.Fatalf("TLS client drain goroutine did not exit after Close")
	}
}

// Test 26: Socket.Close over TLS must not hang when another goroutine is blocked in tls.Conn.Write
func TestSocketCloseUnblocksStalledTLSWrite(t *testing.T) {
	tlsCert, certPool := generateTestTLSCerts(t)
	port := getFreePort(t)

	srvTLS := &tls.Config{
		Certificates: []tls.Certificate{tlsCert},
		MinVersion:   tls.VersionTLS12,
	}
	clientTLS := &tls.Config{
		RootCAs:    certPool,
		ServerName: "127.0.0.1",
		MinVersion: tls.VersionTLS12,
	}

	srv := NewServer("127.0.0.1", port, 5*time.Second, srvTLS)
	if err := srv.Start(); err != nil {
		t.Fatalf("srv.Start: %v", err)
	}
	defer srv.Close()

	client, err := NewClient("127.0.0.1", port, 5*time.Second, clientTLS)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	client.SetBufferSizeLimit(1024)
	if err := client.Connect(); err != nil {
		t.Fatalf("client.Connect: %v", err)
	}
	defer client.Close()

	srvSock := acceptWithTimeout(t, srv, 2*time.Second)
	srvSock.SetBufferSizeLimit(0)

	chunk := bytes.Repeat([]byte("Z"), 1024*1024)
	sentIdx := make(chan int, 128)
	stopSend := make(chan struct{})
	senderDone := make(chan struct{})
	go func() {
		defer close(senderDone)
		for i := 0; i < 128; i++ {
			select {
			case <-stopSend:
				return
			default:
			}
			ok, err := srvSock.Send(chunk)
			if !ok || err != nil {
				return
			}
			select {
			case sentIdx <- i:
			case <-stopSend:
				return
			}
		}
	}()

waitBlocked:
	for {
		select {
		case <-sentIdx:
		case <-senderDone:
			t.Fatalf("server TLS Send completed 128 MB without blocking")
		case <-time.After(150 * time.Millisecond):
			break waitBlocked
		}
	}
	close(stopSend)

	start := time.Now()
	if err := srvSock.Close(); err != nil {
		t.Fatalf("srvSock.Close failed: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("srvSock.Close hung on stalled TLS write: %v", elapsed)
	}

	select {
	case <-senderDone:
	case <-time.After(1 * time.Second):
		t.Fatalf("stalled TLS Send did not exit after Close")
	}
}

// Test 27: Overlapping RESUME_INIT attempts on the server must not leak superseded connections
func TestServerConcurrentResumeNoConnLeak(t *testing.T) {
	port := getFreePort(t)
	srv := NewServer("127.0.0.1", port, 5*time.Second, nil)
	if err := srv.Start(); err != nil {
		t.Fatalf("srv.Start: %v", err)
	}
	defer srv.Close()

	client, err := NewClient("127.0.0.1", port, 5*time.Second, nil)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if err := client.Connect(); err != nil {
		t.Fatalf("client.Connect: %v", err)
	}
	defer client.Close()

	srvSock := acceptWithTimeout(t, srv, 2*time.Second)
	defer srvSock.Close()

	sessID := client.SessionID()
	sessKey := client.SessionKey()

	// Helper to perform the RESUME handshake up to sending RESUME_RESPONSE over raw TCP
	sendResumeUpToResponse := func() net.Conn {
		c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 2*time.Second)
		if err != nil {
			t.Fatalf("DialTimeout: %v", err)
		}
		var nonce [nonceLen]byte
		_, _ = io.ReadFull(rand.Reader, nonce[:])
		initSig := computeHMAC(sessKey, sessID, nonce[:])
		initPayload := make([]byte, sessionIDLen+nonceLen+hmacLen)
		copy(initPayload[:sessionIDLen], sessID)
		copy(initPayload[sessionIDLen:sessionIDLen+nonceLen], nonce[:])
		copy(initPayload[sessionIDLen+nonceLen:], initSig)
		if _, err := c.Write(packFrame(FrameResumeInit, initPayload)); err != nil {
			t.Fatalf("Write RESUME_INIT: %v", err)
		}
		ft, pl, err := readFrameWithLimit(c, maxHandshakeFrameSize)
		if err != nil || ft != FrameResumeChallenge || len(pl) < nonceLen+hmacLen {
			t.Fatalf("read RESUME_CHALLENGE failed: ft=%v err=%v", ft, err)
		}
		srvNonce := pl[:nonceLen]
		respSig := computeHMAC(sessKey, sessID, nonce[:], srvNonce)
		respPayload := make([]byte, hmacLen+8)
		copy(respPayload[:hmacLen], respSig)
		binary.BigEndian.PutUint64(respPayload[hmacLen:], 0)
		if _, err := c.Write(packFrame(FrameResumeResponse, respPayload)); err != nil {
			t.Fatalf("Write RESUME_RESPONSE: %v", err)
		}
		return c
	}

	// Hold srvSock.sendMu so two concurrent RESUME_INIT handlers queue behind sendMu simultaneously
	srvSock.sendMu.Lock()

	c1 := sendResumeUpToResponse()
	defer c1.Close()
	time.Sleep(30 * time.Millisecond)
	c2 := sendResumeUpToResponse()
	defer c2.Close()
	time.Sleep(30 * time.Millisecond)

	srvSock.sendMu.Unlock()

	// One of (c1, c2) must receive RESUME_ACK and remain live, while the superseded one must be closed by server
	readResult := func(c net.Conn) (FrameType, error) {
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		ft, _, err := readFrame(c)
		return ft, err
	}

	type outcome struct {
		ft  FrameType
		err error
	}
	ch1 := make(chan outcome, 1)
	ch2 := make(chan outcome, 1)
	go func() { ft, err := readResult(c1); ch1 <- outcome{ft, err} }()
	go func() { ft, err := readResult(c2); ch2 <- outcome{ft, err} }()

	o1 := <-ch1
	o2 := <-ch2

	ackCount := 0
	closedCount := 0
	for _, o := range []outcome{o1, o2} {
		if o.err == nil && o.ft == FrameResumeAck {
			ackCount++
		} else if o.err != nil {
			closedCount++
		}
	}
	if ackCount != 1 || closedCount != 1 {
		t.Fatalf("expected 1 RESUME_ACK and 1 closed superseded conn, got o1=%+v o2=%+v", o1, o2)
	}
}

// Test 28: High-volume small messages must clear ACKs in O(1) without quadratic slowdown
func TestManySmallSendsAckPerformance(t *testing.T) {
	port := getFreePort(t)
	srv := NewServer("127.0.0.1", port, 10*time.Second, nil)
	if err := srv.Start(); err != nil {
		t.Fatalf("srv.Start: %v", err)
	}
	defer srv.Close()

	client, err := NewClient("127.0.0.1", port, 10*time.Second, nil)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	if err := client.Connect(); err != nil {
		t.Fatalf("client.Connect: %v", err)
	}
	defer client.Close()

	srvSock := acceptWithTimeout(t, srv, 2*time.Second)
	defer srvSock.Close()

	const count = 20000
	msg := []byte("0123456789abcdef") // 16 bytes
	totalBytes := count * len(msg)

	recvDone := make(chan error, 1)
	go func() {
		buf := make([]byte, 64*1024)
		got := 0
		for got < totalBytes {
			n, err := srvSock.Read(buf)
			if err != nil {
				recvDone <- fmt.Errorf("srvSock.Read after %d/%d bytes: %w", got, totalBytes, err)
				return
			}
			got += n
		}
		recvDone <- nil
	}()

	start := time.Now()
	for i := 0; i < count; i++ {
		if ok, err := client.Send(msg); !ok || err != nil {
			t.Fatalf("Send %d failed: ok=%v err=%v", i, ok, err)
		}
	}

	select {
	case err := <-recvDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("timed out receiving %d small messages", count)
	}

	waitUntil(t, 5*time.Second, "retransQueue should drain after ACKs", func() bool {
		return client.RetransBufferLen() == 0 && client.RetransBufferSize() == 0
	})
	if elapsed := time.Since(start); elapsed > 10*time.Second {
		t.Fatalf("20k small messages took too long: %v", elapsed)
	}
}

// Test 29: Write exceeding maxDataPayloadSize must report partial byte count if closed mid-way
func TestWritePartialCountOnCloseDuringLargeWrite(t *testing.T) {
	sock := newSocket(5 * time.Second)
	sock.SetBufferSizeLimit(1024)
	sock.conn = newMockWriteConn(0, false)
	sock.connGen = 1
	sock.setState(StateEstablished)

	payload := make([]byte, maxDataPayloadSize+100)
	type writeRes struct {
		n   int
		err error
	}
	ch := make(chan writeRes, 1)
	go func() {
		n, err := sock.Write(payload)
		ch <- writeRes{n, err}
	}()

	waitUntil(t, 2*time.Second, "first chunk should enter retransQueue", func() bool {
		return sock.RetransBufferLen() == 1
	})

	if err := sock.Close(); err != nil {
		t.Fatalf("sock.Close: %v", err)
	}

	res := <-ch
	if res.n != maxDataPayloadSize || !errors.Is(res.err, ErrClosed) {
		t.Fatalf("expected (%d, ErrClosed), got (%d, %v)", maxDataPayloadSize, res.n, res.err)
	}
}
