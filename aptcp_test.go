package aptcp

import (
	"bytes"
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
