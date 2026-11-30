package aptcp

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"io"
	"log"
	"net"
	"strconv"
	"sync"
	"time"
)

// Server accepts logical APTCP connections and manages persistent sessions across reconnects.
type Server struct {
	host      string
	port      int
	timeout   time.Duration
	tlsConfig *tls.Config

	lnMu       sync.Mutex
	ln         net.Listener
	sessionsMu sync.Mutex
	sessions   map[string]*Socket

	acceptMu       sync.RWMutex
	appConnections chan *Socket
	closedCh       chan struct{}
	closeOnce      sync.Once
}

// NewServer creates a new APTCP server bound to host:port.
// Optional tlsConfig enables TLS transport encryption underneath APTCP.
func NewServer(host string, port int, timeout time.Duration, tlsConfig *tls.Config) *Server {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	return &Server{
		host:           host,
		port:           port,
		timeout:        timeout,
		tlsConfig:      tlsConfig,
		sessions:       make(map[string]*Socket),
		appConnections: make(chan *Socket, 128),
		closedCh:       make(chan struct{}),
	}
}

// Start binds the TCP listener and launches the accept loop and session garbage collector.
func (s *Server) Start() error {
	addr := net.JoinHostPort(s.host, strconv.Itoa(s.port))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	s.lnMu.Lock()
	select {
	case <-s.closedCh:
		s.lnMu.Unlock()
		_ = ln.Close()
		return ErrServerClosed
	default:
	}
	s.ln = ln
	s.lnMu.Unlock()
	log.Printf("PTCP: Server listening on %s", addr)

	go s.acceptLoop(ln)
	go s.garbageCollector()
	return nil
}

// Addr returns the listener's network address once Start has succeeded.
func (s *Server) Addr() net.Addr {
	s.lnMu.Lock()
	ln := s.ln
	s.lnMu.Unlock()
	if ln == nil {
		return nil
	}
	return ln.Addr()
}

// Accept waits for and returns the next established logical APTCP socket.
func (s *Server) Accept() (*Socket, error) {
	return s.AcceptContext(context.Background())
}

// AcceptContext waits for the next established logical APTCP socket or context cancellation.
func (s *Server) AcceptContext(ctx context.Context) (*Socket, error) {
	select {
	case sock := <-s.appConnections:
		return sock, nil
	case <-s.closedCh:
		return nil, ErrServerClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// Close shuts down the server listener and stops background workers.
func (s *Server) Close() error {
	var err error
	s.closeOnce.Do(func() {
		close(s.closedCh)
		s.lnMu.Lock()
		ln := s.ln
		s.lnMu.Unlock()
		if ln != nil {
			err = ln.Close()
		}
		s.acceptMu.Lock()
		for {
			select {
			case sock := <-s.appConnections:
				_ = sock.Close()
			default:
				s.acceptMu.Unlock()
				return
			}
		}
	})
	return err
}

// HasSession reports whether a session ID is currently tracked in server memory.
func (s *Server) HasSession(sessionID []byte) bool {
	s.sessionsMu.Lock()
	defer s.sessionsMu.Unlock()
	_, ok := s.sessions[string(sessionID)]
	return ok
}

// SessionsCount returns the number of active sessions tracked by the server.
func (s *Server) SessionsCount() int {
	s.sessionsMu.Lock()
	defer s.sessionsMu.Unlock()
	return len(s.sessions)
}

func (s *Server) removeSession(sessionID []byte) {
	s.sessionsMu.Lock()
	delete(s.sessions, string(sessionID))
	s.sessionsMu.Unlock()
}

func (s *Server) acceptLoop(ln net.Listener) {
	for {
		rawConn, err := ln.Accept()
		if err != nil {
			select {
			case <-s.closedCh:
				return
			default:
				continue
			}
		}
		go s.handleClient(rawConn)
	}
}

func (s *Server) garbageCollector() {
	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-s.closedCh:
			return
		case <-ticker.C:
			now := time.Now()
			var dead []*Socket

			s.sessionsMu.Lock()
			for sid, conn := range s.sessions {
				if conn.State() == StateDisconnectedWaiting && now.Sub(conn.DisconnectTime()) > conn.timeout {
					log.Printf("PTCP: Session %x timed out. Cleaning up.", []byte(sid))
					delete(s.sessions, sid)
					dead = append(dead, conn)
				}
			}
			s.sessionsMu.Unlock()

			for _, conn := range dead {
				_ = conn.Close()
			}
		}
	}
}

func (s *Server) handleClient(rawConn net.Conn) {
	conn := rawConn
	if s.tlsConfig != nil {
		tlsConn := tls.Server(rawConn, s.tlsConfig)
		_ = tlsConn.SetDeadline(time.Now().Add(5 * time.Second))
		if err := tlsConn.Handshake(); err != nil {
			_ = rawConn.Close()
			return
		}
		conn = tlsConn
	}

	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	ftype, payload, err := readFrameWithLimit(conn, maxHandshakeFrameSize)
	if err != nil {
		_ = conn.Close()
		return
	}

	switch ftype {
	case FrameHandshakeInit:
		if len(payload) < dhKeySize {
			_ = conn.Close()
			return
		}
		clientPubBytes := payload[:dhKeySize]

		dhPriv, err := generateDHPrivateKey()
		if err != nil {
			_ = conn.Close()
			return
		}
		serverPubBytes := dhPublicKeyBytes(dhPriv)
		sessKey, err := dhSessionKey(clientPubBytes, dhPriv)
		if err != nil {
			_ = conn.Close()
			return
		}

		sessID := make([]byte, sessionIDLen)
		if _, err := io.ReadFull(rand.Reader, sessID); err != nil {
			_ = conn.Close()
			return
		}

		sock := newSocket(s.timeout)
		sock.sessionID = sessID
		sock.sessionKey = sessKey
		sock.conn = conn
		sock.connGen = 1
		sock.setState(StateEstablished)
		sock.onClose = func() {
			s.removeSession(sessID)
		}

		s.sessionsMu.Lock()
		s.sessions[string(sessID)] = sock
		s.sessionsMu.Unlock()

		ackPayload := make([]byte, sessionIDLen+dhKeySize)
		copy(ackPayload[:sessionIDLen], sessID)
		copy(ackPayload[sessionIDLen:], serverPubBytes)

		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		if !sock.SendFrame(FrameHandshakeAck, ackPayload) {
			s.removeSession(sessID)
			_ = conn.Close()
			return
		}
		_ = conn.SetDeadline(time.Time{})

		sock.startReadLoop(conn, 1)

		s.acceptMu.RLock()
		select {
		case <-s.closedCh:
			s.acceptMu.RUnlock()
			_ = sock.Close()
			return
		default:
		}
		select {
		case s.appConnections <- sock:
			s.acceptMu.RUnlock()
			log.Printf("PTCP: New session generated: %x", sessID)
		case <-s.closedCh:
			s.acceptMu.RUnlock()
			_ = sock.Close()
		}

	case FrameResumeInit:
		if len(payload) < sessionIDLen+nonceLen+hmacLen {
			_ = conn.Close()
			return
		}
		sessID := payload[:sessionIDLen]
		clientNonce := payload[sessionIDLen : sessionIDLen+nonceLen]
		initSig := payload[sessionIDLen+nonceLen : sessionIDLen+nonceLen+hmacLen]

		s.sessionsMu.Lock()
		sock, ok := s.sessions[string(sessID)]
		s.sessionsMu.Unlock()
		if !ok || sock.State() == StateClosed {
			// Silent close policy
			_ = conn.Close()
			return
		}

		sessKey := sock.SessionKey()
		expectedInitSig := computeHMAC(sessKey, sessID, clientNonce)
		if !hmac.Equal(expectedInitSig, initSig) {
			// Silent close policy
			_ = conn.Close()
			return
		}

		serverNonce := make([]byte, nonceLen)
		if _, err := io.ReadFull(rand.Reader, serverNonce); err != nil {
			_ = conn.Close()
			return
		}
		challengeSig := computeHMAC(sessKey, sessID, serverNonce, clientNonce)
		challengePayload := make([]byte, nonceLen+hmacLen)
		copy(challengePayload[:nonceLen], serverNonce)
		copy(challengePayload[nonceLen:], challengeSig)

		_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := conn.Write(packFrame(FrameResumeChallenge, challengePayload)); err != nil {
			_ = conn.Close()
			return
		}

		respType, respPayload, err := readFrameWithLimit(conn, maxHandshakeFrameSize)
		if err != nil || respType != FrameResumeResponse || len(respPayload) < hmacLen+8 {
			_ = conn.Close()
			return
		}

		clientRespSig := respPayload[:hmacLen]
		clientRecvSeq := binary.BigEndian.Uint64(respPayload[hmacLen : hmacLen+8])

		expectedRespSig := computeHMAC(sessKey, sessID, clientNonce, serverNonce)
		if !hmac.Equal(expectedRespSig, clientRespSig) {
			_ = conn.Close()
			return
		}

		_ = conn.SetDeadline(time.Time{})

		// Detach and close the previous physical connection before acquiring sendMu,
		// so a blocked Write() on a half-open socket (including TLS) unblocks immediately.
		sock.stateMu.Lock()
		if sock.State() == StateClosed || sock.closing {
			sock.stateMu.Unlock()
			_ = conn.SetDeadline(time.Now())
			_ = conn.Close()
			return
		}
		oldConn := sock.conn
		sock.conn = nil
		sock.connGen++
		resumeGen := sock.connGen
		sock.setState(StateResuming)
		sock.stateMu.Unlock()

		if oldConn != nil {
			forceCloseConn(oldConn)
		}

		sock.sendMu.Lock()
		sock.stateMu.Lock()
		if sock.State() == StateClosed || sock.closing || sock.connGen != resumeGen {
			sock.stateMu.Unlock()
			sock.sendMu.Unlock()
			_ = conn.SetDeadline(time.Now())
			_ = conn.Close()
			return
		}
		sock.conn = conn
		sock.connGen++
		gen := sock.connGen
		sock.setState(StateEstablished)
		sock.stateMu.Unlock()

		toReplay := sock.collectRetransAfter(clientRecvSeq)

		var ackPayload [8]byte
		binary.BigEndian.PutUint64(ackPayload[:], sock.RecvSeq())
		ackSent := sock.SendFrame(FrameResumeAck, ackPayload[:])

		sock.startReadLoop(conn, gen)

		if ackSent {
			for _, item := range toReplay {
				out := make([]byte, 8+len(item.data))
				binary.BigEndian.PutUint64(out[:8], item.seq)
				copy(out[8:], item.data)
				if !sock.SendFrame(FrameData, out) {
					break
				}
			}
		}
		sock.sendMu.Unlock()

		log.Printf("PTCP: Session %x resumed.", sessID)

	default:
		_ = conn.Close()
	}
}
