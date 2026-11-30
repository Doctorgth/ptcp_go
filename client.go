package aptcp

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"strconv"
	"sync"
	"time"
)

// Client is an APTCP client logical socket with automatic session resumption.
type Client struct {
	*Socket

	addrMu    sync.Mutex
	host      string
	port      int
	tlsConfig *tls.Config

	dhPrivate *big.Int

	pendingConnMu       sync.Mutex
	pendingConn         net.Conn
	ctx                 context.Context
	cancel              context.CancelFunc
	closedCh            chan struct{}
	stopOnce            sync.Once
	reconnectCh         chan struct{}
	connectDone         chan struct{}
	connectOnce         sync.Once
	connectStarted      bool
	connectErrMu        sync.Mutex
	connectErr          error
	connectSucceeded    bool
	connectionStartTime time.Time
}

// NewClient constructs a new APTCP client targeting host:port.
// Optional tlsConfig enables TLS transport encryption underneath APTCP.
func NewClient(host string, port int, timeout time.Duration, tlsConfig *tls.Config) (*Client, error) {
	priv, err := generateDHPrivateKey()
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithCancel(context.Background())
	c := &Client{
		Socket:      newSocket(timeout),
		host:        host,
		port:        port,
		tlsConfig:   tlsConfig,
		dhPrivate:   priv,
		ctx:         ctx,
		cancel:      cancel,
		closedCh:    make(chan struct{}),
		reconnectCh: make(chan struct{}, 1),
		connectDone: make(chan struct{}),
	}

	c.Socket.onClose = c.stopMaintain
	c.Socket.onDisconnect = c.triggerReconnect
	return c, nil
}

// SetPort updates the target port used on subsequent reconnect attempts.
func (c *Client) SetPort(port int) {
	c.addrMu.Lock()
	c.port = port
	c.addrMu.Unlock()
}

// SetAddr updates the target host and port used on subsequent reconnect attempts.
func (c *Client) SetAddr(host string, port int) {
	c.addrMu.Lock()
	c.host = host
	c.port = port
	c.addrMu.Unlock()
}

func (c *Client) getAddr() string {
	c.addrMu.Lock()
	host := c.host
	port := c.port
	c.addrMu.Unlock()
	return net.JoinHostPort(host, strconv.Itoa(port))
}

func (c *Client) triggerReconnect() {
	select {
	case c.reconnectCh <- struct{}{}:
	default:
	}
}

func (c *Client) setPendingConn(conn net.Conn) bool {
	c.pendingConnMu.Lock()
	defer c.pendingConnMu.Unlock()
	select {
	case <-c.closedCh:
		return false
	default:
	}
	c.pendingConn = conn
	return true
}

func (c *Client) clearPendingConn(conn net.Conn) {
	c.pendingConnMu.Lock()
	if c.pendingConn == conn {
		c.pendingConn = nil
	}
	c.pendingConnMu.Unlock()
}

func (c *Client) closePendingConn() {
	c.pendingConnMu.Lock()
	conn := c.pendingConn
	c.pendingConn = nil
	c.pendingConnMu.Unlock()
	if conn != nil {
		forceCloseConn(conn)
	}
}

func (c *Client) stopMaintain() {
	c.stopOnce.Do(func() {
		c.cancel()
		close(c.closedCh)
	})
	c.closePendingConn()
	c.finishConnect(ErrClosed)
}

func (c *Client) finishConnect(err error) {
	c.connectOnce.Do(func() {
		c.connectErrMu.Lock()
		if c.connectErr == nil {
			c.connectErr = err
		}
		c.connectSucceeded = (c.connectErr == nil)
		c.connectErrMu.Unlock()
		close(c.connectDone)
	})
}

func (c *Client) abortConnect(err error) {
	c.connectErrMu.Lock()
	if c.connectErr == nil {
		c.connectErr = err
	}
	c.connectErrMu.Unlock()
	_ = c.Close()
}

// Close closes the logical client session and stops background reconnection.
func (c *Client) Close() error {
	c.stopOnce.Do(func() {
		c.cancel()
		close(c.closedCh)
	})
	c.closePendingConn()
	err := c.Socket.Close()
	c.finishConnect(ErrClosed)
	return err
}

// Connect initiates the connection, performs the DH handshake, and blocks until ESTABLISHED or timeout/error.
func (c *Client) Connect() error {
	return c.ConnectContext(context.Background())
}

// ConnectContext initiates the connection with cancellation support.
func (c *Client) ConnectContext(ctx context.Context) error {
	c.stateMu.Lock()
	select {
	case <-c.closedCh:
		c.stateMu.Unlock()
		return ErrClosed
	default:
	}
	if c.closing {
		c.stateMu.Unlock()
		return ErrClosed
	}
	if c.connectStarted {
		c.stateMu.Unlock()
		return fmt.Errorf("aptcp: connect already called")
	}
	c.connectStarted = true
	c.setState(StateConnecting)
	c.disconnectTime = time.Now()
	c.stateMu.Unlock()
	c.connectionStartTime = time.Now()

	go c.maintainConnection()

	select {
	case <-c.connectDone:
	case <-ctx.Done():
		_ = c.Close()
		return ctx.Err()
	}

	c.connectErrMu.Lock()
	succeeded := c.connectSucceeded
	err := c.connectErr
	c.connectErrMu.Unlock()

	if !succeeded {
		if err != nil {
			return err
		}
		return ErrHandshakeTimeout
	}
	return nil
}

func (c *Client) dial(timeout time.Duration) (net.Conn, error) {
	dialCtx, cancel := context.WithTimeout(c.ctx, timeout)
	defer cancel()

	addr := c.getAddr()
	var d net.Dialer
	rawConn, err := d.DialContext(dialCtx, "tcp", addr)
	if err != nil {
		return nil, err
	}

	if c.tlsConfig != nil {
		tlsCfg := c.tlsConfig.Clone()
		if tlsCfg.ServerName == "" {
			c.addrMu.Lock()
			tlsCfg.ServerName = c.host
			c.addrMu.Unlock()
		}
		tlsConn := tls.Client(rawConn, tlsCfg)
		if err := tlsConn.HandshakeContext(dialCtx); err != nil {
			_ = rawConn.Close()
			return nil, err
		}
		return tlsConn, nil
	}
	return rawConn, nil
}

func (c *Client) maintainConnection() {
	for c.State() != StateClosed {
		st := c.State()
		if st == StateConnecting || st == StateDisconnectedWaiting || st == StateResuming {
			if st == StateConnecting {
				if time.Since(c.connectionStartTime) > c.timeout {
					log.Printf("PTCP: Initial connection timeout. Closing socket.")
					c.abortConnect(ErrHandshakeTimeout)
					return
				}
			} else {
				if time.Since(c.DisconnectTime()) > c.timeout {
					log.Printf("PTCP: Session timeout. Closing socket.")
					_ = c.Close()
					return
				}
			}

			var attemptErr error
			dialTimeout := 3 * time.Second
			if st == StateConnecting {
				if rem := c.timeout - time.Since(c.connectionStartTime); rem < dialTimeout {
					if rem <= 0 {
						rem = time.Millisecond
					}
					dialTimeout = rem
				}
			} else {
				if rem := c.timeout - time.Since(c.DisconnectTime()); rem < dialTimeout {
					if rem <= 0 {
						rem = time.Millisecond
					}
					dialTimeout = rem
				}
			}

			conn, err := c.dial(dialTimeout)
			if err != nil {
				attemptErr = err
			} else {
				curState := c.State()
				if curState == StateConnecting {
					attemptErr = c.performInitialHandshake(conn)
				} else if curState == StateDisconnectedWaiting || curState == StateResuming {
					attemptErr = c.performResume(conn)
				} else {
					_ = conn.Close()
				}
			}

			if attemptErr != nil {
				if conn != nil {
					_ = conn.Close()
				}
				if c.State() == StateResuming {
					c.stateMu.Lock()
					if c.State() == StateResuming {
						c.setState(StateDisconnectedWaiting)
					}
					c.stateMu.Unlock()
				}

				if c.State() == StateConnecting && time.Since(c.connectionStartTime) >= c.timeout {
					log.Printf("PTCP: Initial connection timeout (%v). Closing socket.", attemptErr)
					c.abortConnect(fmt.Errorf("%w: %v", ErrHandshakeTimeout, attemptErr))
					return
				}

				wait := time.Second
				if c.State() == StateConnecting {
					rem := c.timeout - time.Since(c.connectionStartTime)
					if rem <= 0 {
						rem = time.Millisecond
					}
					if rem < wait {
						wait = rem
					}
				} else {
					rem := c.timeout - time.Since(c.DisconnectTime())
					if rem <= 0 {
						wait = time.Millisecond
					} else if rem < wait {
						wait = rem
					}
					log.Printf("PTCP: Network down / Reconnect failed (%v). Retrying... (%ds left)", attemptErr, int(rem.Seconds()))
				}

				timer := time.NewTimer(wait)
				select {
				case <-c.closedCh:
					timer.Stop()
					return
				case <-timer.C:
				}
			}
		} else {
			select {
			case <-c.closedCh:
				return
			case <-c.reconnectCh:
			}
		}
	}
}

func (c *Client) performInitialHandshake(conn net.Conn) error {
	if !c.setPendingConn(conn) {
		_ = conn.Close()
		return ErrClosed
	}
	defer c.clearPendingConn(conn)

	pubBytes := dhPublicKeyBytes(c.dhPrivate)
	frame := packFrame(FrameHandshakeInit, pubBytes)

	deadline := 5 * time.Second
	if rem := c.timeout - time.Since(c.connectionStartTime); rem < deadline {
		if rem <= 0 {
			rem = time.Millisecond
		}
		deadline = rem
	}
	_ = conn.SetDeadline(time.Now().Add(deadline))
	if _, err := conn.Write(frame); err != nil {
		return err
	}

	ftype, payload, err := readFrame(conn)
	if err != nil {
		return err
	}
	if ftype != FrameHandshakeAck {
		return fmt.Errorf("%w: unexpected frame type during handshake: %s", ErrInvalidFrame, ftype)
	}
	if len(payload) < sessionIDLen+dhKeySize {
		return fmt.Errorf("%w: malformed HANDSHAKE_ACK, too short: %d", ErrInvalidFrame, len(payload))
	}

	sessID := make([]byte, sessionIDLen)
	copy(sessID, payload[:sessionIDLen])
	serverPubBytes := payload[sessionIDLen : sessionIDLen+dhKeySize]
	sessKey, err := dhSessionKey(serverPubBytes, c.dhPrivate)
	if err != nil {
		return err
	}

	_ = conn.SetDeadline(time.Time{})

	c.stateMu.Lock()
	if c.State() == StateClosed {
		c.stateMu.Unlock()
		return ErrClosed
	}
	c.sessionID = sessID
	c.sessionKey = sessKey
	c.conn = conn
	c.connGen++
	gen := c.connGen
	c.setState(StateEstablished)
	c.stateMu.Unlock()

	log.Printf("PTCP: Connected. Session: %x", sessID)
	c.finishConnect(nil)
	c.startReadLoop(conn, gen)
	return nil
}

func (c *Client) performResume(conn net.Conn) error {
	if !c.setPendingConn(conn) {
		_ = conn.Close()
		return ErrClosed
	}
	defer c.clearPendingConn(conn)

	c.stateMu.Lock()
	if c.State() == StateClosed {
		c.stateMu.Unlock()
		return ErrClosed
	}
	c.setState(StateResuming)
	sessID := c.sessionID
	sessKey := c.sessionKey
	c.stateMu.Unlock()

	clientNonce := make([]byte, nonceLen)
	if _, err := io.ReadFull(rand.Reader, clientNonce); err != nil {
		return err
	}
	initSig := computeHMAC(sessKey, sessID, clientNonce)

	resumeInitPayload := make([]byte, sessionIDLen+nonceLen+hmacLen)
	copy(resumeInitPayload[:sessionIDLen], sessID)
	copy(resumeInitPayload[sessionIDLen:sessionIDLen+nonceLen], clientNonce)
	copy(resumeInitPayload[sessionIDLen+nonceLen:], initSig)

	stepDeadline := 5 * time.Second
	if rem := c.timeout - time.Since(c.DisconnectTime()); rem < stepDeadline {
		if rem <= 0 {
			rem = time.Millisecond
		}
		stepDeadline = rem
	}
	_ = conn.SetDeadline(time.Now().Add(stepDeadline))
	if _, err := conn.Write(packFrame(FrameResumeInit, resumeInitPayload)); err != nil {
		return err
	}

	ftype, payload, err := readFrameWithLimit(conn, maxHandshakeFrameSize)
	if err != nil {
		return err
	}
	if ftype != FrameResumeChallenge {
		return fmt.Errorf("%w: expected RESUME_CHALLENGE, got %s", ErrInvalidFrame, ftype)
	}
	if len(payload) < nonceLen+hmacLen {
		return fmt.Errorf("%w: malformed RESUME_CHALLENGE, too short", ErrInvalidFrame)
	}

	serverNonce := payload[:nonceLen]
	serverSig := payload[nonceLen : nonceLen+hmacLen]
	expectedServerSig := computeHMAC(sessKey, sessID, serverNonce, clientNonce)
	if !hmac.Equal(expectedServerSig, serverSig) {
		return fmt.Errorf("%w: invalid RESUME_CHALLENGE signature", ErrInvalidFrame)
	}

	clientRespSig := computeHMAC(sessKey, sessID, clientNonce, serverNonce)
	resumeRespPayload := make([]byte, hmacLen+8)
	copy(resumeRespPayload[:hmacLen], clientRespSig)
	binary.BigEndian.PutUint64(resumeRespPayload[hmacLen:], c.RecvSeq())

	stepDeadline = 5 * time.Second
	if rem := c.timeout - time.Since(c.DisconnectTime()); rem < stepDeadline {
		if rem <= 0 {
			rem = time.Millisecond
		}
		stepDeadline = rem
	}
	_ = conn.SetDeadline(time.Now().Add(stepDeadline))
	if _, err := conn.Write(packFrame(FrameResumeResponse, resumeRespPayload)); err != nil {
		return err
	}

	ftype, payload, err = readFrameWithLimit(conn, maxHandshakeFrameSize)
	if err != nil {
		return err
	}
	if ftype != FrameResumeAck {
		return fmt.Errorf("%w: unexpected frame type during resume: %s", ErrInvalidFrame, ftype)
	}
	if len(payload) < 8 {
		return fmt.Errorf("%w: malformed RESUME_ACK, too short: %d", ErrInvalidFrame, len(payload))
	}

	serverRecvSeq := binary.BigEndian.Uint64(payload[:8])
	_ = conn.SetDeadline(time.Time{})

	c.sendMu.Lock()
	defer c.sendMu.Unlock()

	toReplay := c.collectRetransAfter(serverRecvSeq)

	c.stateMu.Lock()
	if c.State() == StateClosed {
		c.stateMu.Unlock()
		return ErrClosed
	}
	c.conn = conn
	c.connGen++
	gen := c.connGen
	c.setState(StateEstablished)
	c.stateMu.Unlock()

	log.Printf("PTCP: Session Resumed Successfully!")
	c.startReadLoop(conn, gen)

	for _, item := range toReplay {
		out := make([]byte, 8+len(item.data))
		binary.BigEndian.PutUint64(out[:8], item.seq)
		copy(out[8:], item.data)
		if !c.SendFrame(FrameData, out) {
			break
		}
	}
	return nil
}
