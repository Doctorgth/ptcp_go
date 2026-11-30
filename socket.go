package aptcp

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"io"
	"log"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const defaultBufferSizeLimit = 5 * 1024 * 1024 // 5 MB

// Socket represents a logical APTCP session socket that survives underlying TCP disconnects.
// It provides both Python-parity methods (Send, Recv) and standard Go io.ReadWriteCloser methods.
type Socket struct {
	timeout time.Duration
	state   atomic.Int32

	stateMu        sync.Mutex
	conn           net.Conn
	connGen        uint64
	disconnectTime time.Time
	closing        bool
	closeDone      chan struct{}
	closeDoneOnce  sync.Once

	sessionID  []byte
	sessionKey []byte

	sendMu  sync.Mutex
	writeMu sync.Mutex

	bufMu              sync.Mutex
	drainCond          *sync.Cond
	sendSeq            uint64
	retransQueue       []seqData
	retransHead        int
	currentRetransSize int
	bufferSizeLimit    int

	recvMu        sync.Mutex
	recvCond      *sync.Cond
	recvDrainCond *sync.Cond
	recvSeq       uint64
	appRecvBuffer []byte
	appRecvOff    int

	onClose      func()
	onDisconnect func()
}

func forceCloseConn(conn net.Conn) {
	if conn == nil {
		return
	}
	_ = conn.SetDeadline(time.Now())
	if tc, ok := conn.(*tls.Conn); ok {
		if nc := tc.NetConn(); nc != nil {
			_ = nc.SetDeadline(time.Now())
			_ = nc.Close()
			return
		}
	}
	_ = conn.Close()
}

func newSocket(timeout time.Duration) *Socket {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	s := &Socket{
		timeout:         timeout,
		bufferSizeLimit: defaultBufferSizeLimit,
		closeDone:       make(chan struct{}),
	}
	s.state.Store(int32(StateClosed))
	s.drainCond = sync.NewCond(&s.bufMu)
	s.recvCond = sync.NewCond(&s.recvMu)
	s.recvDrainCond = sync.NewCond(&s.recvMu)
	return s
}

// State returns the current logical socket state.
func (s *Socket) State() State {
	return State(s.state.Load())
}

func (s *Socket) setState(st State) {
	s.state.Store(int32(st))
}

// SessionID returns a copy of the negotiated 16-byte session identifier.
func (s *Socket) SessionID() []byte {
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	if len(s.sessionID) == 0 {
		return nil
	}
	cp := make([]byte, len(s.sessionID))
	copy(cp, s.sessionID)
	return cp
}

// SessionKey returns a copy of the 32-byte Diffie-Hellman derived session key.
func (s *Socket) SessionKey() []byte {
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	if len(s.sessionKey) == 0 {
		return nil
	}
	cp := make([]byte, len(s.sessionKey))
	copy(cp, s.sessionKey)
	return cp
}

// IsTLS reports whether the underlying transport connection is currently using TLS.
func (s *Socket) IsTLS() bool {
	s.stateMu.Lock()
	c := s.conn
	s.stateMu.Unlock()
	if c == nil {
		return false
	}
	_, ok := c.(*tls.Conn)
	return ok
}

// HasConn reports whether the socket currently holds an open physical TCP/TLS connection.
func (s *Socket) HasConn() bool {
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	return s.conn != nil
}

// SetBufferSizeLimit sets the maximum buffer limit in bytes for send backpressure and recv flow control.
// A limit <= 0 disables buffer limiting (unlimited).
func (s *Socket) SetBufferSizeLimit(limit int) {
	s.bufMu.Lock()
	s.bufferSizeLimit = limit
	s.drainCond.Broadcast()
	s.bufMu.Unlock()

	s.recvMu.Lock()
	s.recvDrainCond.Broadcast()
	s.recvMu.Unlock()
}

// RetransBufferLen returns the number of unacknowledged packets in the retransmission buffer.
func (s *Socket) RetransBufferLen() int {
	s.bufMu.Lock()
	defer s.bufMu.Unlock()
	return len(s.retransQueue) - s.retransHead
}

// RetransBufferSize returns the total byte size of buffered unacknowledged packets.
func (s *Socket) RetransBufferSize() int {
	s.bufMu.Lock()
	defer s.bufMu.Unlock()
	return s.currentRetransSize
}

// AppRecvBufferLen returns the number of unread bytes in the application receive buffer.
func (s *Socket) AppRecvBufferLen() int {
	s.recvMu.Lock()
	defer s.recvMu.Unlock()
	return len(s.appRecvBuffer) - s.appRecvOff
}

// SendSeq returns the current outbound sequence number.
func (s *Socket) SendSeq() uint64 {
	s.bufMu.Lock()
	defer s.bufMu.Unlock()
	return s.sendSeq
}

// RecvSeq returns the highest contiguous inbound sequence number received.
func (s *Socket) RecvSeq() uint64 {
	s.recvMu.Lock()
	defer s.recvMu.Unlock()
	return s.recvSeq
}

func (s *Socket) DisconnectTime() time.Time {
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	return s.disconnectTime
}

// SendFrame sends a raw protocol frame over the current physical connection if available.
func (s *Socket) SendFrame(ftype FrameType, payload []byte) bool {
	s.stateMu.Lock()
	st := s.State()
	conn := s.conn
	gen := s.connGen
	closing := s.closing
	s.stateMu.Unlock()

	if conn == nil || closing || st == StateDisconnectedWaiting || st == StateClosed {
		return false
	}

	frame := packFrame(ftype, payload)

	s.writeMu.Lock()
	_, err := conn.Write(frame)
	s.writeMu.Unlock()

	if err != nil {
		s.handleDisconnect(gen)
		return false
	}
	return true
}

// Send buffers data for reliable delivery and transmits it if the session is ESTABLISHED.
// Blocks when the retransmission buffer exceeds bufferSizeLimit (backpressure).
// Payloads exceeding the maximum frame size are automatically chunked.
func (s *Socket) Send(data []byte) (bool, error) {
	_, ok, err := s.sendAll(data)
	return ok, err
}

func (s *Socket) sendAll(data []byte) (int, bool, error) {
	if s.State() == StateClosed {
		return 0, false, ErrClosed
	}
	if len(data) == 0 {
		return 0, true, nil
	}

	written := 0
	for len(data) > 0 {
		chunkLen := len(data)
		if chunkLen > maxDataPayloadSize {
			chunkLen = maxDataPayloadSize
		}
		ok, err := s.sendChunk(data[:chunkLen])
		if !ok || err != nil {
			return written, ok, err
		}
		written += chunkLen
		data = data[chunkLen:]
	}
	return written, true, nil
}

func (s *Socket) sendChunk(data []byte) (bool, error) {
	if s.State() == StateClosed {
		return false, ErrClosed
	}

	s.bufMu.Lock()
	for s.bufferSizeLimit > 0 && s.currentRetransSize >= s.bufferSizeLimit && s.State() != StateClosed {
		s.drainCond.Wait()
	}
	if s.State() == StateClosed {
		s.bufMu.Unlock()
		return false, ErrClosed
	}
	s.bufMu.Unlock()

	s.sendMu.Lock()
	defer s.sendMu.Unlock()

	if s.State() == StateClosed {
		return false, ErrClosed
	}

	cp := make([]byte, len(data))
	copy(cp, data)

	s.bufMu.Lock()
	s.sendSeq++
	seq := s.sendSeq
	s.retransQueue = append(s.retransQueue, seqData{seq: seq, data: cp})
	s.currentRetransSize += len(cp)
	s.bufMu.Unlock()

	if s.State() == StateEstablished {
		payload := make([]byte, 8+len(cp))
		binary.BigEndian.PutUint64(payload[:8], seq)
		copy(payload[8:], cp)
		s.SendFrame(FrameData, payload)
	}

	return true, nil
}

// Write implements io.Writer on top of Send.
func (s *Socket) Write(p []byte) (int, error) {
	if s.State() == StateClosed {
		return 0, ErrClosed
	}
	if len(p) == 0 {
		return 0, nil
	}
	n, ok, err := s.sendAll(p)
	if !ok {
		if err != nil {
			return n, err
		}
		return n, ErrClosed
	}
	return n, nil
}

func (s *Socket) consumeRecvLocked(n int) {
	s.appRecvOff += n
	unread := len(s.appRecvBuffer) - s.appRecvOff
	if unread == 0 {
		s.appRecvOff = 0
		if cap(s.appRecvBuffer) > 64*1024 {
			s.appRecvBuffer = nil
		} else {
			s.appRecvBuffer = s.appRecvBuffer[:0]
		}
	} else if s.appRecvOff > 64*1024 && s.appRecvOff >= len(s.appRecvBuffer)/2 {
		copy(s.appRecvBuffer, s.appRecvBuffer[s.appRecvOff:])
		s.appRecvBuffer = s.appRecvBuffer[:unread]
		s.appRecvOff = 0
	}

	s.bufMu.Lock()
	limit := s.bufferSizeLimit
	s.bufMu.Unlock()

	if limit <= 0 || unread < limit {
		s.recvDrainCond.Broadcast()
	}
}

// Recv reads up to size bytes from the logical stream, blocking until data arrives or the socket closes.
// Returns (nil, io.EOF) when the socket is closed and no buffered data remains.
func (s *Socket) Recv(size int) ([]byte, error) {
	if size <= 0 {
		if s.State() == StateClosed {
			s.recvMu.Lock()
			empty := len(s.appRecvBuffer)-s.appRecvOff == 0
			s.recvMu.Unlock()
			if empty {
				return nil, io.EOF
			}
		}
		return []byte{}, nil
	}

	s.recvMu.Lock()
	defer s.recvMu.Unlock()

	for len(s.appRecvBuffer)-s.appRecvOff == 0 && s.State() != StateClosed {
		s.recvCond.Wait()
	}

	unread := len(s.appRecvBuffer) - s.appRecvOff
	if unread == 0 && s.State() == StateClosed {
		return nil, io.EOF
	}

	n := size
	if n > unread {
		n = unread
	}
	ret := make([]byte, n)
	copy(ret, s.appRecvBuffer[s.appRecvOff:s.appRecvOff+n])
	s.consumeRecvLocked(n)

	return ret, nil
}

// Read implements io.Reader on top of the logical receive buffer.
func (s *Socket) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}

	s.recvMu.Lock()
	defer s.recvMu.Unlock()

	for len(s.appRecvBuffer)-s.appRecvOff == 0 && s.State() != StateClosed {
		s.recvCond.Wait()
	}

	unread := len(s.appRecvBuffer) - s.appRecvOff
	if unread == 0 && s.State() == StateClosed {
		return 0, io.EOF
	}

	n := copy(p, s.appRecvBuffer[s.appRecvOff:])
	s.consumeRecvLocked(n)

	return n, nil
}

// Close gracefully terminates the logical APTCP session and sends an authenticated CLOSE frame.
func (s *Socket) Close() error {
	return s.closeInternal(true)
}

func (s *Socket) closeInternal(sendCloseFrame bool) error {
	s.stateMu.Lock()
	if s.closing {
		closeDone := s.closeDone
		s.stateMu.Unlock()
		<-closeDone
		return nil
	}
	if s.State() == StateClosed {
		s.stateMu.Unlock()
		return nil
	}
	s.closing = true
	conn := s.conn
	sessID := s.sessionID
	sessKey := s.sessionKey
	st := s.State()
	closeDone := s.closeDone
	s.stateMu.Unlock()

	if sendCloseFrame && conn != nil && st != StateDisconnectedWaiting && st != StateClosed {
		var payload []byte
		if len(sessKey) > 0 && len(sessID) > 0 {
			nonce := make([]byte, nonceLen)
			_, _ = io.ReadFull(rand.Reader, nonce)
			sig := computeHMAC(sessKey, sessID, nonce, []byte("CLOSE"))
			payload = make([]byte, nonceLen+sessionIDLen+hmacLen)
			copy(payload[:nonceLen], nonce)
			copy(payload[nonceLen:nonceLen+sessionIDLen], sessID)
			copy(payload[nonceLen+sessionIDLen:], sig)
		}
		frame := packFrame(FrameClose, payload)
		// Apply write deadline before acquiring writeMu so a stalled concurrent
		// SendFrame cannot block Close() indefinitely.
		_ = conn.SetWriteDeadline(time.Now().Add(1 * time.Second))
		s.writeMu.Lock()
		_, writeErr := conn.Write(frame)
		s.writeMu.Unlock()
		if writeErr != nil {
			forceCloseConn(conn)
		} else {
			_ = conn.SetWriteDeadline(time.Time{})
		}
	}

	s.stateMu.Lock()
	s.setState(StateClosed)
	conn = s.conn
	s.conn = nil
	s.connGen++
	onClose := s.onClose
	s.stateMu.Unlock()

	if conn != nil {
		if sendCloseFrame {
			_ = conn.Close()
		} else {
			forceCloseConn(conn)
		}
	}

	s.bufMu.Lock()
	s.drainCond.Broadcast()
	s.bufMu.Unlock()

	s.recvMu.Lock()
	s.recvCond.Broadcast()
	s.recvDrainCond.Broadcast()
	s.recvMu.Unlock()

	if onClose != nil {
		onClose()
	}

	s.closeDoneOnce.Do(func() {
		close(closeDone)
	})
	return nil
}

// SimulateDisconnect forces a physical disconnect to test session resumption and backpressure.
func (s *Socket) SimulateDisconnect() {
	s.stateMu.Lock()
	gen := s.connGen
	s.stateMu.Unlock()
	s.handleDisconnect(gen)
}

func (s *Socket) handleDisconnect(gen uint64) {
	s.stateMu.Lock()
	if gen != s.connGen || s.closing || s.State() == StateClosed {
		s.stateMu.Unlock()
		return
	}
	st := s.State()
	var wakeReconnect func()
	if st == StateEstablished || st == StateResuming {
		log.Printf("PTCP: Physical connection lost. Waiting %v for reconnect...", s.timeout)
		s.setState(StateDisconnectedWaiting)
		s.disconnectTime = time.Now()
		wakeReconnect = s.onDisconnect
	}
	conn := s.conn
	s.conn = nil
	s.connGen++
	s.stateMu.Unlock()

	if conn != nil {
		forceCloseConn(conn)
	}

	s.recvMu.Lock()
	s.recvDrainCond.Broadcast()
	s.recvMu.Unlock()

	if wakeReconnect != nil {
		wakeReconnect()
	}
}

func (s *Socket) startReadLoop(conn net.Conn, gen uint64) {
	go s.readLoop(conn, gen)
}

func (s *Socket) readLoop(conn net.Conn, gen uint64) {
	for {
		s.recvMu.Lock()
		for {
			s.bufMu.Lock()
			limit := s.bufferSizeLimit
			s.bufMu.Unlock()

			s.stateMu.Lock()
			active := s.conn == conn && s.connGen == gen
			s.stateMu.Unlock()

			st := s.State()
			unread := len(s.appRecvBuffer) - s.appRecvOff
			if !active || limit <= 0 || unread < limit || st == StateClosed || st == StateDisconnectedWaiting {
				break
			}
			s.recvDrainCond.Wait()
		}
		s.recvMu.Unlock()

		st := s.State()
		if st == StateClosed || st == StateDisconnectedWaiting {
			return
		}

		s.stateMu.Lock()
		active := s.conn == conn && s.connGen == gen
		s.stateMu.Unlock()
		if !active {
			return
		}

		ftype, payload, err := readFrame(conn)
		if err != nil {
			s.handleDisconnect(gen)
			return
		}

		s.stateMu.Lock()
		active = s.conn == conn && s.connGen == gen && !s.closing && s.State() != StateClosed
		s.stateMu.Unlock()
		if !active {
			return
		}

		s.processFrame(ftype, payload)
	}
}

func (s *Socket) processFrame(ftype FrameType, payload []byte) {
	switch ftype {
	case FrameData:
		if len(payload) < 8 {
			return
		}
		seq := binary.BigEndian.Uint64(payload[:8])
		data := payload[8:]

		s.recvMu.Lock()
		if seq == s.recvSeq+1 {
			s.recvSeq = seq
			if s.appRecvOff > 0 && len(s.appRecvBuffer)+len(data) > cap(s.appRecvBuffer) {
				unread := len(s.appRecvBuffer) - s.appRecvOff
				copy(s.appRecvBuffer, s.appRecvBuffer[s.appRecvOff:])
				s.appRecvBuffer = s.appRecvBuffer[:unread]
				s.appRecvOff = 0
			}
			s.appRecvBuffer = append(s.appRecvBuffer, data...)
			s.recvCond.Broadcast()
		}
		ackSeq := s.recvSeq
		s.recvMu.Unlock()

		var ackPayload [8]byte
		binary.BigEndian.PutUint64(ackPayload[:], ackSeq)
		s.SendFrame(FrameAck, ackPayload[:])

	case FrameAck:
		if len(payload) < 8 {
			return
		}
		ackSeq := binary.BigEndian.Uint64(payload[:8])
		s.clearAckedLocked(ackSeq)

	case FrameClose:
		s.stateMu.Lock()
		sessKey := s.sessionKey
		sessID := s.sessionID
		s.stateMu.Unlock()

		if len(sessKey) > 0 && len(sessID) > 0 {
			if len(payload) < nonceLen+sessionIDLen+hmacLen {
				log.Printf("PTCP: Received malformed CLOSE frame. Ignoring.")
				return
			}
			nonce := payload[:nonceLen]
			recvSessID := payload[nonceLen : nonceLen+sessionIDLen]
			sig := payload[nonceLen+sessionIDLen : nonceLen+sessionIDLen+hmacLen]

			if !hmac.Equal(recvSessID, sessID) {
				log.Printf("PTCP: CLOSE frame session mismatch. Ignoring.")
				return
			}
			expectedSig := computeHMAC(sessKey, sessID, nonce, []byte("CLOSE"))
			if !hmac.Equal(expectedSig, sig) {
				log.Printf("PTCP: CLOSE frame signature invalid. Ignoring.")
				return
			}
		}

		log.Printf("PTCP: Received valid CLOSE from peer.")
		_ = s.closeInternal(false)
	}
}

func (s *Socket) compactRetransLocked() {
	remaining := len(s.retransQueue) - s.retransHead
	if remaining == 0 {
		s.retransHead = 0
		if cap(s.retransQueue) > 1024 {
			s.retransQueue = nil
		} else {
			s.retransQueue = s.retransQueue[:0]
		}
		return
	}
	if s.retransHead > 1024 && s.retransHead >= len(s.retransQueue)/2 {
		copy(s.retransQueue, s.retransQueue[s.retransHead:])
		for i := remaining; i < len(s.retransQueue); i++ {
			s.retransQueue[i].data = nil
		}
		s.retransQueue = s.retransQueue[:remaining]
		s.retransHead = 0
	}
}

func (s *Socket) clearAckedLocked(ackSeq uint64) {
	s.bufMu.Lock()
	for s.retransHead < len(s.retransQueue) && s.retransQueue[s.retransHead].seq <= ackSeq {
		s.currentRetransSize -= len(s.retransQueue[s.retransHead].data)
		s.retransQueue[s.retransHead].data = nil
		s.retransHead++
	}
	s.compactRetransLocked()
	if s.bufferSizeLimit <= 0 || s.currentRetransSize < s.bufferSizeLimit {
		s.drainCond.Broadcast()
	}
	s.bufMu.Unlock()
}

type seqData struct {
	seq  uint64
	data []byte
}

func (s *Socket) collectRetransAfter(ackSeq uint64) []seqData {
	s.bufMu.Lock()
	for s.retransHead < len(s.retransQueue) && s.retransQueue[s.retransHead].seq <= ackSeq {
		s.currentRetransSize -= len(s.retransQueue[s.retransHead].data)
		s.retransQueue[s.retransHead].data = nil
		s.retransHead++
	}
	s.compactRetransLocked()
	if s.bufferSizeLimit <= 0 || s.currentRetransSize < s.bufferSizeLimit {
		s.drainCond.Broadcast()
	}

	remaining := len(s.retransQueue) - s.retransHead
	items := make([]seqData, remaining)
	copy(items, s.retransQueue[s.retransHead:])
	s.bufMu.Unlock()
	return items
}