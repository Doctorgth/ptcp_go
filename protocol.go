package aptcp

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
)

// RFC 3526 2048-bit MODP Group
const dhPHex = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74" +
	"020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437" +
	"4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED" +
	"EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05" +
	"98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB" +
	"9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B" +
	"E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718" +
	"3995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF"

const (
	dhKeySize             = 256
	sessionIDLen          = 16
	nonceLen              = 8
	hmacLen               = 32
	maxFrameSize          = 64 * 1024 * 1024 // 64 MB sanity bound
	maxDataPayloadSize    = maxFrameSize - 1 - 8
	maxHandshakeFrameSize = 4096
)

var (
	dhP     *big.Int
	dhPSub1 *big.Int
	dhG     = big.NewInt(2)
	bigOne  = big.NewInt(1)
)

func init() {
	var ok bool
	dhP, ok = new(big.Int).SetString(dhPHex, 16)
	if !ok {
		panic("aptcp: failed to parse DH_P prime")
	}
	dhPSub1 = new(big.Int).Sub(dhP, bigOne)
}

var (
	ErrClosed           = errors.New("aptcp: socket is closed")
	ErrHandshakeTimeout = errors.New("aptcp: handshake timed out or server unavailable")
	ErrServerClosed     = errors.New("aptcp: server is closed")
	ErrInvalidFrame     = errors.New("aptcp: invalid or malformed frame")
)

// State represents the APTCP logical socket state machine.
type State int32

const (
	StateConnecting          State = 1
	StateEstablished         State = 2
	StateDisconnectedWaiting State = 3
	StateResuming            State = 4
	StateClosed              State = 5
)

func (s State) String() string {
	switch s {
	case StateConnecting:
		return "CONNECTING"
	case StateEstablished:
		return "ESTABLISHED"
	case StateDisconnectedWaiting:
		return "DISCONNECTED_WAITING"
	case StateResuming:
		return "RESUMING"
	case StateClosed:
		return "CLOSED"
	default:
		return fmt.Sprintf("UNKNOWN(%d)", int(s))
	}
}

// FrameType identifies the protocol frame type on the wire.
type FrameType uint8

const (
	FrameHandshakeInit   FrameType = 1
	FrameHandshakeAck    FrameType = 2
	FrameData            FrameType = 3
	FrameAck             FrameType = 4
	FrameResumeInit      FrameType = 5
	FrameResumeAck       FrameType = 6
	FrameClose           FrameType = 7
	FrameResumeChallenge FrameType = 8
	FrameResumeResponse  FrameType = 9
)

func (f FrameType) String() string {
	switch f {
	case FrameHandshakeInit:
		return "HANDSHAKE_INIT"
	case FrameHandshakeAck:
		return "HANDSHAKE_ACK"
	case FrameData:
		return "DATA"
	case FrameAck:
		return "ACK"
	case FrameResumeInit:
		return "RESUME_INIT"
	case FrameResumeAck:
		return "RESUME_ACK"
	case FrameClose:
		return "CLOSE"
	case FrameResumeChallenge:
		return "RESUME_CHALLENGE"
	case FrameResumeResponse:
		return "RESUME_RESPONSE"
	default:
		return fmt.Sprintf("UNKNOWN(0x%02x)", uint8(f))
	}
}

func generateDHPrivateKey() (*big.Int, error) {
	buf := make([]byte, dhKeySize)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return nil, err
	}
	return new(big.Int).SetBytes(buf), nil
}

func dhPublicKeyBytes(priv *big.Int) []byte {
	pub := new(big.Int).Exp(dhG, priv, dhP)
	out := make([]byte, dhKeySize)
	pub.FillBytes(out)
	return out
}

func dhSessionKey(peerPubBytes []byte, priv *big.Int) ([]byte, error) {
	if len(peerPubBytes) != dhKeySize {
		return nil, fmt.Errorf("%w: invalid DH public key length %d", ErrInvalidFrame, len(peerPubBytes))
	}
	peerPub := new(big.Int).SetBytes(peerPubBytes)
	if peerPub.Cmp(bigOne) <= 0 || peerPub.Cmp(dhPSub1) >= 0 {
		return nil, fmt.Errorf("%w: DH public key out of valid range", ErrInvalidFrame)
	}
	shared := new(big.Int).Exp(peerPub, priv, dhP)
	sharedBytes := make([]byte, dhKeySize)
	shared.FillBytes(sharedBytes)
	sum := sha256.Sum256(sharedBytes)
	return sum[:], nil
}

func computeHMAC(key []byte, parts ...[]byte) []byte {
	mac := hmac.New(sha256.New, key)
	for _, p := range parts {
		mac.Write(p)
	}
	return mac.Sum(nil)
}

func packFrame(ftype FrameType, payload []byte) []byte {
	length := uint32(1 + len(payload))
	frame := make([]byte, 4+1+len(payload))
	binary.BigEndian.PutUint32(frame[:4], length)
	frame[4] = byte(ftype)
	copy(frame[5:], payload)
	return frame
}

func readFrame(r io.Reader) (FrameType, []byte, error) {
	return readFrameWithLimit(r, maxFrameSize)
}

func readFrameWithLimit(r io.Reader, limit uint32) (FrameType, []byte, error) {
	var lenBuf [4]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return 0, nil, err
	}
	length := binary.BigEndian.Uint32(lenBuf[:])
	if length < 1 || length > limit {
		return 0, nil, fmt.Errorf("%w: length %d", ErrInvalidFrame, length)
	}
	body := make([]byte, length)
	if _, err := io.ReadFull(r, body); err != nil {
		return 0, nil, err
	}
	return FrameType(body[0]), body[1:], nil
}
