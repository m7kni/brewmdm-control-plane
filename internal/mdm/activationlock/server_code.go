package activationlock

import (
	"bytes"
	"crypto/pbkdf2"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
)

// Apple's "Creating and using bypass codes" sample fixes every number here:
// 16 random bytes, a four-byte zero salt, 50,000 rounds of PBKDF2-HMAC-SHA256,
// a 32-symbol alphabet and dashes after the 5th, 10th, 14th, 18th and 22nd
// symbols. Changing any of them yields codes Apple cannot match.
const (
	serverCodeRawBytes   = 16
	serverCodeRounds     = 50000
	serverCodeHashBytes  = sha256.Size
	serverCodeSymbols    = "0123456789ACDEFGHJKLMNPQRTUVWXYZ"
	serverCodeHexDigits  = "0123456789ABCDEF"
	ServerBypassCodeSize = 31
)

var serverCodeSalt = []byte{0, 0, 0, 0}

var ErrServerCodeUnavailable = errors.New("activation lock server bypass code could not be created")

// ServerBypassCode is one server-created Activation Lock bypass code, made the
// way Apple's sample makes it. The dash-grouped code is the only form that can
// later clear the lock and is what goes into sealed custody. The escrow key is
// the uppercase hex PBKDF2 hash Apple's sample prints; it is what the Device
// Assignment request sends, and the code cannot be recovered from it.
type ServerBypassCode struct {
	code      []byte
	escrowKey []byte
}

// Format has a value receiver so a dereferenced code is redacted too.
func (ServerBypassCode) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "[activation lock server bypass code redacted]")
}

// NewServerBypassCode reads exactly 16 bytes from random and derives the code
// and escrow key. A short read returns no code.
func NewServerBypassCode(random io.Reader) (*ServerBypassCode, error) {
	if random == nil {
		return nil, ErrServerCodeUnavailable
	}
	var raw [serverCodeRawBytes]byte
	defer clear(raw[:])
	if _, err := io.ReadFull(random, raw[:]); err != nil {
		return nil, ErrServerCodeUnavailable
	}
	return serverBypassCode(raw)
}

func serverBypassCode(raw [serverCodeRawBytes]byte) (*ServerBypassCode, error) {
	// crypto/pbkdf2 takes the password as a string; Apple hashes the raw
	// bytes, not the printed code.
	hash, err := pbkdf2.Key(sha256.New, string(raw[:]), serverCodeSalt, serverCodeRounds, serverCodeHashBytes)
	if err != nil {
		return nil, ErrServerCodeUnavailable
	}
	defer clear(hash)
	key := make([]byte, 0, 2*len(hash))
	for _, b := range hash {
		key = append(key, serverCodeHexDigits[b>>4], serverCodeHexDigits[b&0x0f])
	}
	return &ServerBypassCode{code: encodeServerCode(raw), escrowKey: key}, nil
}

// encodeServerCode reads the 128 bits most significant first, five at a time,
// and the last three bits as one final symbol, as Apple's sample does.
func encodeServerCode(raw [serverCodeRawBytes]byte) []byte {
	out := make([]byte, 0, ServerBypassCodeSize)
	symbols := 0
	emit := func(v uint32) {
		out = append(out, serverCodeSymbols[v])
		symbols++
		switch symbols {
		case 5, 10, 14, 18, 22:
			out = append(out, '-')
		}
	}
	var acc uint32
	var bits uint
	for _, b := range raw {
		acc = acc<<8 | uint32(b)
		bits += 8
		for bits >= 5 {
			bits -= 5
			emit((acc >> bits) & 0x1f)
		}
	}
	if bits > 0 {
		emit(acc & (1<<bits - 1))
	}
	return out
}

// ParseServerBypassCode rebuilds a held server code from its dash-grouped form,
// so a reconfirmed retry can send the same escrow key again. It accepts only
// the exact form NewServerBypassCode prints.
func ParseServerBypassCode(code []byte) (*ServerBypassCode, error) {
	if len(code) != ServerBypassCodeSize {
		return nil, ErrCodeInvalid
	}
	var raw [serverCodeRawBytes]byte
	defer clear(raw[:])
	var acc uint32
	var bits uint
	filled, symbols := 0, 0
	for i, c := range code {
		switch i {
		case 5, 11, 16, 21, 26:
			if c != '-' {
				return nil, ErrCodeInvalid
			}
			continue
		}
		v := bytes.IndexByte([]byte(serverCodeSymbols), c)
		width := uint(5)
		if symbols == 25 {
			width = 3
		}
		if v < 0 || v >= 1<<width {
			return nil, ErrCodeInvalid
		}
		symbols++
		acc = acc<<width | uint32(v) // #nosec G115 -- v is checked to lie in [0, 1<<width) above.
		bits += width
		for bits >= 8 {
			bits -= 8
			raw[filled] = byte(acc >> bits) // #nosec G115 -- the byte conversion keeps the low eight bits on purpose.
			filled++
		}
	}
	if symbols != 26 || filled != serverCodeRawBytes || bits != 0 {
		return nil, ErrCodeInvalid
	}
	return serverBypassCode(raw)
}

// Code returns a caller-owned copy of the dash-grouped code, for sealing.
func (c *ServerBypassCode) Code() []byte { return append([]byte(nil), c.code...) }

// EscrowKey returns the hex escrow key for the Device Assignment request.
func (c *ServerBypassCode) EscrowKey() string { return string(c.escrowKey) }

// Clear zeroes both forms. The value is unusable afterwards.
func (c *ServerBypassCode) Clear() {
	if c == nil {
		return
	}
	clear(c.code)
	clear(c.escrowKey)
	c.code, c.escrowKey = nil, nil
}
