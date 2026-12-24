package ade

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"time"
)

const maxTokenBytes = 65536

type ServerToken struct {
	coordinates    CredentialCoordinates
	consumerKey    []byte
	consumerSecret []byte
	accessToken    []byte
	accessSecret   []byte
	expiresAt      time.Time
}

func (ServerToken) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, "[ADE token redacted]") }
func (t *ServerToken) Clear() {
	if t == nil {
		return
	}
	clear(t.consumerKey)
	clear(t.consumerSecret)
	clear(t.accessToken)
	clear(t.accessSecret)
	*t = ServerToken{}
}

// ParseServerToken accepts bytes whose version authority has already been verified.
// Clear wipes owned buffers only, not copies made by the Go runtime or JSON decoder.
func ParseServerToken(raw []byte, coordinates CredentialCoordinates, now time.Time) (*ServerToken, error) {
	invalid := func() (*ServerToken, error) { return nil, failure("credential-load", "credential-invalid", 0) }
	if len(raw) == 0 || len(raw) > maxTokenBytes {
		return invalid()
	}
	fields, err := object(raw)
	if err != nil {
		return invalid()
	}
	values := make([]string, 5)
	for i, key := range []string{"consumer_key", "consumer_secret", "access_token", "access_secret", "access_token_expiry"} {
		v, ok := fields[key]
		if !ok || json.Unmarshal(v, &values[i]) != nil || !printable(values[i], maxTokenBytes) {
			return invalid()
		}
	}
	expiry, err := timestamp(values[4])
	if err != nil || expiry.IsZero() {
		return invalid()
	}
	if !now.Before(expiry) {
		return nil, failure("credential-load", "credential-expired", 0)
	}
	return &ServerToken{coordinates, []byte(values[0]), []byte(values[1]), []byte(values[2]), []byte(values[3]), expiry}, nil
}

// object rejects duplicate keys and trailing JSON at each consumed object boundary.
func object(raw []byte) (map[string]json.RawMessage, error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	tok, err := d.Token()
	if err != nil || tok != json.Delim('{') {
		return nil, io.ErrUnexpectedEOF
	}
	out := make(map[string]json.RawMessage)
	for d.More() {
		k, err := d.Token()
		if err != nil {
			return nil, io.ErrUnexpectedEOF
		}
		key, ok := k.(string)
		if !ok {
			return nil, io.ErrUnexpectedEOF
		}
		if _, exists := out[key]; exists {
			return nil, io.ErrUnexpectedEOF
		}
		var v json.RawMessage
		if d.Decode(&v) != nil {
			return nil, io.ErrUnexpectedEOF
		}
		out[key] = v
	}
	if _, err := d.Token(); err != nil {
		return nil, io.ErrUnexpectedEOF
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, io.ErrUnexpectedEOF
	}
	return out, nil
}
func printable(s string, limit int) bool {
	if len(s) == 0 || len(s) > limit {
		return false
	}
	for _, c := range s {
		if c < 32 || c > 126 {
			return false
		}
	}
	return true
}
func timestamp(s string) (time.Time, error) {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil || t.IsZero() {
		return time.Time{}, io.ErrUnexpectedEOF
	}
	return t.UTC(), nil
}

type FileTokenSource struct{ now func() time.Time }

func (FileTokenSource) Format(s fmt.State, _ rune) {
	_, _ = io.WriteString(s, "[ADE file source redacted]")
}
func NewFileTokenSource(now func() time.Time) (*FileTokenSource, error) {
	if now == nil {
		now = time.Now
	}
	return &FileTokenSource{now}, nil
}
func validCoordinates(c CredentialCoordinates) bool {
	if !filepath.IsAbs(c.Reference) || filepath.Clean(c.Reference) != c.Reference || !printable(c.Reference, 4096) {
		return false
	}
	if len(c.Version) != 71 || !strings.HasPrefix(c.Version, "sha256:") {
		return false
	}
	for _, ch := range c.Version[7:] {
		if (ch < '0' || ch > '9') && (ch < 'a' || ch > 'f') {
			return false
		}
	}
	return true
}
func (s *FileTokenSource) Load(ctx context.Context, c CredentialCoordinates) (*ServerToken, error) {
	if !validCoordinates(c) {
		return nil, failure("credential-load", "credential-invalid", 0)
	}
	if ctx.Err() != nil {
		return nil, failure("credential-load", "cancelled", 0)
	}
	f, err := openPrivate(c.Reference)
	if err != nil {
		return nil, failure("credential-load", "credential-unavailable", 0)
	}
	defer func() { _ = f.Close() }()
	raw, err := io.ReadAll(io.LimitReader(f, maxTokenBytes+1))
	defer clear(raw)
	if err != nil || len(raw) > maxTokenBytes {
		return nil, failure("credential-load", "credential-invalid", 0)
	}
	if ctx.Err() != nil {
		return nil, failure("credential-load", "cancelled", 0)
	}
	expected, _ := hex.DecodeString(c.Version[7:])
	defer clear(expected)
	actual := sha256.Sum256(raw)
	if subtle.ConstantTimeCompare(actual[:], expected) != 1 {
		return nil, failure("credential-load", "credential-version-mismatch", 0)
	}
	return ParseServerToken(raw, c, s.now())
}
