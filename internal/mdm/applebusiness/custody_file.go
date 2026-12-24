package applebusiness

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// FileResolver is the instance custody pattern for the customer's Apple
// Business API key: configuration names a canonical absolute path and the
// version expected there, never the credential. Each resolution re-reads the
// private file, so an operator replacing it (with a new version, and the
// configuration's version changed to match) is seen without a restart of the
// resolver itself; a file whose version differs is unavailable.
type FileResolver struct {
	instance InstanceID
	path     CredentialPath
	version  string
}

// credentialFile is the file document. Every field is required.
type credentialFile struct {
	Version       string    `json:"version"`
	ClientID      string    `json:"clientId"`
	KeyID         string    `json:"keyId"`
	PrivateKeyPEM string    `json:"privateKeyPem"`
	ExpiresAt     time.Time `json:"expiresAt"`
}

// NewFileResolver binds the instance to one canonical absolute path and the
// configured version. It reads nothing until Resolve.
func NewFileResolver(instance InstanceID, path CredentialPath, version string) (*FileResolver, error) {
	p := string(path)
	if instance == "" || p == "" || !filepath.IsAbs(p) || filepath.Clean(p) != p || strings.ContainsAny(p, "\r\n\t\x00") ||
		version == "" || strings.TrimSpace(version) != version || strings.ContainsAny(version, "\r\n\t\x00") {
		return nil, ErrInvalidInput
	}
	return &FileResolver{instance: instance, path: path, version: version}, nil
}

// Format keeps the bound path and version out of diagnostics.
func (*FileResolver) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "[apple business credential resolver]")
}

// Resolve authorises the exact instance and path together and returns the
// file's current snapshot. Every failure is the same opaque error: no path,
// file content or parse detail leaves this function.
func (r *FileResolver) Resolve(ctx context.Context, instance InstanceID, path CredentialPath) (CredentialMaterial, error) {
	if r == nil || ctx == nil || instance != r.instance || path != r.path {
		return CredentialMaterial{}, ErrCredentialUnavailable
	}
	if err := ctx.Err(); err != nil {
		return CredentialMaterial{}, err
	}
	// #nosec G304 -- administrator-configured canonical absolute custody path; private regular file checked below.
	file, err := os.OpenFile(string(r.path), os.O_RDONLY, 0)
	if err != nil {
		return CredentialMaterial{}, ErrCredentialUnavailable
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 || info.Size() > limits.CredentialFileBytes {
		return CredentialMaterial{}, ErrCredentialUnavailable
	}
	raw, err := io.ReadAll(io.LimitReader(file, limits.CredentialFileBytes+1))
	if err != nil || int64(len(raw)) > limits.CredentialFileBytes {
		return CredentialMaterial{}, ErrCredentialUnavailable
	}
	defer clear(raw)
	var document credentialFile
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&document) != nil {
		return CredentialMaterial{}, ErrCredentialUnavailable
	}
	var extra any
	if decoder.Decode(&extra) != io.EOF || document.Version != r.version || document.ClientID == "" || document.KeyID == "" ||
		document.PrivateKeyPEM == "" || document.ExpiresAt.IsZero() {
		return CredentialMaterial{}, ErrCredentialUnavailable
	}
	return CredentialMaterial{
		Version: document.Version, ClientID: document.ClientID, KeyID: document.KeyID,
		PrivateKeyPEM: document.PrivateKeyPEM, ExpiresAt: document.ExpiresAt.UTC(),
	}, nil
}
