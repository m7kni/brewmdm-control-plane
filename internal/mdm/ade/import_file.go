package ade

import (
	"io"
	"path/filepath"
)

// ReadImportTokenFile reads a canonical absolute operator path. The same kernel
// descriptor walk as FileTokenSource refuses symlinks in every path component,
// FIFOs, non-regular leaves, foreign ownership and group/world permissions.
// A token version is minted only after the caller verifies GET /account.
func ReadImportTokenFile(path string) ([]byte, error) {
	refused := failure("credential-load", "credential-unavailable", 0)
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || !printable(path, 4096) {
		return nil, refused
	}
	file, err := openPrivate(path)
	if err != nil {
		return nil, refused
	}
	defer func() { _ = file.Close() }()
	raw, err := io.ReadAll(io.LimitReader(file, maxTokenBytes+1))
	if err != nil || len(raw) == 0 || len(raw) > maxTokenBytes {
		clear(raw)
		return nil, refused
	}
	return raw, nil
}
