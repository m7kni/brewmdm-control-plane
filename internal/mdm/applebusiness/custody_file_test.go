package applebusiness

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeCredentialFile(t *testing.T, mode os.FileMode, document map[string]any) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "apple-business.json")
	raw, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestFileResolverReadsOnlyThePrivateVersionedFile(t *testing.T) {
	material, _ := fixtureMaterial(t, "file")
	document := map[string]any{"version": "v1", "clientId": material.ClientID, "keyId": material.KeyID, "privateKeyPem": material.PrivateKeyPEM, "expiresAt": "2026-06-30T00:00:00Z"}
	path := writeCredentialFile(t, 0o600, document)
	resolver, err := NewFileResolver("instance-a", CredentialPath(path), "v1")
	if err != nil {
		t.Fatal(err)
	}
	got, err := resolver.Resolve(t.Context(), "instance-a", CredentialPath(path))
	if err != nil || got.Version != "v1" || got.ClientID != material.ClientID || got.KeyID != material.KeyID || got.PrivateKeyPEM != material.PrivateKeyPEM || got.ExpiresAt.Format("2006-01-02") != "2026-06-30" {
		t.Fatalf("resolve: %v", err)
	}
	// The client signs with the resolved key, so the file is usable end to end.
	c, err := NewClient("instance-a", CredentialPath(path), resolver)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := signAssertion(got, fixtureTime); err != nil {
		t.Fatalf("resolved key cannot sign: %v", err)
	}
	// The file's expiry is in the past for the real clock: status still
	// reports it, so the expiry alarm can reach its expired window.
	if status, err := c.CredentialStatus(t.Context()); !errors.Is(err, ErrCredentialExpired) || !status.ExpiresAt.Equal(got.ExpiresAt) {
		t.Fatalf("status %v %v", status.ExpiresAt, err)
	}

	refusals := map[string]func() error{
		"another instance": func() error { _, err := resolver.Resolve(t.Context(), "instance-b", CredentialPath(path)); return err },
		"another path": func() error {
			_, err := resolver.Resolve(t.Context(), "instance-a", CredentialPath(path+".other"))
			return err
		},
		"group-readable file": func() error {
			p := writeCredentialFile(t, 0o640, document)
			r, _ := NewFileResolver("instance-a", CredentialPath(p), "v1")
			_, err := r.Resolve(t.Context(), "instance-a", CredentialPath(p))
			return err
		},
		"version mismatch": func() error {
			r, _ := NewFileResolver("instance-a", CredentialPath(path), "v2")
			_, err := r.Resolve(t.Context(), "instance-a", CredentialPath(path))
			return err
		},
		"unknown field": func() error {
			extra := map[string]any{"token": "x"}
			for k, v := range document {
				extra[k] = v
			}
			p := writeCredentialFile(t, 0o600, extra)
			r, _ := NewFileResolver("instance-a", CredentialPath(p), "v1")
			_, err := r.Resolve(t.Context(), "instance-a", CredentialPath(p))
			return err
		},
		"missing expiry": func() error {
			partial := map[string]any{}
			for k, v := range document {
				if k != "expiresAt" {
					partial[k] = v
				}
			}
			p := writeCredentialFile(t, 0o600, partial)
			r, _ := NewFileResolver("instance-a", CredentialPath(p), "v1")
			_, err := r.Resolve(t.Context(), "instance-a", CredentialPath(p))
			return err
		},
		"missing file": func() error {
			p := filepath.Join(t.TempDir(), "absent.json")
			r, _ := NewFileResolver("instance-a", CredentialPath(p), "v1")
			_, err := r.Resolve(t.Context(), "instance-a", CredentialPath(p))
			return err
		},
	}
	for name, refuse := range refusals {
		err := refuse()
		if !errors.Is(err, ErrCredentialUnavailable) {
			t.Errorf("%s: %v, want ErrCredentialUnavailable", name, err)
			continue
		}
		// The opaque error never carries the path or any file content.
		if strings.Contains(err.Error(), path) || strings.Contains(err.Error(), "BEGIN") || strings.Contains(err.Error(), material.ClientID) {
			t.Errorf("%s: error text leaks custody detail", name)
		}
	}
	for _, bad := range []string{"", "relative/path.json", "/tmp/../etc/key.json", "/tmp/key\n.json"} {
		if _, err := NewFileResolver("instance-a", CredentialPath(bad), "v1"); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("path %q accepted", bad)
		}
	}
	if formatted := fmt.Sprintf("%v %+v %#v", resolver, resolver, resolver); strings.Contains(formatted, path) || strings.Contains(formatted, "v1") {
		t.Fatal("diagnostic formatting leaks the bound path or version")
	}
}
