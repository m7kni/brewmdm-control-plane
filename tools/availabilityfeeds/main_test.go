package main

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/m7kni/brewmdm-control-plane/internal/availabilityindex"
)

// signed is the envelope upstream publishes: PS512 over the unencoded payload.
func signed(t *testing.T, key *rsa.PrivateKey, payload string) []byte {
	t.Helper()
	protected := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"PS512","b64":false,"crit":["b64"]}`))
	digest := sha512.Sum512([]byte(protected + "." + payload))
	signature, err := rsa.SignPSS(rand.Reader, key, crypto.SHA512, digest[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(map[string]any{"payload": payload, "signatures": []any{map[string]any{
		"protected": protected, "header": map[string]any{"kid": "homebrew-1"}, "signature": base64.RawURLEncoding.EncodeToString(signature),
	}}})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

const (
	formulae = `[
		{"name":"everywhere","tap":"homebrew/core","versions":{"bottle":true},"bottle":{"stable":{"files":{"all":{"url":"https://example.invalid/x"}}}}},
		{"name":"older-intel","tap":"homebrew/core","versions":{"bottle":true},"bottle":{"stable":{"files":{"arm64_tahoe":{},"big_sur":{},"x86_64_linux":{}}}}},
		{"name":"source-only","tap":"homebrew/core","versions":{"bottle":false},"bottle":{}},
		{"name":"arm-linux","tap":"homebrew/core","versions":{"bottle":true},"bottle":{"stable":{"files":{"arm64_linux":{}}}}}]`
	casks = `[
		{"token":"mac-app","tap":"homebrew/cask","supported_platforms":["tahoe","arm64_tahoe"]},
		{"token":"cli","tap":"homebrew/cask","supported_platforms":["arm64_tahoe","x86_64_linux"]}]`
)

func TestFeedsBecomeTheStatementsTheGeneratorReads(t *testing.T) {
	t.Parallel()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	fresh := now.Add(-time.Hour)
	for _, test := range []struct {
		name          string
		formula, cask []byte
		modified      time.Time
		refused       string
	}{
		{name: "current feeds", formula: signed(t, key, formulae), cask: signed(t, key, casks), modified: fresh},
		{name: "signed by another key", formula: signed(t, other, formulae), cask: signed(t, key, casks), modified: fresh, refused: "formula feed: could not verify"},
		{name: "cask download failed", formula: signed(t, key, formulae), modified: fresh, refused: "cask feed: status 503"},
		{name: "changed after signing", formula: signed(t, key, formulae), cask: []byte(strings.Replace(string(signed(t, key, casks)), "mac-app", "bad-app", 1)), modified: fresh, refused: "cask feed: could not verify"},
		{name: "not signed", formula: []byte(formulae), cask: signed(t, key, casks), modified: fresh, refused: "formula feed: could not verify"},
		{name: "future publication date", formula: signed(t, key, formulae), cask: signed(t, key, casks), modified: now.Add(time.Minute), refused: "not a current feed"},
		{name: "an old copy", formula: signed(t, key, formulae), cask: signed(t, key, casks), modified: now.Add(-8 * 24 * time.Hour), refused: "not a current feed"},
		{name: "no packages", formula: signed(t, key, `[]`), cask: signed(t, key, casks), modified: fresh, refused: "no packages"},
		{name: "bottles moved to another field", formula: signed(t, key, `[{"name":"x","tap":"homebrew/core","versions":{"bottle":true},"bottle":{"next":{}}}]`), cask: signed(t, key, casks), modified: fresh, refused: "lists 0 bottles"},
		{name: "unknown system", formula: signed(t, key, `[{"name":"x","tap":"homebrew/core","versions":{"bottle":true},"bottle":{"stable":{"files":{"riscv64_linux":{}}}}}]`), cask: signed(t, key, casks), modified: fresh, refused: "unknown bottle tag"},
		{name: "casks without platforms", formula: signed(t, key, formulae), cask: signed(t, key, `[{"token":"x","tap":"homebrew/cask"}]`), modified: fresh, refused: "expected fields"},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, modified := test.formula, test.modified
				if r.URL.Path == "/cask.jws.json" {
					body, modified = test.cask, test.modified.Add(-time.Minute)
				}
				if body == nil {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				w.Header().Set("Last-Modified", modified.Format(http.TimeFormat))
				_, _ = w.Write(body)
			}))
			t.Cleanup(server.Close)
			out := t.TempDir()
			err := run(context.Background(), server.Client(), server.URL+"/", &key.PublicKey, now, out)
			asOf, readErr := os.ReadFile(filepath.Join(out, "source-as-of")) // #nosec G304 -- a fixed name in a test directory.
			if test.refused != "" {
				if err == nil || !strings.Contains(err.Error(), test.refused) || readErr == nil {
					t.Fatalf("run = %v with a date written = %t, want a refusal about %q and no date", err, readErr == nil, test.refused)
				}
				if files, err := os.ReadDir(out); err != nil || len(files) != 0 {
					t.Fatalf("failed refresh left partial statements: %v, %v", files, err)
				}
				return
			}
			if err != nil || string(asOf) != "2026-12-20T10:59:00Z\n" {
				t.Fatalf("run = %v, as of %q; want the older of the two dates", err, asOf)
			}
			limits, err := availabilityindex.LimitsV1()
			if err != nil {
				t.Fatal(err)
			}
			got := map[string][3]uint8{}
			for _, name := range []string{"formula.json", "cask.json"} {
				raw, err := os.ReadFile(filepath.Join(out, name)) // #nosec G304 -- a fixed name in a test directory.
				if err != nil {
					t.Fatal(err)
				}
				if strings.Contains(string(raw), "http") {
					t.Fatalf("%s carries a download address", name)
				}
				entries, err := availabilityindex.ParseStatements(raw, limits)
				if err != nil {
					t.Fatal(err)
				}
				for _, entry := range entries {
					got[entry.Identity] = [3]uint8{entry.KnownMask, entry.BottleMask, entry.HardRefusedMask}
				}
			}
			// Bit 0 is macOS on arm64, then macOS on x86_64, Linux on arm64 and Linux on x86_64.
			want := map[string][3]uint8{
				"everywhere": {0b1111, 0b1111, 0}, "older-intel": {0b1111, 0b1011, 0}, "source-only": {0b1111, 0, 0}, "arm-linux": {0b1111, 0b0100, 0},
				"mac-app": {0b1111, 0, 0b1100}, "cli": {0b1111, 0, 0b0100},
			}
			if len(got) != len(want) {
				t.Fatalf("statements = %v, want %v", got, want)
			}
			for identity, masks := range want {
				if got[identity] != masks {
					t.Errorf("%s = %04b, want %04b", identity, got[identity], masks)
				}
			}
		})
	}
}
