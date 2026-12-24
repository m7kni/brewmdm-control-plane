package versionlock

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestAuthorManifestClosesAndCanonicalisesBrewfile(t *testing.T) {
	source := []byte("brew \"curl\"\nbrew \"homebrew/core/zlib\"\n")
	raw := []byte(`{"formula_tap_git_head":"1111111111111111111111111111111111111111","metadata":{"generated_at":1787572800,"bottle_tag":"arm64_sonoma"},"formulae":{
 "curl":{"stable_version":"8.0","revision":1,"stable_dependencies":["zlib",{"make":":build"}],"bottle_checksum":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
 "zlib":{"stable_version":"1.0","bottle_tag":":all","bottle_checksum":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}}}`)
	hash := sha256.Sum256(source)
	snapshot := sha256.Sum256(raw)
	id := uuid.New()
	first, err := authorManifest(id, source, hash[:], raw, snapshot)
	if err != nil {
		t.Fatal(err)
	}
	second, err := authorManifest(id, source, hash[:], raw, snapshot)
	if err != nil {
		t.Fatal(err)
	}
	_, expected, err := CanonicalManifest(first)
	if err != nil {
		t.Fatal(err)
	}
	_, actual, err := CanonicalManifest(second)
	if err != nil || actual != expected {
		t.Fatalf("repeat digest %q, want %q: %v", actual, expected, err)
	}
	if first.Snapshot.ID != hex.EncodeToString(snapshot[:]) || len(first.Formulae) != 2 || first.Formulae[0].Identity != "homebrew/core/curl" || first.Formulae[0].Revision != 1 || len(first.Formulae[0].Dependencies) != 1 || first.Formulae[0].Dependencies[0] != "homebrew/core/zlib" || first.Formulae[1].Bottles[0].Tag != "all" {
		t.Fatalf("wrong closure: %+v", first)
	}
	if _, err := authorManifest(id, source, snapshot[:], raw, snapshot); !errors.Is(err, ErrConflict) {
		t.Fatalf("mismatched digest: %v", err)
	}
	for _, text := range []string{`cask "curl"`, `brew "curl", args: ["build-from-source"]`, `brew "other/tap/curl"`, `brew "missing"`} {
		source := []byte(text)
		digest := sha256.Sum256(source)
		if _, err := authorManifest(id, source, digest[:], raw, snapshot); !errors.Is(err, ErrInvalidContract) {
			t.Errorf("must refuse %q: %v", text, err)
		}
	}
	for _, change := range []struct{ member, replacement string }{
		{`"zlib":{"stable_version"`, `"missing":{"stable_version"`},
		{`"arm64_sonoma"`, `"x86_64_linux"`},
		{`"bottle_checksum":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"`, `"bottle_checksum":""`},
	} {
		changed := []byte(strings.Replace(string(raw), change.member, change.replacement, 1))
		if _, err := authorManifest(id, source, hash[:], changed, sha256.Sum256(changed)); !errors.Is(err, ErrInvalidContract) {
			t.Errorf("must refuse change %q: %v", change, err)
		}
	}
}
