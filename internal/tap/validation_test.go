package tap

import (
	"crypto/sha256"
	"encoding/json"
	"os"
	"testing"

	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

func TestCanonicalPublicGitRemoteMatchesFrozenPublicRemoteCorpus(t *testing.T) {
	raw, err := os.ReadFile("testdata/tap-public-remotes.v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var corpus []struct {
		Remote   string `json:"remote"`
		Expected string `json:"expected"`
	}
	if err := json.Unmarshal(raw, &corpus); err != nil {
		t.Fatal(err)
	}
	for _, row := range corpus {
		row := row
		t.Run(row.Remote, func(t *testing.T) {
			canonical, accepted := canonicalPublicGitRemote(row.Remote)
			wantAccepted := row.Expected == "accept"
			if accepted != wantAccepted || accepted && canonical != row.Remote {
				t.Fatalf("canonicalPublicGitRemote(%q) = %q, %v; want accepted=%v", row.Remote, canonical, accepted, wantAccepted)
			}
		})
	}
}

func TestCanonicalPublicGitRemoteFreezesNoCredentialHTTPSOrigin(t *testing.T) {
	t.Parallel()
	valid := []string{
		"https://git.example.com/owner/tap.git",
		"https://git.example.com/owner/tap",
		"https://xn--bcher-kva.example/owner/tap.git",
	}
	for _, value := range valid {
		value := value
		t.Run(value, func(t *testing.T) {
			t.Parallel()
			if canonical, ok := canonicalPublicGitRemote(value); !ok || canonical != value {
				t.Fatalf("canonicalPublicGitRemote(%q) = %q, %v", value, canonical, ok)
			}
		})
	}

	invalid := []string{
		"http://git.example.com/owner/tap.git",
		"https://user@git.example.com/owner/tap.git",
		"https://git.example.com:443/owner/tap.git",
		"https://git.example.com/owner/tap.git?token=synthetic",
		"https://git.example.com/owner/tap.git#fragment",
		"https://127.0.0.1/owner/tap.git",
		"https://localhost/owner/tap.git",
		"https://git.example.com/owner//tap.git",
		"https://git.example.com/owner/../tap.git",
		"https://Git.example.com/owner/tap.git",
		"git@git.example.com:owner/tap.git",
		"file:///tmp/tap",
	}
	for _, value := range invalid {
		value := value
		t.Run(value, func(t *testing.T) {
			t.Parallel()
			if canonical, ok := canonicalPublicGitRemote(value); ok {
				t.Fatalf("canonicalPublicGitRemote(%q) accepted %q", value, canonical)
			}
		})
	}
}

func TestTapNameUsesPinnedAllowedTapsContract(t *testing.T) {
	t.Parallel()
	for _, value := range []string{"homebrew/core", "owner/internal-tools"} {
		if !validTapName(value) {
			t.Fatalf("validTapName(%q) = false", value)
		}
	}
	for _, value := range []string{"", "Owner/repo", "owner", "owner/repo/formula"} {
		if validTapName(value) {
			t.Fatalf("validTapName(%q) = true", value)
		}
	}
}

func TestTapResultOutputIsPayloadFree(t *testing.T) {
	t.Parallel()
	empty := sha256.Sum256(nil)
	manifest := protocol.OperationOutputManifestV1{
		OperationBaseV1: protocol.OperationBaseV1{SchemaID: protocol.OperationOutputManifestV1SchemaID, ProtocolVersion: protocol.OperationCommandProtocolVersion},
		Disposition:     "not-captured",
		ChunkDigests:    []string{},
		AggregateDigest: encodeDigest(empty[:]),
	}
	if !notCapturedManifest(manifest) {
		t.Fatal("canonical payload-free manifest was refused")
	}
	manifest.Truncated = true
	if notCapturedManifest(manifest) {
		t.Fatal("truncated manifest was accepted as payload-free")
	}
}
