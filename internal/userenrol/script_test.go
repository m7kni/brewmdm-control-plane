package userenrol

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/endpoint"
	"github.com/m7kni/brewmdm-control-plane/internal/update"
)

func testSetup() (endpoint.UserSignInAuthorization, update.InstallPackage) {
	return endpoint.UserSignInAuthorization{ID: uuid.MustParse("11111111-1111-4111-8111-111111111111"), InstanceID: uuid.MustParse("22222222-2222-4222-8222-222222222222"), Capability: strings.Repeat("c", 43), ExpiresAt: time.Date(2031, 2, 3, 4, 5, 0, 0, time.UTC)},
		update.InstallPackage{Version: "1.2.3", Variant: "test", SHA256: sha256.Sum256([]byte("package")), Size: 7}
}

// The script is valid shell, never passes the capability to a command other
// than a shell builtin, and refuses to run unprivileged before it does anything.
func TestAgentSetupScript(t *testing.T) {
	t.Parallel()
	minted, offered := testSetup()
	script, err := agentSetupScript("https://devices.example.test", minted, offered)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), AgentSetupName)
	if err := os.WriteFile(path, script, 0o600); err != nil {
		t.Fatal(err)
	}
	if output, err := exec.CommandContext(t.Context(), "/bin/sh", "-n", path).CombinedOutput(); err != nil { // #nosec G204 -- the test's own file.
		t.Fatalf("script does not parse: %v %s", err, output)
	}
	uses := 0
	for line := range bytes.Lines(script) {
		if bytes.Contains(line, []byte(minted.Capability)) {
			uses++
			if !bytes.HasPrefix(line, []byte("printf '%s' '"+minted.Capability+"' > \"$work/")) {
				t.Errorf("the capability leaves the builtin: %s", line)
			}
		}
	}
	if uses != 1 {
		t.Errorf("capability lines = %d, want 1", uses)
	}
	for _, want := range []string{`"enrollmentTokenSource":"file"`, "https://devices.example.test", hex.EncodeToString(offered.SHA256[:]), "-m 0600", "-m 0700 /private/var/db/brewmdm-bootstrap", "-m 0644", AgentPackageName} {
		if !bytes.Contains(script, []byte(want)) {
			t.Errorf("script omits %q", want)
		}
	}
	// The instance and authorisation IDs select the agent's signed prepare,
	// which needs a response-signing key (#4331).
	for _, unwanted := range []string{"instanceId", "authorizationId", minted.ID.String(), minted.InstanceID.String()} {
		if bytes.Contains(script, []byte(unwanted)) {
			t.Errorf("script carries %q", unwanted)
		}
	}
}

// Nothing that could leave its quotes reaches the script.
func TestAgentSetupScriptRefusesUnsafeInputs(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(*string, *endpoint.UserSignInAuthorization){
		"origin quote":  func(origin *string, _ *endpoint.UserSignInAuthorization) { *origin = "https://a.test'; id; '" },
		"origin path":   func(origin *string, _ *endpoint.UserSignInAuthorization) { *origin = "https://a.test/x" },
		"origin scheme": func(origin *string, _ *endpoint.UserSignInAuthorization) { *origin = "http://a.test" },
		"capability quote": func(_ *string, minted *endpoint.UserSignInAuthorization) {
			minted.Capability = strings.Repeat("c", 42) + "'"
		},
		"capability length": func(_ *string, minted *endpoint.UserSignInAuthorization) { minted.Capability = "c" },
	} {
		minted, offered := testSetup()
		origin := "https://devices.example.test"
		change(&origin, &minted)
		if script, err := agentSetupScript(origin, minted, offered); err == nil || script != nil {
			t.Errorf("%s was admitted", name)
		}
	}
}
