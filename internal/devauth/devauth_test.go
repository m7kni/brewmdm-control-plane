package devauth_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/devauth"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
)

type auditorFunc func(context.Context, devauth.UseEvent) error

func (fn auditorFunc) DevAuthUsed(ctx context.Context, event devauth.UseEvent) error {
	return fn(ctx, event)
}

func TestNewEnabledGeneratesCredentialFromProtocolBound(t *testing.T) {
	t.Parallel()

	raw := bytes.Repeat([]byte{0x5a}, int(browserauth.BrowserAuthGeneralSessionTokenBytes))
	_, credential, err := devauth.New(true, nil, bytes.NewReader(raw), auditorFunc(func(context.Context, devauth.UseEvent) error { return nil }))
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	want := base64.RawURLEncoding.EncodeToString(raw)
	if got := string(credential.Presentation()); got != want {
		t.Fatalf("credential presentation = %q, want generated canonical base64url material", got)
	}
}

func TestNewRejectsEnabledModeWithProductionIndicators(t *testing.T) {
	t.Parallel()

	authenticator, credential, err := devauth.New(true, []string{"deployment-environment"}, bytes.NewReader(make([]byte, browserauth.BrowserAuthGeneralSessionTokenBytes)), auditorFunc(func(context.Context, devauth.UseEvent) error { return nil }))
	if !errors.Is(err, devauth.ErrProductionConflict) {
		t.Fatalf("New() error = %v, want production conflict", err)
	}
	if authenticator != nil || len(credential.Presentation()) != 0 {
		t.Fatal("New() returned verifier or credential for production-conflicted configuration")
	}
}

func TestNewEnabledRequiresAuditor(t *testing.T) {
	t.Parallel()

	authenticator, credential, err := devauth.New(true, nil, bytes.NewReader(make([]byte, browserauth.BrowserAuthGeneralSessionTokenBytes)), nil)
	if !errors.Is(err, devauth.ErrUnavailable) {
		t.Fatalf("New() error = %v, want unavailable without auditor", err)
	}
	if authenticator != nil || len(credential.Presentation()) != 0 {
		t.Fatal("New() returned verifier or credential without auditor")
	}
}

func TestNewEnabledRequiresRandomSource(t *testing.T) {
	t.Parallel()

	defer func() {
		if recovered := recover(); recovered != nil {
			t.Errorf("New() panicked without random source: %v", recovered)
		}
	}()
	authenticator, credential, err := devauth.New(true, nil, nil, auditorFunc(func(context.Context, devauth.UseEvent) error { return nil }))
	if !errors.Is(err, devauth.ErrUnavailable) {
		t.Fatalf("New() error = %v, want unavailable without random source", err)
	}
	if authenticator != nil || len(credential.Presentation()) != 0 {
		t.Fatal("New() returned verifier or credential without random source")
	}
}

func TestDisabledAuthenticatorRefusesWithoutSecurityDependencies(t *testing.T) {
	t.Parallel()

	authenticator, credential, err := devauth.New(false, []string{"ignored-while-disabled"}, nil, nil)
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	if authenticator == nil || len(credential.Presentation()) != 0 {
		t.Fatal("New() did not return an empty fail-closed authenticator")
	}
	if err := authenticator.Authenticate(context.Background(), "https://localhost", nil); !errors.Is(err, devauth.ErrRefused) {
		t.Fatalf("Authenticate() error = %v, want default refusal", err)
	}
}

func TestAuthenticateAcceptsGeneratedCredentialForLocalOriginAndAuditsUse(t *testing.T) {
	t.Parallel()

	var events []devauth.UseEvent
	authenticator, credential, err := devauth.New(true, nil, bytes.NewReader(make([]byte, browserauth.BrowserAuthGeneralSessionTokenBytes)), auditorFunc(func(_ context.Context, event devauth.UseEvent) error {
		events = append(events, event)
		return nil
	}))
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	if err := authenticator.Authenticate(context.Background(), "https://localhost", credential.Presentation()); err != nil {
		t.Fatalf("Authenticate() error = %v", err)
	}
	if len(events) != 1 || events[0].Outcome != devauth.OutcomeAccepted {
		t.Fatalf("audit events = %#v, want one bounded accepted event", events)
	}
}

func TestAuthenticateRefusesPublicAndInvalidUsesWithoutCredentialOracle(t *testing.T) {
	t.Parallel()

	var events []devauth.UseEvent
	authenticator, credential, err := devauth.New(true, nil, bytes.NewReader(make([]byte, browserauth.BrowserAuthGeneralSessionTokenBytes)), auditorFunc(func(_ context.Context, event devauth.UseEvent) error {
		events = append(events, event)
		return nil
	}))
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	publicError := authenticator.Authenticate(context.Background(), "https://control.example.test", credential.Presentation())
	invalidError := authenticator.Authenticate(context.Background(), "https://localhost", []byte("not-the-credential"))
	if !errors.Is(publicError, devauth.ErrRefused) || !errors.Is(invalidError, devauth.ErrRefused) || publicError.Error() != invalidError.Error() {
		t.Fatalf("Authenticate() public error=%v invalid error=%v, want indistinguishable refusal", publicError, invalidError)
	}
	if len(events) != 2 || events[0].Outcome != devauth.OutcomeRefused || events[1].Outcome != devauth.OutcomeRefused {
		t.Fatalf("audit events = %#v, want one bounded refused event per use", events)
	}
}

func TestAuthenticateFailsClosedWhenAuditCannotRecordUse(t *testing.T) {
	t.Parallel()

	authenticator, credential, err := devauth.New(true, nil, bytes.NewReader(make([]byte, browserauth.BrowserAuthGeneralSessionTokenBytes)), auditorFunc(func(context.Context, devauth.UseEvent) error {
		return errors.New("audit unavailable")
	}))
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	if err := authenticator.Authenticate(context.Background(), "https://localhost", credential.Presentation()); !errors.Is(err, devauth.ErrUnavailable) {
		t.Fatalf("Authenticate() error = %v, want unavailable when audit fails", err)
	}
}

func TestCredentialFormattingAndLoggingAreRedacted(t *testing.T) {
	t.Parallel()

	_, credential, err := devauth.New(true, nil, bytes.NewReader(bytes.Repeat([]byte{0x5a}, int(browserauth.BrowserAuthGeneralSessionTokenBytes))), auditorFunc(func(context.Context, devauth.UseEvent) error { return nil }))
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	presentation := string(credential.Presentation())
	formatted := fmt.Sprintf("%s %v %+v %#v %x", credential, credential, credential, credential, credential)
	encoded, err := json.Marshal(credential)
	if err != nil {
		t.Fatalf("Marshal() error = %v", err)
	}
	if string(encoded) != `"[REDACTED]"` {
		t.Fatalf("Marshal() = %s, want explicit redaction", encoded)
	}
	var logged strings.Builder
	logger := slog.New(slog.NewJSONHandler(&logged, nil))
	logger.Info("credential", "credential", credential)
	for name, output := range map[string]string{"formatted": formatted, "json": string(encoded), "log": logged.String()} {
		if strings.Contains(output, presentation) {
			t.Fatalf("%s output leaked credential presentation", name)
		}
	}
}

func TestWriteCredentialFileCreatesOwnerOnlyPresentation(t *testing.T) {
	t.Parallel()

	authenticator, credential, err := devauth.New(true, nil, bytes.NewReader(make([]byte, browserauth.BrowserAuthGeneralSessionTokenBytes)), auditorFunc(func(context.Context, devauth.UseEvent) error { return nil }))
	if err != nil || authenticator == nil {
		t.Fatalf("New() authenticator=%v error=%v", authenticator, err)
	}
	path := filepath.Join(t.TempDir(), "dev-auth")
	if err := devauth.WriteCredentialFile(path, credential); err != nil {
		t.Fatalf("WriteCredentialFile() error = %v", err)
	}
	got, err := os.ReadFile(path) // #nosec G304 -- path is test-owned under t.TempDir
	if err != nil {
		t.Fatalf("ReadFile() error = %v", err)
	}
	if !bytes.Equal(got, credential.Presentation()) {
		t.Fatal("credential file did not contain the generated presentation")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat() error = %v", err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("credential file mode = %04o, want 0600", got)
	}
}

func TestCredentialFileLeaseSerializesPublishersUntilRelease(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "dev-auth")
	first, err := devauth.AcquireCredentialFileLease(path)
	if err != nil {
		t.Fatalf("AcquireCredentialFileLease(first) error = %v", err)
	}
	if _, err := devauth.AcquireCredentialFileLease(path); !errors.Is(err, devauth.ErrUnavailable) {
		t.Fatalf("AcquireCredentialFileLease(concurrent) error = %v, want unavailable", err)
	}
	if err := first.Release(); err != nil {
		t.Fatalf("Release(first) error = %v", err)
	}
	second, err := devauth.AcquireCredentialFileLease(path)
	if err != nil {
		t.Fatalf("AcquireCredentialFileLease(after release) error = %v", err)
	}
	if err := second.Release(); err != nil {
		t.Fatalf("Release(second) error = %v", err)
	}
}

func TestWriteCredentialFileReplacesStaleOwnerOnlyCredential(t *testing.T) {
	t.Parallel()

	_, stale, err := devauth.New(true, nil, bytes.NewReader(bytes.Repeat([]byte{0x11}, int(browserauth.BrowserAuthGeneralSessionTokenBytes))), auditorFunc(func(context.Context, devauth.UseEvent) error { return nil }))
	if err != nil {
		t.Fatalf("New(stale) error = %v", err)
	}
	_, current, err := devauth.New(true, nil, bytes.NewReader(bytes.Repeat([]byte{0x22}, int(browserauth.BrowserAuthGeneralSessionTokenBytes))), auditorFunc(func(context.Context, devauth.UseEvent) error { return nil }))
	if err != nil {
		t.Fatalf("New(current) error = %v", err)
	}
	path := filepath.Join(t.TempDir(), "dev-auth")
	if err := devauth.WriteCredentialFile(path, stale); err != nil {
		t.Fatalf("WriteCredentialFile(stale) error = %v", err)
	}
	lease := acquireCredentialFileLease(t, path)
	if err := lease.WriteCredentialFile(path, current); err != nil {
		t.Fatalf("WriteCredentialFile(current) error = %v", err)
	}
	got, err := os.ReadFile(path) // #nosec G304 -- path is test-owned under t.TempDir
	if err != nil {
		t.Fatalf("ReadFile() error = %v", err)
	}
	if !bytes.Equal(got, current.Presentation()) {
		t.Fatal("replacement credential file did not contain the current presentation")
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0o600 || info.Mode()&os.ModeSymlink != 0 {
		t.Fatalf("replacement credential file info = (%v, %v), want owner-only regular non-symlink", info, err)
	}
}

func TestWriteCredentialFileReplacesInterruptedPartialPublication(t *testing.T) {
	t.Parallel()

	_, stale, err := devauth.New(true, nil, bytes.NewReader(bytes.Repeat([]byte{0x11}, int(browserauth.BrowserAuthGeneralSessionTokenBytes))), auditorFunc(func(context.Context, devauth.UseEvent) error { return nil }))
	if err != nil {
		t.Fatalf("New(stale) error = %v", err)
	}
	_, current, err := devauth.New(true, nil, bytes.NewReader(bytes.Repeat([]byte{0x22}, int(browserauth.BrowserAuthGeneralSessionTokenBytes))), auditorFunc(func(context.Context, devauth.UseEvent) error { return nil }))
	if err != nil {
		t.Fatalf("New(current) error = %v", err)
	}
	path := filepath.Join(t.TempDir(), "dev-auth")
	partial := stale.Presentation()[:len(stale.Presentation())/2]
	if err := os.WriteFile(path, partial, 0o600); err != nil {
		t.Fatalf("WriteFile(partial publication) error = %v", err)
	}
	lease := acquireCredentialFileLease(t, path)

	if err := lease.WriteCredentialFile(path, current); err != nil {
		t.Fatalf("WriteCredentialFile(current) error = %v, want interrupted publication replaced", err)
	}
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, current.Presentation()) { // #nosec G304 -- path is test-owned under t.TempDir
		t.Fatalf("credential after interrupted publication = %q error=%v, want current presentation", got, err)
	}
}

func TestWriteCredentialFileRefusesExistingNonCredentialFile(t *testing.T) {
	t.Parallel()

	_, credential, err := devauth.New(true, nil, bytes.NewReader(make([]byte, browserauth.BrowserAuthGeneralSessionTokenBytes)), auditorFunc(func(context.Context, devauth.UseEvent) error { return nil }))
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	directory := t.TempDir()
	target := filepath.Join(directory, "target")
	sentinel := bytes.Repeat([]byte{'!'}, len(credential.Presentation()))
	if err := os.WriteFile(target, sentinel, 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	lease := acquireCredentialFileLease(t, target)
	if err := lease.WriteCredentialFile(target, credential); !errors.Is(err, devauth.ErrUnavailable) {
		t.Fatalf("WriteCredentialFile(existing) error = %v, want unavailable", err)
	}
	got, err := os.ReadFile(target) // #nosec G304 -- target is a static test-owned path under t.TempDir
	if err != nil || !bytes.Equal(got, sentinel) {
		t.Fatalf("existing target after refusal = %q error=%v", got, err)
	}
}

func acquireCredentialFileLease(t *testing.T, path string) *devauth.CredentialFileLease {
	t.Helper()
	lease, err := devauth.AcquireCredentialFileLease(path)
	if err != nil {
		t.Fatalf("AcquireCredentialFileLease() error = %v", err)
	}
	t.Cleanup(func() {
		if err := lease.Release(); err != nil {
			t.Errorf("Release() error = %v", err)
		}
	})
	return lease
}

func TestWriteCredentialFileRefusesSymlink(t *testing.T) {
	t.Parallel()

	_, credential, err := devauth.New(true, nil, bytes.NewReader(make([]byte, browserauth.BrowserAuthGeneralSessionTokenBytes)), auditorFunc(func(context.Context, devauth.UseEvent) error { return nil }))
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	directory := t.TempDir()
	target := filepath.Join(directory, "target")
	if err := os.WriteFile(target, credential.Presentation(), 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	symlink := filepath.Join(directory, "symlink")
	if err := os.Symlink(target, symlink); err != nil {
		t.Fatalf("Symlink() error = %v", err)
	}
	lease := acquireCredentialFileLease(t, symlink)
	if err := lease.WriteCredentialFile(symlink, credential); !errors.Is(err, devauth.ErrUnavailable) {
		t.Fatalf("WriteCredentialFile(symlink) error = %v, want unavailable", err)
	}
	if info, err := os.Lstat(symlink); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("symlink after refusal = (%v, %v), want retained", info, err)
	}
	if got, err := os.ReadFile(target); err != nil || !bytes.Equal(got, credential.Presentation()) { // #nosec G304 -- target is test-owned under t.TempDir
		t.Fatalf("symlink target after refusal = %q error=%v", got, err)
	}
}

func TestWriteCredentialFileRefusesDirectory(t *testing.T) {
	t.Parallel()

	_, credential, err := devauth.New(true, nil, bytes.NewReader(make([]byte, browserauth.BrowserAuthGeneralSessionTokenBytes)), auditorFunc(func(context.Context, devauth.UseEvent) error { return nil }))
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	path := filepath.Join(t.TempDir(), "dev-auth")
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatalf("Mkdir() error = %v", err)
	}
	lease := acquireCredentialFileLease(t, path)
	if err := lease.WriteCredentialFile(path, credential); !errors.Is(err, devauth.ErrUnavailable) {
		t.Fatalf("WriteCredentialFile(directory) error = %v, want unavailable", err)
	}
	if info, err := os.Lstat(path); err != nil || !info.IsDir() {
		t.Fatalf("directory after refusal = (%v, %v), want retained", info, err)
	}
}

func TestWriteCredentialFileRefusesUnexpectedPermissions(t *testing.T) {
	t.Parallel()

	_, credential, err := devauth.New(true, nil, bytes.NewReader(make([]byte, browserauth.BrowserAuthGeneralSessionTokenBytes)), auditorFunc(func(context.Context, devauth.UseEvent) error { return nil }))
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	path := filepath.Join(t.TempDir(), "dev-auth")
	if err := os.WriteFile(path, credential.Presentation(), 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	if err := os.Chmod(path, 0o640); err != nil { // #nosec G302 -- deliberately unexpected metadata in a test-owned directory.
		t.Fatalf("Chmod() error = %v", err)
	}
	lease := acquireCredentialFileLease(t, path)
	if err := lease.WriteCredentialFile(path, credential); !errors.Is(err, devauth.ErrUnavailable) {
		t.Fatalf("WriteCredentialFile(unexpected permissions) error = %v, want unavailable", err)
	}
	if info, err := os.Lstat(path); err != nil || info.Mode().Perm() != 0o640 {
		t.Fatalf("unexpected-metadata file after refusal = (%v, %v), want retained", info, err)
	}
}

func TestWriteCredentialFileRefusesMultiplyLinkedCredential(t *testing.T) {
	t.Parallel()

	_, credential, err := devauth.New(true, nil, bytes.NewReader(make([]byte, browserauth.BrowserAuthGeneralSessionTokenBytes)), auditorFunc(func(context.Context, devauth.UseEvent) error { return nil }))
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	directory := t.TempDir()
	path := filepath.Join(directory, "dev-auth")
	otherLink := filepath.Join(directory, "other-link")
	if err := os.WriteFile(path, credential.Presentation(), 0o600); err != nil {
		t.Fatalf("WriteFile() error = %v", err)
	}
	if err := os.Link(path, otherLink); err != nil {
		t.Fatalf("Link() error = %v", err)
	}
	lease := acquireCredentialFileLease(t, path)
	if err := lease.WriteCredentialFile(path, credential); !errors.Is(err, devauth.ErrUnavailable) {
		t.Fatalf("WriteCredentialFile(multiply linked) error = %v, want unavailable", err)
	}
	for _, retained := range []string{path, otherLink} {
		if info, err := os.Lstat(retained); err != nil || !info.Mode().IsRegular() {
			t.Fatalf("multiply linked credential %s after refusal = (%v, %v), want retained", retained, info, err)
		}
	}
}

func TestWriteCredentialFileRefusesCredentialWithSpecialModeBits(t *testing.T) {
	t.Parallel()

	_, credential, err := devauth.New(true, nil, bytes.NewReader(make([]byte, browserauth.BrowserAuthGeneralSessionTokenBytes)), auditorFunc(func(context.Context, devauth.UseEvent) error { return nil }))
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	fixture, err := os.CreateTemp(t.TempDir(), "dev-auth-")
	if err != nil {
		t.Fatalf("CreateTemp() error = %v", err)
	}
	path := fixture.Name()
	t.Cleanup(func() { _ = fixture.Close() })
	if _, err := fixture.Write(credential.Presentation()); err != nil {
		t.Fatalf("Write() error = %v", err)
	}
	// Set the deliberately refused bit on the exact private fixture we created.
	if err := fixture.Chmod(0o600 | os.ModeSetuid); err != nil {
		t.Fatalf("Chmod() error = %v", err)
	}
	if err := fixture.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	if info, err := os.Lstat(path); err != nil || info.Mode()&os.ModeSetuid == 0 {
		t.Skipf("filesystem did not retain the setuid test bit: info=%v error=%v", info, err)
	}
	lease := acquireCredentialFileLease(t, path)
	if err := lease.WriteCredentialFile(path, credential); !errors.Is(err, devauth.ErrUnavailable) {
		t.Fatalf("WriteCredentialFile(special mode) error = %v, want unavailable", err)
	}
	if info, err := os.Lstat(path); err != nil || info.Mode()&os.ModeSetuid == 0 {
		t.Fatalf("special-mode credential after refusal = (%v, %v), want retained", info, err)
	}
}

func TestRemoveCredentialFileRemovesExactProcessCredential(t *testing.T) {
	t.Parallel()

	_, credential, err := devauth.New(true, nil, bytes.NewReader(make([]byte, browserauth.BrowserAuthGeneralSessionTokenBytes)), auditorFunc(func(context.Context, devauth.UseEvent) error { return nil }))
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	path := filepath.Join(t.TempDir(), "dev-auth")
	if err := devauth.WriteCredentialFile(path, credential); err != nil {
		t.Fatalf("WriteCredentialFile() error = %v", err)
	}
	if err := devauth.RemoveCredentialFile(path, credential); err != nil {
		t.Fatalf("RemoveCredentialFile() error = %v", err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Lstat() after removal error = %v, want not exist", err)
	}
}

func TestRemoveCredentialFileRefusesSameContentReplacement(t *testing.T) {
	t.Parallel()

	_, credential, err := devauth.New(true, nil, bytes.NewReader(make([]byte, browserauth.BrowserAuthGeneralSessionTokenBytes)), auditorFunc(func(context.Context, devauth.UseEvent) error { return nil }))
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	directory := t.TempDir()
	path := filepath.Join(directory, "dev-auth")
	if err := devauth.WriteCredentialFile(path, credential); err != nil {
		t.Fatalf("WriteCredentialFile() error = %v", err)
	}
	original := filepath.Join(directory, "original")
	if err := os.Rename(path, original); err != nil {
		t.Fatalf("Rename() error = %v", err)
	}
	if err := os.WriteFile(path, credential.Presentation(), 0o600); err != nil {
		t.Fatalf("WriteFile(replacement) error = %v", err)
	}
	if err := devauth.RemoveCredentialFile(path, credential); !errors.Is(err, devauth.ErrUnavailable) {
		t.Fatalf("RemoveCredentialFile(replacement) error = %v, want unavailable", err)
	}
	for _, retained := range []string{original, path} {
		if _, err := os.Lstat(retained); err != nil {
			t.Fatalf("replacement refusal did not retain %s: %v", retained, err)
		}
	}
}

func TestRemoveCredentialFileRefusesSymlinkAndModifiedOriginal(t *testing.T) {
	t.Parallel()

	newCredential := func(t *testing.T, fill byte) devauth.Credential {
		t.Helper()
		_, credential, err := devauth.New(true, nil, bytes.NewReader(bytes.Repeat([]byte{fill}, int(browserauth.BrowserAuthGeneralSessionTokenBytes))), auditorFunc(func(context.Context, devauth.UseEvent) error { return nil }))
		if err != nil {
			t.Fatalf("New() error = %v", err)
		}
		return credential
	}

	t.Run("symlink replacement", func(t *testing.T) {
		credential := newCredential(t, 0x11)
		directory := t.TempDir()
		path := filepath.Join(directory, "dev-auth")
		if err := devauth.WriteCredentialFile(path, credential); err != nil {
			t.Fatalf("WriteCredentialFile() error = %v", err)
		}
		original := filepath.Join(directory, "original")
		if err := os.Rename(path, original); err != nil {
			t.Fatalf("Rename() error = %v", err)
		}
		if err := os.Symlink(original, path); err != nil {
			t.Fatalf("Symlink() error = %v", err)
		}
		if err := devauth.RemoveCredentialFile(path, credential); !errors.Is(err, devauth.ErrUnavailable) {
			t.Fatalf("RemoveCredentialFile(symlink) error = %v, want unavailable", err)
		}
		if info, err := os.Lstat(path); err != nil || info.Mode()&os.ModeSymlink == 0 {
			t.Fatalf("symlink replacement was not retained: info=%v error=%v", info, err)
		}
		if _, err := os.Lstat(original); err != nil {
			t.Fatalf("original credential file was not retained: %v", err)
		}
	})

	t.Run("modified content", func(t *testing.T) {
		credential := newCredential(t, 0x22)
		path := filepath.Join(t.TempDir(), "dev-auth")
		if err := devauth.WriteCredentialFile(path, credential); err != nil {
			t.Fatalf("WriteCredentialFile() error = %v", err)
		}
		const replacement = "different-content"
		if err := os.WriteFile(path, []byte(replacement), 0o600); err != nil {
			t.Fatalf("WriteFile() error = %v", err)
		}
		if err := devauth.RemoveCredentialFile(path, credential); !errors.Is(err, devauth.ErrUnavailable) {
			t.Fatalf("RemoveCredentialFile(modified) error = %v, want unavailable", err)
		}
		if got, err := os.ReadFile(path); err != nil || string(got) != replacement { // #nosec G304 -- path is test-owned under t.TempDir
			t.Fatalf("modified file after refusal = %q error=%v", got, err)
		}
	})

	t.Run("different credential", func(t *testing.T) {
		credential := newCredential(t, 0x33)
		other := newCredential(t, 0x44)
		path := filepath.Join(t.TempDir(), "dev-auth")
		if err := devauth.WriteCredentialFile(path, credential); err != nil {
			t.Fatalf("WriteCredentialFile() error = %v", err)
		}
		if err := devauth.RemoveCredentialFile(path, other); !errors.Is(err, devauth.ErrUnavailable) {
			t.Fatalf("RemoveCredentialFile(other) error = %v, want unavailable", err)
		}
		if _, err := os.Lstat(path); err != nil {
			t.Fatalf("credential file was not retained: %v", err)
		}
	})
}

func TestPermittedOriginAcceptsCanonicalLocalOrigins(t *testing.T) {
	t.Parallel()

	for _, origin := range []string{
		"http://localhost:8080",
		"https://localhost",
		"http://127.0.0.1:8080",
		"https://[::1]:8443",
	} {
		origin := origin
		t.Run(origin, func(t *testing.T) {
			t.Parallel()
			if !devauth.PermittedOrigin(origin) {
				t.Fatalf("PermittedOrigin(%q) = false, want local origin accepted", origin)
			}
		})
	}
}

func TestPermittedOriginAcceptsCanonicalTailnetOrigins(t *testing.T) {
	t.Parallel()

	for _, origin := range []string{
		"https://100.64.0.1",
		"https://100.127.255.254:8443",
		"https://[fd7a:115c:a1e0::1]",
		"https://control.example-tailnet.ts.net",
	} {
		origin := origin
		t.Run(origin, func(t *testing.T) {
			t.Parallel()
			if !devauth.PermittedOrigin(origin) {
				t.Fatalf("PermittedOrigin(%q) = false, want tailnet origin accepted", origin)
			}
		})
	}
}

func TestPermittedOriginRejectsPublicAndLookalikeOrigins(t *testing.T) {
	t.Parallel()

	for _, origin := range []string{
		"https://control.example.com",
		"https://evilexample.ts.net.attacker.test",
		"https://examplets.net",
		"https://ts.net",
		"https://.ts.net",
		"https://node..ts.net",
		"https://node.ts.net.attacker.test",
		"https://LOCALHOST",
		"https://localhost:443",
		"https://localhost/path",
		"https://user@localhost",
	} {
		origin := origin
		t.Run(origin, func(t *testing.T) {
			t.Parallel()
			if devauth.PermittedOrigin(origin) {
				t.Fatalf("PermittedOrigin(%q) = true, want origin refused", origin)
			}
		})
	}
}
