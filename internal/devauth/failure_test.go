package devauth_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/devauth"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-protocol/go/browserauth"
)

// TestAuthenticateRefusalsEmitDistinctCauses pins the counterpart to the
// deliberate public indistinguishability: the refusals stay identical to the
// caller and are separable in the server log.
func TestAuthenticateRefusalsEmitDistinctCauses(t *testing.T) {
	t.Parallel()

	for name, testCase := range map[string]struct {
		enabled     bool
		auditFails  bool
		origin      string
		credential  func(devauth.Credential) []byte
		expectedErr error
		cause       string
	}{
		"disabled authenticator": {
			origin: "https://localhost", credential: devauth.Credential.Presentation,
			expectedErr: devauth.ErrRefused, cause: "devauth-disabled",
		},
		"origin outside local and tailnet space": {
			enabled: true, origin: "https://control.example.test", credential: devauth.Credential.Presentation,
			expectedErr: devauth.ErrRefused, cause: "devauth-origin-refused",
		},
		"credential does not match": {
			enabled: true, origin: "https://localhost",
			credential:  func(devauth.Credential) []byte { return []byte("not-the-credential") },
			expectedErr: devauth.ErrRefused, cause: "devauth-credential-mismatch",
		},
		"audit cannot record the use": {
			enabled: true, auditFails: true, origin: "https://localhost", credential: devauth.Credential.Presentation,
			expectedErr: devauth.ErrUnavailable, cause: "devauth-audit-failed",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			auditor := auditorFunc(func(context.Context, devauth.UseEvent) error {
				if testCase.auditFails {
					return errors.New("audit unavailable")
				}
				return nil
			})
			authenticator, credential, err := devauth.New(testCase.enabled, nil,
				bytes.NewReader(make([]byte, browserauth.BrowserAuthGeneralSessionTokenBytes)), auditor)
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}
			buffer := &bytes.Buffer{}
			ctx := obs.WithLogger(context.Background(), slog.New(slog.NewJSONHandler(buffer, &slog.HandlerOptions{Level: slog.LevelDebug})))

			if err := authenticator.Authenticate(ctx, testCase.origin, testCase.credential(credential)); !errors.Is(err, testCase.expectedErr) {
				t.Fatalf("Authenticate() error = %v, want %v", err, testCase.expectedErr)
			}

			var record struct {
				Message   string `json:"msg"`
				Cause     string `json:"error.type"`
				Subsystem string `json:"error.subsystem"`
			}
			line := strings.TrimSpace(buffer.String())
			if strings.Count(line, "\n") != 0 {
				t.Fatalf("emitted %d records, want exactly one: %q", strings.Count(line, "\n")+1, line)
			}
			if err := json.Unmarshal([]byte(line), &record); err != nil {
				t.Fatalf("decode record %q: %v", line, err)
			}
			if record.Message != "brewmdm.authentication.failed" || record.Cause != testCase.cause || record.Subsystem != "devauth" {
				t.Fatalf("record = %+v, want cause %q", record, testCase.cause)
			}
			for _, forbidden := range []string{string(credential.Presentation()), testCase.origin, "not-the-credential"} {
				if forbidden != "" && strings.Contains(line, forbidden) {
					t.Fatalf("record %q leaked %q", line, forbidden)
				}
			}
		})
	}
}
