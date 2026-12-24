package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/onboarding"
	"github.com/smallstep/pkcs7"
)

func TestMDMEnrollmentCommandAcceptsOnlyExplicitValidRights(t *testing.T) {
	for _, test := range []struct {
		name, mask, want string
	}{
		{"restricted", "1", "MDM profile output requires a canonical absolute path"},
		{"full", "8191", "MDM profile output requires a canonical absolute path"},
		{"empty rights", "0", "invalid MDM profile access rights"},
		{"unknown rights", "8192", "invalid MDM profile access rights"},
		{"malformed rights", "full", "invalid MDM profile access rights"},
	} {
		t.Run(test.name, func(t *testing.T) {
			err := run(context.Background(), []string{"mdm-enrollment-profile", "/unused-public-certificate", "relative-output", test.mask}, nil)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("run() = %v, want %q", err, test.want)
			}
		})
	}
}

func TestMDMRestoreRenewalProfileFile(t *testing.T) {
	// Stop at configuration after a successful file read, before any secret or database access.
	const logLevelKey = "BREWMDM_LOG_LEVEL"
	t.Setenv(logLevelKey, "invalid-fixture-level")
	// An archive may be larger than the push import's certificate and key files.
	payload := bytes.Repeat([]byte{'x'}, onboarding.MaxCSRBytes+1)
	for _, name := range []string{"owner-only", "group-readable"} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "archive-fixture.mobileconfig")
			if err := os.WriteFile(path, payload, 0600); err != nil {
				t.Fatal(err)
			}
			if name == "group-readable" {
				if err := os.Chmod(path, 0640); err != nil { // #nosec G302 -- fixture for rejecting group-readable archives.
					t.Fatal(err)
				}
			}
			var stdout bytes.Buffer
			err := run(t.Context(), []string{"mdm-restore-renewal-profile", path}, &stdout)
			if stdout.Len() != 0 {
				t.Error("archive command wrote to stdout")
			}
			if name == "group-readable" {
				const want = "archived MDM profile requires a bounded regular file owned by the process user with owner-only permissions at a canonical absolute path"
				if err == nil || err.Error() != want {
					t.Fatalf("expected a redacted archive custody refusal, got %v", err)
				}
				return
			}
			if key, _, ok := config.FailureDetails(err); !ok || string(key) != logLevelKey {
				t.Fatalf("owner-only archive did not reach configuration validation: %v", err)
			}
		})
	}
}

// TestOperatorWritersRefuseWrongDurableKeys drives the operator writer that
// no other wrong-key test reaches through the run dispatcher (#1418 AC1). It
// records the three durable key checks, then changes one key at a time: the
// command must return the stored-key refusal for that key, print nothing and
// leave every public table row as it was.
func TestOperatorWritersRefuseWrongDurableKeys(t *testing.T) {
	_, _, _ = commandTelemetryCollector(t)
	h := startLedgerSchemaHarness(t)
	const lookupSetting = "BREWMDM_PREAUTHORIZED_ENROLLMENT_LOOKUP_KEY"
	values := servingEnvironment("https://issuer.invalid")
	values["BREWMDM_DEPLOYMENT_ENVIRONMENT"] = "development"
	values["BREWMDM_PREAUTHORIZED_ENROLLMENT_LOOKUP_KEY_VERSION"] = "1"
	values[lookupSetting] = recoveryFixtureKey(0x23)
	for key, value := range values {
		t.Setenv(key, value)
	}
	useRecoveryFixtureDatabase(t, h)
	process, err := config.LoadOperational(os.LookupEnv)
	if err != nil {
		t.Fatal(err)
	}
	if err := preflightCommandWrite(t.Context(), h.ApplicationPool(), process); err != nil {
		t.Fatalf("record fixture durable key checks: %v", err)
	}

	// Deliberately not a CMS archive. With matching keys the dispatcher
	// reaches the archive refusal, but even a missing preflight cannot
	// restore a template or perform any issuance using this file.
	path := filepath.Join(t.TempDir(), "archive-fixture.mobileconfig")
	if err := os.WriteFile(path, []byte("not a CMS archive"), 0600); err != nil {
		t.Fatal(err)
	}
	renewal := []string{"mdm-restore-renewal-profile", path}
	invoke := func(t *testing.T, args []string) (string, error) {
		t.Helper()
		var stdout bytes.Buffer
		err := run(t.Context(), args, &stdout)
		return stdout.String(), err
	}
	before := recoveryRowDigests(t, h)
	for _, args := range [][]string{renewal} {
		for _, setting := range []string{"BREWMDM_DEK_WRAPPING_KEY", lookupSetting, config.MailQuotaKeyKey} {
			t.Run(args[0]+"/"+setting, func(t *testing.T) {
				t.Setenv(setting, recoveryFixtureKey(0x71))
				stdout, err := invoke(t, args)
				assertRecoveryWrongKey(t, err, setting)
				if stdout != "" {
					t.Error("refused command printed to stdout")
				}
				if !maps.Equal(before, recoveryRowDigests(t, h)) {
					t.Error("refused command changed persisted fixture rows")
				}
			})
		}
	}

	// Matching keys pass the same preflight and reach the command's own
	// outcome, so a refusal above came from the changed key and not from a
	// broken fixture.
	t.Run("matching-keys", func(t *testing.T) {
		if _, err := invoke(t, renewal); err == nil || err.Error() != "archived MDM profile does not match an active eligible enrolment" {
			t.Errorf("matching keys must reach the inert archive refusal, got %v", err)
		}
		if !maps.Equal(before, recoveryRowDigests(t, h)) {
			t.Error("a matching-key refusal changed persisted fixture rows")
		}
	})
}

func TestMDMEnrollmentSignerRetainsContentAndRootChain(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "hierarchy")
	if err := enrol.BootstrapHierarchy(directory); err != nil {
		t.Fatal(err)
	}
	authority, err := enrol.LoadAuthority(filepath.Join(directory, "runtime.json"), "1", enrol.NewPostgresIdentityStore(nil))
	if err != nil {
		t.Fatal(err)
	}
	payload := []byte("enrollment profile exact bytes")
	raw, err := (mdmEnrollmentSigner{authority}).Sign(context.Background(), payload)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := pkcs7.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(authority.Root)
	if err := signed.VerifyWithChain(roots); err != nil {
		t.Fatal(err)
	}
	if string(signed.Content) != string(payload) || len(signed.Signers) != 1 || len(signed.Certificates) != 2 {
		t.Fatal("signature lost content or hierarchy")
	}
	position := bytes.Index(raw, payload)
	if position < 0 {
		t.Fatal("attached content absent")
	}
	raw[position] ^= 1
	tampered, err := pkcs7.Parse(raw)
	if err == nil && tampered.VerifyWithChain(roots) == nil {
		t.Fatal("tampering passed")
	}
}
