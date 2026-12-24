package main

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/onboarding"
)

func TestMDMImportKeyFiles(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(pkcs8)
	directory := t.TempDir()
	for name, input := range map[string][]byte{
		"key.der":       pkcs8,
		"key-pkcs8.pem": pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}),
		"key-pkcs1.pem": pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}),
	} {
		path := filepath.Join(directory, name)
		if err := os.WriteFile(path, input, 0600); err != nil {
			t.Fatal(err)
		}
		raw, err := readMDMImportFile(path, true)
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := parseMDMImportKey(raw)
		clear(raw)
		if err != nil || !bytes.Equal(parsed, pkcs8) {
			t.Fatal("valid key did not normalize")
		}
		clear(parsed)
	}
	for _, name := range []string{"symlink", "fifo", "directory", "group-readable", "world-readable", "oversize"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "sensitive-path-marker")
			switch name {
			case "symlink":
				target := filepath.Join(dir, "target")
				if err := os.WriteFile(target, pkcs8, 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(target, path); err != nil {
					t.Fatal(err)
				}
			case "fifo":
				if err := syscall.Mkfifo(path, 0600); err != nil {
					t.Fatal(err)
				}
			case "directory":
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
			default:
				input := pkcs8
				if name == "oversize" {
					input = bytes.Repeat([]byte{'x'}, 16385)
				}
				if err := os.WriteFile(path, input, 0600); err != nil {
					t.Fatal(err)
				}
				if name == "group-readable" {
					err = os.Chmod(path, 0640) // #nosec G302 -- rejection fixture deliberately grants group read.
				}
				if name == "world-readable" {
					err = os.Chmod(path, 0604) // #nosec G302 -- rejection fixture deliberately grants world read.
				}
				if err != nil {
					t.Fatal(err)
				}
			}
			if raw, err := readMDMImportFile(path, true); err == nil || raw != nil || strings.Contains(err.Error(), "sensitive-path-marker") {
				t.Fatal("unsafe input accepted or path leaked")
			}
		})
	}
	encoded := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
	for _, input := range [][]byte{append(append([]byte{}, encoded...), encoded...), append([]byte("garbage"), encoded...), append(append([]byte{}, pkcs8...), 1), []byte("not a key")} {
		if out, err := parseMDMImportKey(input); err == nil || out != nil {
			t.Fatal("noncanonical key accepted")
		}
	}
	t.Run("dispatcher-preflight", func(t *testing.T) {
		// Reuse the parser fixture file. Do not sign anything or make a certificate.
		testMDMHostDispatcherPreflight(t, filepath.Join(directory, "key.der"))
	})
}

func testMDMHostDispatcherPreflight(t *testing.T, keyPath string) {
	t.Helper()
	_, _, _ = commandTelemetryCollector(t)
	h := startLedgerSchemaHarness(t)
	adeCommandEnvironment(t, h)
	// Leave only the persisted anchor to distinguish the two MAC key inputs.
	for _, name := range []string{"BREWMDM_MAGIC_LINK_DELIVERY_KEY", "BREWMDM_MAGIC_LINK_DELIVERY_KEY_VERSION"} {
		t.Setenv(name, "")
		if err := os.Unsetenv(name); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv(config.MailQuotaKeyVersionKey, "1")
	t.Setenv(config.MailQuotaKeyKey, recoveryFixtureKey(0x37))
	configurePreauthorizedEnrollmentKeys(t)
	process, err := config.LoadOperational(os.LookupEnv)
	if err != nil {
		t.Fatal(err)
	}
	if err := preflightCommandWrite(t.Context(), h.ApplicationPool(), process); err != nil {
		t.Fatalf("record fixture key checks: %v", err)
	}
	var anchored bool
	if err := h.AdminPool().QueryRow(t.Context(), `SELECT EXISTS (SELECT 1 FROM public.instance_key_checks WHERE domain = 'mail-quota' AND key_version = 1)`).Scan(&anchored); err != nil || !anchored {
		t.Fatalf("fixture has no mail quota anchor: %v", err)
	}

	// A readable non-certificate permits the host file checks to pass but
	// guarantees the matching-key control never imports a push credential.
	certificatePath := filepath.Join(t.TempDir(), "not-a-certificate")
	if err := os.WriteFile(certificatePath, []byte("synthetic non-certificate"), 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"mdm-import-push", keyPath, certificatePath, "synthetic account"}
	before := recoveryRowDigests(t, h)
	t.Run("wrong-key", func(t *testing.T) {
		t.Setenv(config.MailQuotaKeyKey, recoveryFixtureKey(0x71))
		var stdout bytes.Buffer
		assertRecoveryWrongKey(t, run(t.Context(), args, &stdout), config.MailQuotaKeyKey)
		if !maps.Equal(before, recoveryRowDigests(t, h)) {
			t.Error("wrong mail quota key changed persisted rows")
		}
		if stdout.Len() != 0 {
			t.Error("wrong mail quota key wrote to stdout")
		}
	})
	t.Run("wrong-data-and-lookup-keys", func(t *testing.T) {
		refuseWrongDurableKeys(t, h, []string{dekWrappingKeySetting, lookupKeySetting}, func(t *testing.T) (string, error) {
			var stdout bytes.Buffer
			err := run(t.Context(), args, &stdout)
			return stdout.String(), err
		})
	})
	t.Run("matching-key", func(t *testing.T) {
		var stdout bytes.Buffer
		if err := run(t.Context(), args, &stdout); !errors.Is(err, onboarding.ErrInvalidCertificate) {
			t.Fatalf("matching mail quota key did not reach certificate validation: %v", err)
		}
		if stdout.Len() != 0 {
			t.Error("invalid certificate wrote to stdout")
		}
	})
	t.Run("mdm-enrollment-profile", func(t *testing.T) {
		// The dispatcher parses X.509 before preflight. Reuse a parseable
		// fixture with an invalid signature, without provisioning push custody.
		der, err := os.ReadFile("../../internal/mdm/inventory/testdata/oversized-serial.der")
		if err != nil {
			t.Fatal(err)
		}
		publicInput := filepath.Join(t.TempDir(), "synthetic-public-input.pem")
		if err := os.WriteFile(publicInput, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
			t.Fatal(err)
		}
		outputDirectory := t.TempDir()
		args := []string{"mdm-enrollment-profile", publicInput, filepath.Join(outputDirectory, "enrolment.mobileconfig")}
		invoke := func(t *testing.T) error {
			t.Helper()
			var stdout bytes.Buffer
			err := run(t.Context(), args, &stdout)
			if stdout.Len() != 0 {
				t.Error("enrolment profile command wrote to stdout")
			}
			entries, readErr := os.ReadDir(outputDirectory)
			if readErr != nil || len(entries) != 0 {
				t.Errorf("enrolment profile output directory did not stay empty: %v", readErr)
			}
			return err
		}
		t.Run("wrong-key", func(t *testing.T) {
			before := recoveryRowDigests(t, h)
			t.Setenv(config.MailQuotaKeyKey, recoveryFixtureKey(0x71))
			assertRecoveryWrongKey(t, invoke(t), config.MailQuotaKeyKey)
			if !maps.Equal(before, recoveryRowDigests(t, h)) {
				t.Error("wrong mail quota key changed persisted rows")
			}
		})
		t.Run("wrong-data-and-lookup-keys", func(t *testing.T) {
			refuseWrongDurableKeys(t, h, []string{dekWrappingKeySetting, lookupKeySetting}, func(t *testing.T) (string, error) {
				return "", invoke(t)
			})
		})
		t.Run("matching-key", func(t *testing.T) {
			const want = "MDM push public certificate does not match current instance"
			if err := invoke(t); err == nil || err.Error() != want {
				t.Fatalf("matching mail quota key did not reach the post-preflight custody refusal: %v", err)
			}
		})
	})
}

func TestMDMImportRejectsNoncanonicalAccountHintBeforeConfiguration(t *testing.T) {
	for _, hint := range []string{"", "   ", " test account", "test account "} {
		if err := runMDMPushImport(t.Context(), "/missing-key", "/missing-certificate", hint); err == nil || !strings.Contains(err.Error(), "account hint") {
			t.Fatal("noncanonical account hint reached configuration")
		}
	}
}
