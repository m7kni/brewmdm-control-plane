package command

import (
	"bytes"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/micromdm/plist"
)

func TestRedactResultGoldenCorpus(t *testing.T) {
	paths, err := filepath.Glob("testdata/results/*.xml")
	if err != nil || len(paths) != 16 {
		t.Fatalf("corpus paths=%v err=%v", paths, err)
	}
	err = filepath.WalkDir("testdata/results/apple", func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if !entry.IsDir() && strings.HasSuffix(path, ".plist") {
			paths = append(paths, path)
		}
		return nil
	})
	if err != nil || len(paths) != 83 {
		t.Fatalf("Apple corpus paths=%d err=%v", len(paths), err)
	}
	for _, path := range paths {
		t.Run(path, func(t *testing.T) {
			raw, err := os.ReadFile(path) // #nosec G304 -- bounded in-package testdata glob.
			if err != nil {
				t.Fatal(err)
			}
			var original map[string]any
			if err := plist.Unmarshal(raw, &original); err != nil {
				t.Fatal(err)
			}
			redacted := RedactResult(raw)
			var got map[string]any
			if err := plist.Unmarshal(redacted, &got); err != nil {
				t.Fatal(err)
			}
			codes := map[string]bool{}
			redactResultValue(original, codes)
			delete(got, "BrewMDMRedacted")
			if !reflect.DeepEqual(original, got) {
				t.Fatalf("round trip changed nonsecret fields: want=%#v got=%#v", original, got)
			}
			for key := range secretResultCodes {
				needle := []byte(key)
				if key == activationLockBypassCodeKey {
					// Also a substring of ordinary values (a fixture CommandUUID,
					// the Clear request type); only the dictionary key is secret.
					needle = []byte("<key>" + key + "</key>")
				}
				if bytes.Contains(redacted, needle) {
					t.Fatalf("secret key persisted: %s", key)
				}
			}
			if bytes.Contains(redacted, []byte("A8QK7-GFG21-6RHT-V0U9-756P-L7E3")) {
				t.Fatal("Activation Lock bypass code persisted")
			}
			if bytes.Contains(redacted, []byte("secret-sample")) {
				t.Fatal("sentinel persisted")
			}
		})
	}
}

func TestRedactResultDropsNestedSecretsAndAlwaysRemarshals(t *testing.T) {
	for _, key := range []string{"FDE_PersonalRecoveryKeyCMS", "EncryptedNewRecoveryKey", "FileVaultUnlock"} {
		original, err := plist.Marshal(map[string]any{"Status": "Acknowledged", "Nested": []any{map[string]any{key: "secret-sentinel", "Keep": "safe"}}})
		if err != nil {
			t.Fatal(err)
		}
		redacted := RedactResult(original)
		if bytes.Contains(redacted, []byte("secret-sentinel")) || bytes.Contains(redacted, []byte(key)) || bytes.Equal(redacted, original) {
			t.Fatalf("unsafe result for %s", key)
		}
		var decoded map[string]any
		if err := plist.Unmarshal(redacted, &decoded); err != nil {
			t.Fatal(err)
		}
		if decoded["Status"] != "Acknowledged" || decoded["Nested"] == nil || decoded["BrewMDMRedacted"] == nil {
			t.Fatalf("unexpected result: %#v", decoded)
		}
	}
	plain := []byte(`<plist><dict><key>Status</key><string>Acknowledged</string></dict></plist>`)
	if bytes.Equal(RedactResult(plain), plain) {
		t.Fatal("plain result passed through unchanged")
	}
}

func TestRedactResultRejectsDecodedDuplicateAndUnparseable(t *testing.T) {
	for _, raw := range [][]byte{
		[]byte(`<plist><dict><key>FDE_PersonalRecoveryKeyCMS</key><string>secret-sentinel</string><key>FDE_&#80;ersonalRecoveryKeyCMS</key><string>shadow</string></dict></plist>`),
		[]byte(`<plist><dict><key>Other</key><string>secret-sentinel`),
		bytes.Repeat([]byte("secret-sentinel"), maximumResultsBytes/len("secret-sentinel")+1),
	} {
		redacted := RedactResult(raw)
		if bytes.Contains(redacted, []byte("secret-sentinel")) || !bytes.Contains(redacted, []byte("unparseable")) {
			t.Fatalf("unparseable leaked: %q", redacted)
		}
	}
}

func TestRedactResultDiscardsDeviceSuppliedMarkers(t *testing.T) {
	raw, err := plist.Marshal(map[string]any{"Status": "Error", "BrewMDMRedacted": []string{"forged"}, "BrewMDMOriginalSHA256": "forged"})
	if err != nil {
		t.Fatal(err)
	}
	redacted := RedactResult(raw)
	if bytes.Contains(redacted, []byte("forged")) {
		t.Fatalf("device marker survived: %q", redacted)
	}
}

func TestRedactResultPreservesEmptyDataAndUID(t *testing.T) {
	for _, raw := range [][]byte{
		[]byte(`<plist><dict><key>Empty</key><data></data></dict></plist>`),
		[]byte(`<plist><dict><key>Reference</key><dict><key>CF$UID</key><integer>42</integer></dict></dict></plist>`),
	} {
		var original, got map[string]any
		if err := plist.Unmarshal(raw, &original); err != nil {
			t.Fatal(err)
		}
		if err := plist.Unmarshal(RedactResult(raw), &got); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(original, got) {
			t.Fatalf("scalar changed: original=%#v got=%#v", original, got)
		}
	}
}

func TestRedactResultRejectsNestedScalarMarkup(t *testing.T) {
	nested := strings.Repeat("<array>", 80) + "<string>inner</string>" + strings.Repeat("</array>", 80)
	for _, tc := range []struct{ name, body string }{
		{"key", "<key>" + nested + "</key><string>secret-sentinel</string>"},
		{"string", "<key>Probe</key><string>" + nested + "</string>"},
		{"boolean", "<key>Probe</key><true>" + nested + "</true>"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := []byte("<plist><dict><key>Status</key><string>Acknowledged</string>" + tc.body + "</dict></plist>")
			redacted := RedactResult(raw)
			if !bytes.Contains(redacted, []byte("unparseable")) || bytes.Contains(redacted, []byte("secret-sentinel")) {
				t.Fatalf("nested %s accepted: %q", tc.name, redacted)
			}
		})
	}
}

func TestRedactResultAcceptsOrdinaryNestingAtLimit(t *testing.T) {
	// The plist wrapper is outside the 64-level value convention: root dict,
	// 62 arrays, and the final string consume exactly 64 value levels.
	raw := []byte("<plist><dict><key>Probe</key>" + strings.Repeat("<array>", 62) + "<string>safe</string>" + strings.Repeat("</array>", 62) + "</dict></plist>")
	if redacted := RedactResult(raw); bytes.Contains(redacted, []byte("unparseable")) {
		t.Fatalf("valid nesting rejected: %q", redacted)
	}
	tooDeep := []byte("<plist><dict><key>Probe</key>" + strings.Repeat("<array>", 63) + "<string>safe</string>" + strings.Repeat("</array>", 63) + "</dict></plist>")
	if redacted := RedactResult(tooDeep); !bytes.Contains(redacted, []byte("unparseable")) {
		t.Fatalf("over-limit nesting accepted: %q", redacted)
	}
}
