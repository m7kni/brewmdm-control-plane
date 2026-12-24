package command

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/google/uuid"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/micromdm/plist"
)

func addPlistSeeds(f *testing.F) {
	f.Helper()
	seeds := [][]byte{
		{},
		[]byte("bplist00"),
		[]byte("<plist><dict><key>Status</key><string>Acknowledged</string></dict></plist>"),
		[]byte(`<plist><dict><key>Status</key><string>Error</string><key>ErrorChain</key><array><dict><key>ErrorCode</key><integer>12078</integer><key>ErrorDomain</key><string>MCMDMErrorDomain</string></dict></array></dict></plist>`),
		[]byte(`<plist><dict><key>SecurityInfo</key><dict><key>FDE_PersonalRecoveryKeyCMS</key><data>YWJj</data><key>FDE_Enabled</key><true/></dict></dict></plist>`),
		[]byte(`<plist><dict><key>SecurityInfo</key><dict><key>FDE_&#80;ersonalRecoveryKeyCMS</key><data>YWJj</data></dict></dict></plist>`),
		[]byte(`<plist><dict><key>RotateResult</key><dict><key>EncryptedNewRecoveryKey</key><data>YWJj</data></dict></dict></plist>`),
		[]byte(`<plist><dict><key>Status</key><string>Acknowledged</string><key>ActivationLockBypassCode</key><string>A8QK7-GFG21-6RHT-V0U9-756P-L7E3</string></dict></plist>`),
		[]byte(`<plist><dict><key>Status</key><string>Acknowledged</string><key>Latitude</key><real>51.5</real><key>Longitude</key><real>-0.12</real><key>Timestamp</key><date>2026-09-04T12:00:00Z</date></dict></plist>`),
		[]byte(`<plist><dict><key>Status</key><string>Acknowledged</string><key>BrewMDMRedacted</key><array><string>forged</string></array><key>BrewMDMOriginalSHA256</key><string>forged</string></dict></plist>`),
		[]byte(`<plist><dict><key>A</key><integer>-42</integer><key>B</key><integer>42</integer><key>C</key><real>1.5</real><key>D</key><data></data><key>E</key><false/></dict></plist>`),
		[]byte(`<plist><dict><key>QueryResponses</key><dict><key>AuthenticatedTemporarySession</key><true/><key>UseManagedAccountPasswordAsDevicePasscode</key><false/></dict></dict></plist>`),
		[]byte(`<plist><dict><key>Probe</key>` + strings.Repeat("<array>", 63) + `<string>deep</string>` + strings.Repeat("</array>", 63) + `</dict></plist>`),
		[]byte(`<plist><dict><key>Status</key><string>Acknowledged</string><key>Settings</key><array><dict><key>Item</key><string>TimeZone</string><key>Status</key><string>Error</string><key>ErrorChain</key><array><dict><key>ErrorCode</key><integer>28003</integer><key>ErrorDomain</key><string>DMCSettingsErrorDomain</string></dict></array></dict></array></dict></plist>`),
		[]byte(`<plist><dict><key>Bad</key><string><array/></string></dict></plist>`),
	}
	for _, s := range seeds {
		f.Add(s, uint8(0))
	}
	resultsFS := os.DirFS("testdata/results")
	_ = fs.WalkDir(resultsFS, ".", func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil || entry.IsDir() {
			return nil
		}
		if strings.HasSuffix(path, ".xml") || strings.HasSuffix(path, ".plist") {
			if raw, err := fs.ReadFile(resultsFS, path); err == nil {
				f.Add(raw, uint8(1))
			}
		}
		return nil
	})
}

func closedSettingSentences() []string {
	sentences := []string{
		"The device rejected the change to a setting.", "A restriction on the device blocks it.",
		`The likely cause is the "force automatic date and time" restriction.`, "The device accepted the other settings in the command.",
	}
	for _, name := range settingNames {
		sentences = append(sentences, "The device rejected the change to "+name+".")
	}
	return sentences
}

func assertNoSecretKeysInDecoded(t *testing.T, v any) {
	t.Helper()
	switch typed := v.(type) {
	case map[string]any:
		for k, child := range typed {
			if _, secret := secretResultCodes[k]; secret {
				t.Fatalf("secret key %q survived redaction", k)
			}
			assertNoSecretKeysInDecoded(t, child)
		}
	case []any:
		for _, child := range typed {
			assertNoSecretKeysInDecoded(t, child)
		}
	}
}

func FuzzMDMPlistParsers(f *testing.F) {
	addPlistSeeds(f)

	requestTypes := []string{"SecurityInfo", "RotateFileVaultKey", "ProfileList", "SetRecoveryLock", "ActivationLockBypassCode"}
	statuses := []string{"Error", "CommandFormatError", "Acknowledged"}

	f.Fuzz(func(t *testing.T, raw []byte, selector uint8) {
		sum := sha256.Sum256(raw)
		wantDigest := hex.EncodeToString(sum[:])

		// parseResultPlist must never panic; if accepted, length-bounded callers also handle it safely.
		if len(raw) <= maximumResultsBytes {
			_, _, _ = parseResultPlist(raw)
		}

		// RedactResult always yields a valid XML plist free of secret dictionary keys and forged markers.
		redacted := RedactResult(raw)
		var decoded map[string]any
		if err := plist.Unmarshal(redacted, &decoded); err != nil {
			t.Fatalf("RedactResult produced invalid plist: %v\n%q", err, redacted)
		}
		assertNoSecretKeysInDecoded(t, decoded)
		if gotDigest, ok := decoded["BrewMDMOriginalSHA256"]; ok && gotDigest != wantDigest {
			t.Fatalf("BrewMDMOriginalSHA256 = %v, want %q", gotDigest, wantDigest)
		}
		for key := range secretResultCodes {
			if bytes.Contains(redacted, []byte("<key>"+key+"</key>")) {
				t.Fatalf("RedactResult retained secret key tag %q", key)
			}
		}

		// RedactAndExtractFileVaultResult clears CMS when absent, empty, or unexpected/encoded.
		reqType := requestTypes[int(selector)%len(requestTypes)]
		fvRedacted, fvSecret := RedactAndExtractFileVaultResult(raw, reqType)
		var fvDecoded map[string]any
		if err := plist.Unmarshal(fvRedacted, &fvDecoded); err != nil {
			t.Fatalf("RedactAndExtractFileVaultResult produced invalid plist: %v", err)
		}
		assertNoSecretKeysInDecoded(t, fvDecoded)
		if !fvSecret.CMSPresent || fvSecret.EmptyRawCMS {
			if len(fvSecret.CMS) != 0 {
				t.Fatalf("CMS bytes leaked when CMSPresent=%t EmptyRawCMS=%t", fvSecret.CMSPresent, fvSecret.EmptyRawCMS)
			}
		}

		// RedactAndExtractLocationResult strips all location keys and validates coordinates.
		locRedacted, fix := RedactAndExtractLocationResult(raw)
		for _, key := range locationKeys {
			if bytes.Contains(locRedacted, []byte("<key>"+key+"</key>")) {
				t.Fatalf("location key %q survived redaction", key)
			}
		}
		if fix != nil {
			if math.IsNaN(fix.Latitude) || math.IsInf(fix.Latitude, 0) || fix.Latitude < -90 || fix.Latitude > 90 {
				t.Fatalf("invalid extracted latitude: %v", fix.Latitude)
			}
			if math.IsNaN(fix.Longitude) || math.IsInf(fix.Longitude, 0) || fix.Longitude < -180 || fix.Longitude > 180 {
				t.Fatalf("invalid extracted longitude: %v", fix.Longitude)
			}
		}

		// RedactAndExtractSealedResult keeps durable history digest-only for closed sealed commands.
		sealedMarker, extracted := RedactAndExtractSealedResult(raw, "SetRecoveryLock")
		var sealedDecoded map[string]any
		if err := plist.Unmarshal(sealedMarker, &sealedDecoded); err != nil {
			t.Fatalf("RedactAndExtractSealedResult produced invalid marker plist: %v", err)
		}
		if sealedDecoded["BrewMDMOriginalSHA256"] != wantDigest {
			t.Fatalf("sealed marker digest = %v, want %q", sealedDecoded["BrewMDMOriginalSHA256"], wantDigest)
		}
		if (len(raw) == 0 || len(raw) > maximumResultsBytes) && extracted != nil {
			t.Fatalf("oversized or empty sealed result returned non-nil extraction")
		}

		// HistoryFailure only returns closed reasons and integer codes.
		status := statuses[int(selector)%len(statuses)]
		failure := HistoryFailure(status, raw)
		code := failure.Code
		// A refused setting is named from a closed list, in fixed sentences.
		settingReason := failure.Reason
		for _, sentence := range closedSettingSentences() {
			settingReason = strings.ReplaceAll(settingReason, sentence, "")
		}
		switch strings.TrimSpace(settingReason) {
		case "The device rejected the command. No safe error detail was reported.",
			"The device rejected the command format.",
			"The device is in Lost Mode.",
			"":
		default:
			t.Fatalf("HistoryFailure returned non-closed reason %q", failure.Reason)
		}
		if failure.Domain != nil && !errorDomainShape.MatchString(*failure.Domain) {
			t.Fatalf("HistoryFailure returned free text as a domain %q", *failure.Domain)
		}
		if code != nil {
			if _, err := strconv.ParseInt(*code, 10, 64); err != nil {
				if _, uerr := strconv.ParseUint(*code, 10, 64); uerr != nil {
					t.Fatalf("HistoryFailure returned non-numeric code %q", *code)
				}
			}
		}

		_ = extractActivationLockBypassCode(raw)
		_ = lostModeRefusal(status, locRedacted)
		_ = authenticatedGuestFacts(raw)
	})
}

func FuzzConnectHandlerUntrustedBody(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte("not xml"))
	f.Add([]byte(`<plist><dict><key>UDID</key><string>u</string><key>Status</key><string>Idle</string></dict></plist>`))
	f.Add([]byte(`<plist><dict><key>UDID</key><string>u</string><key>Status</key><string>NotNow</string><key>CommandUUID</key><string>c</string></dict></plist>`))
	f.Add([]byte(`<plist><dict><key>UDID</key><string>u</string><key>Status</key><string></string></dict></plist>`))
	resultsFS := os.DirFS("testdata/results")
	_ = fs.WalkDir(resultsFS, ".", func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil || entry.IsDir() {
			return nil
		}
		if strings.HasSuffix(path, ".xml") {
			if raw, err := fs.ReadFile(resultsFS, path); err == nil {
				f.Add(raw)
			}
		}
		return nil
	})

	f.Fuzz(func(t *testing.T, body []byte) {
		service := &simulatorCommandService{id: uuid.New()}
		h := NewHandler(HandlerConfig{Verifier: commandAcceptingVerifier{}, Service: service})
		req := httptest.NewRequest(http.MethodPut, mdmboundary.ConnectPath, bytes.NewReader(body))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK && rec.Code != http.StatusBadRequest {
			t.Fatalf("unexpected HTTP status %d", rec.Code)
		}
		if len(body) > maximumResultsReadBytes && rec.Code != http.StatusBadRequest {
			t.Fatalf("oversized body got status %d, want 400", rec.Code)
		}
	})
}
