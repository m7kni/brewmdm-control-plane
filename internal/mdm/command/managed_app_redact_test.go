package command

import (
	"bytes"
	"testing"

	"github.com/micromdm/plist"
)

func TestManagedApplicationListRedactsRedemptionCode(t *testing.T) {
	const code = "FIXTURE-REDEMPTION-VALUE"
	raw, err := plist.Marshal(map[string]any{
		"ManagedApplicationList": map[string]any{
			"com.example.app": map[string]string{
				"Status":               "Managed",
				"UnusedRedemptionCode": code,
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	retained, secrets := RedactAndExtractFileVaultResult(raw, "ManagedApplicationList")
	if bytes.Contains(retained, []byte("<key>UnusedRedemptionCode</key>")) || bytes.Contains(retained, []byte(code)) {
		t.Fatal("command result retained the app redemption code")
	}
	if !bytes.Contains(retained, []byte("<string>Managed</string>")) || secrets.UnexpectedSecretKey {
		t.Fatal("redaction lost ordinary app state or misclassified it as FileVault material")
	}
}
