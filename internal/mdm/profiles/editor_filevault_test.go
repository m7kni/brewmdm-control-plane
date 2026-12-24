package profiles

import (
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
	"testing"
)

func TestFileVaultTargetRejectsUserChannelsAndUserEnrollment(t *testing.T) {
	target := schema.Target{OS: "macOS", OSVersion: "26.0", Channel: "device", Scope: "system", Enrollment: "device"}
	if err := fileVaultTarget(target, "enforce"); err != nil {
		t.Fatalf("device target: %v", err)
	}
	target.Channel = "user"
	target.Scope = "user"
	if err := fileVaultTarget(target, "escrow_only"); err == nil {
		t.Fatal("user channel accepted")
	}
	target.Channel = "device"
	target.Scope = "system"
	target.Enrollment = "user"
	if err := fileVaultTarget(target, "enforce"); err == nil {
		t.Fatal("user enrollment accepted")
	}
}

func TestFileVaultStructuralValidatorRejectsCrossPayloadMismatches(t *testing.T) {
	cert := uuid.NewString()
	valid := []profilePayload{
		{payloadType: "com.apple.security.pkcs1", value: plistValue{kind: "dict", dict: map[string]plistValue{"PayloadUUID": {kind: "string", text: cert}, "PayloadContent": {kind: "data", text: "AQID"}}}},
		{payloadType: "com.apple.security.FDERecoveryKeyEscrow", value: plistValue{kind: "dict", dict: map[string]plistValue{"EncryptCertPayloadUUID": {kind: "string", text: cert}, "Location": {kind: "string", text: "IT"}}}},
		{payloadType: "com.apple.MCX.FileVault2", value: plistValue{kind: "dict", dict: map[string]plistValue{"Enable": {kind: "string", text: "On"}, "Defer": {kind: "true"}, "UseRecoveryKey": {kind: "true"}}}},
	}
	if err := validateFileVaultSemantics(valid); err != nil {
		t.Fatalf("valid: %v", err)
	}
	cases := []struct {
		name string
		edit func([]profilePayload)
	}{
		{"other certificate", func(p []profilePayload) {
			p[1].value.dict["EncryptCertPayloadUUID"] = plistValue{kind: "string", text: uuid.NewString()}
		}},
		{"disabled recovery key", func(p []profilePayload) { p[2].value.dict["UseRecoveryKey"] = plistValue{kind: "false"} }},
		{"output path", func(p []profilePayload) { p[2].value.dict["OutputPath"] = plistValue{kind: "string", text: "/tmp/key"} }},
		{"duplicate escrow", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := make([]profilePayload, len(valid))
			copy(p, valid)
			for i := range p {
				clone := map[string]plistValue{}
				for k, v := range p[i].value.dict {
					clone[k] = v
				}
				p[i].value.dict = clone
			}
			if tc.name == "duplicate escrow" {
				p = append(p, p[1])
			} else {
				tc.edit(p)
			}
			if err := validateFileVaultSemantics(p); err == nil {
				t.Fatal("accepted invalid FileVault payload")
			}
		})
	}
}
