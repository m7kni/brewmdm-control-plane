package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestFileVaultDescriptorPreservesOnlyEditablePinnedMetadata(t *testing.T) {
	items := []item{
		{family: families[2], name: "com.apple.security.FDERecoveryKeyEscrow"},
		{family: families[2], name: "com.apple.MCX.FileVault2"},
	}
	for _, field := range []struct{ payload, key, kind, fallback string }{
		{"com.apple.security.FDERecoveryKeyEscrow", "Location", "<string>", ""},
		{"com.apple.MCX.FileVault2", "DeferForceAtUserLoginMaxBypassAttempts", "<integer>", "-1"},
		{"com.apple.MCX.FileVault2", "DeferDontAskAtUserLogout", "<boolean>", "false"},
		{"com.apple.MCX.FileVault2", "ShowRecoveryKey", "<boolean>", "true"},
		{"com.apple.security.FDERecoveryKeyEscrow", "EncryptCertPayloadUUID", "<string>", ""},
		{"com.apple.MCX.FileVault2", "OutputPath", "<string>", ""},
	} {
		items = append(items, item{family: families[2], name: field.payload, path: field.key, wireName: field.key, valueType: field.kind, defaultValue: field.fallback, title: "Pinned " + field.key, content: "Pinned help", presence: "required", minimum: "-1", maximum: "17", support: []support{{os: "macOS", introduced: "10.13"}}})
	}
	dir := t.TempDir()
	goOutput, browser := filepath.Join(dir, "descriptor.go"), filepath.Join(dir, "descriptor.json")
	if err := writeFileVaultEditor("pinned", items, goOutput, browser); err != nil {
		t.Fatal(err)
	}
	// #nosec G304 -- browser is a fixed filename beneath this test's temporary directory.
	data, err := os.ReadFile(browser)
	if err != nil {
		t.Fatal(err)
	}
	var descriptor struct {
		AppleRevision string           `json:"appleRevision"`
		Fields        []map[string]any `json:"fields"`
	}
	if err = json.Unmarshal(data, &descriptor); err != nil {
		t.Fatal(err)
	}
	if descriptor.AppleRevision != "pinned" || len(descriptor.Fields) != 4 {
		t.Fatalf("wrong descriptor: %s", data)
	}
	for _, field := range descriptor.Fields {
		if field["path"] == "EncryptCertPayloadUUID" || field["path"] == "OutputPath" {
			t.Fatalf("custody field exposed: %v", field)
		}
		if field["path"] == "DeferForceAtUserLoginMaxBypassAttempts" {
			for key, want := range map[string]any{"inputKey": "deferForceAtUserLoginMaxBypassAttempts", "valueType": "integer", "default": "-1", "minimum": "-1", "maximum": "17", "title": "Pinned DeferForceAtUserLoginMaxBypassAttempts", "help": "Pinned help", "required": true} {
				if !reflect.DeepEqual(field[key], want) {
					t.Fatalf("%s = %v, want %v", key, field[key], want)
				}
			}
		}
	}
	if err = writeFileVaultEditor("pinned", items[:len(items)-5], goOutput, browser); err == nil {
		t.Fatal("incomplete pinned editable set was accepted")
	}
}
