package main

import (
	"reflect"
	"strings"
	"testing"
)

// Issue #369: save validation trusts the generated asset metadata, so the
// generator keeps Apple's lists exact and fails on a list it cannot trust.
func TestCollectAssetKeyMetadataKeepsAppleListsAndRefusesUntrustworthyOnes(t *testing.T) {
	declaration := families[3]
	asset := item{family: declaration, name: "com.apple.asset.credential.userpassword", class: "asset"}
	data := item{family: declaration, name: "com.apple.asset.data", class: "asset"}
	reference := item{family: declaration, name: "com.apple.asset.credential.userpassword", path: "Reference", assetContentTypes: []string{"application/json"}}
	mail := item{family: declaration, name: "com.apple.configuration.account.mail", class: "configuration"}
	incoming := item{family: declaration, name: mail.name, path: "IncomingServer.AuthenticationCredentialsAssetReference", assetTypes: []string{"com.apple.asset.credential.userpassword"}}
	keys := item{family: declaration, name: mail.name, path: "Keys", assetTypes: []string{"com.apple.asset.data", "com.apple.asset.credential.userpassword", "com.apple.asset.data"}}
	types, contentTypes, err := collectAssetKeyMetadata([]item{asset, data, reference, mail, incoming, keys})
	if err != nil {
		t.Fatal(err)
	}
	wantTypes := assetKeyMetadata{mail.name: {incoming.path: {"com.apple.asset.credential.userpassword"}, keys.path: {"com.apple.asset.credential.userpassword", "com.apple.asset.data"}}}
	wantContent := assetKeyMetadata{asset.name: {"Reference": {"application/json"}}}
	if !reflect.DeepEqual(types, wantTypes) || !reflect.DeepEqual(contentTypes, wantContent) {
		t.Fatalf("asset metadata = %v / %v", types, contentTypes)
	}

	unknown := incoming
	unknown.assetTypes = []string{"com.apple.asset.missing"}
	if _, _, err := collectAssetKeyMetadata([]item{asset, mail, unknown}); err == nil || !strings.Contains(err.Error(), "unknown asset type") {
		t.Fatalf("unknown asset type error = %v", err)
	}
	conflicting := incoming
	conflicting.assetTypes = []string{"com.apple.asset.data"}
	if _, _, err := collectAssetKeyMetadata([]item{asset, data, mail, incoming, conflicting}); err == nil || !strings.Contains(err.Error(), "conflicting") {
		t.Fatalf("conflicting asset metadata error = %v", err)
	}
	// A profile key is not a declaration key and carries no asset metadata.
	profile := item{family: families[2], name: "com.apple.mail.managed", path: "Key", assetTypes: []string{"com.apple.asset.missing"}}
	if _, _, err := collectAssetKeyMetadata([]item{profile}); err != nil {
		t.Fatalf("profile key error = %v", err)
	}
}

func TestRenderEmitsAssetKeyMetadata(t *testing.T) {
	declaration := families[3]
	items := []item{
		{family: declaration, name: "com.apple.asset.credential.userpassword", class: "asset"},
		{family: declaration, name: "com.apple.configuration.account.caldav", class: "configuration"},
		{family: declaration, name: "com.apple.configuration.account.caldav", path: "AuthenticationCredentialsAssetReference", segments: []string{"AuthenticationCredentialsAssetReference"}, assetTypes: []string{"com.apple.asset.credential.userpassword"}},
	}
	output, err := render("0123456789012345678901234567890123456789", items, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"var AssetReferenceTypes = map[string]map[string][]string{", `"AuthenticationCredentialsAssetReference": {"com.apple.asset.credential.userpassword"},`, "var AssetContentTypes = map[string]map[string][]string{}"} {
		if !strings.Contains(string(output), want) {
			t.Errorf("generated output lacks %q", want)
		}
	}
}
