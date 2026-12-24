package declarative

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// Issue #1716 AC1 and AC3. Apple's com.apple.asset.useridentity carries
// FullName and EmailAddress inline (assets/useridentity.yaml at the pinned
// revision) and defines no Reference or Authentication, so it takes no upload,
// is served as the operator wrote it and is used by an account through the
// same activation and assignment path as any other asset.

func (f accountCredentialFixture) servedPayload(t *testing.T, endpoint string) map[string]any {
	t.Helper()
	var envelope struct {
		Type    string
		Payload map[string]any
	}
	if err := json.Unmarshal(f.serve(t, endpoint), &envelope); err != nil {
		t.Fatal(err)
	}
	return envelope.Payload
}

func TestUserIdentityAssetIsInlineAndUsedByAnAccount(t *testing.T) {
	t.Parallel()
	f := newAccountCredentialFixture(t)
	ctx := context.Background()
	const identityID = "com.example.account.identity"
	identity := []byte(`{"FullName":"Fixture User","EmailAddress":"fixture.user@example.test"}`)
	id, err := f.save(t, OperatorSaveRequest{DeclarationClass: "asset", DeclarationType: "com.apple.asset.useridentity", Identifier: identityID, Payload: identity, EnrolmentIDs: []string{f.user.String()}}, "inline-identity-create")
	if err != nil {
		t.Fatalf("create useridentity without an upload: %v", err)
	}
	served := f.servedPayload(t, "declaration/asset/"+identityID)
	if len(served) != 2 || served["FullName"] != "Fixture User" || served["EmailAddress"] != "fixture.user@example.test" {
		t.Fatalf("served useridentity payload = %v, want exactly FullName and EmailAddress", served)
	}

	// Revise it: the new revision is again served exactly as written.
	if _, err := f.save(t, OperatorSaveRequest{DeclarationID: id, DeclarationClass: "asset", DeclarationType: "com.apple.asset.useridentity", Identifier: identityID, Payload: []byte(`{"FullName":"Revised User"}`)}, "inline-identity-revise"); err != nil {
		t.Fatalf("revise useridentity: %v", err)
	}
	served = f.servedPayload(t, "declaration/asset/"+identityID)
	if len(served) != 1 || served["FullName"] != "Revised User" {
		t.Fatalf("revised useridentity payload = %v", served)
	}

	// An account names it, and an activation activates the account.
	mail := strings.TrimSuffix(string(mailAccountPayload("com.example.account.credential")), "}") + `,"UserIdentityAssetReference":"` + identityID + `"}`
	if _, err := f.save(t, OperatorSaveRequest{DeclarationClass: "asset", DeclarationType: "com.apple.asset.credential.userpassword", Identifier: "com.example.account.credential", Payload: []byte(`{}`), EnrolmentIDs: []string{f.user.String()}, Asset: credentialAsset(`{"UserName":"fixture-user","Password":"fixture-password"}`)}, "inline-identity-credential"); err != nil {
		t.Fatalf("save file-backed credential asset: %v", err)
	}
	if _, err := f.save(t, OperatorSaveRequest{DeclarationClass: "configuration", DeclarationType: "com.apple.configuration.account.mail", Identifier: "com.example.account.mail", Payload: []byte(mail), EnrolmentIDs: []string{f.user.String()}}, "inline-identity-mail"); err != nil {
		t.Fatalf("save account naming the useridentity: %v", err)
	}
	if _, err := f.save(t, OperatorSaveRequest{DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: "com.example.account.activation", Payload: []byte(`{"StandardConfigurations":["com.example.account.mail"]}`), EnrolmentIDs: []string{f.user.String()}}, "inline-identity-activation"); err != nil {
		t.Fatalf("save activation: %v", err)
	}
	var manifest Manifest
	if err := json.Unmarshal(f.serve(t, endpointDeclarationItems), &manifest); err != nil {
		t.Fatal(err)
	}
	listed := map[string]bool{}
	for _, item := range manifest.Declarations.Assets {
		listed[item.Identifier] = true
	}
	if !listed[identityID] || !listed["com.example.account.credential"] {
		t.Fatalf("manifest assets = %+v", manifest.Declarations.Assets)
	}

	// The file-backed credential is still fetched through the asset read and
	// keeps its derived Reference; the inline identity has no file to fetch.
	credential := f.servedPayload(t, "declaration/asset/com.example.account.credential")
	if credential["Reference"] == nil || credential["Authentication"] == nil {
		t.Fatalf("file-backed credential lost its Reference: %v", credential)
	}
	assertStoredHostedAsset(t, f.harness, f.cipher, "com.example.account.credential", "application/json", []byte(`{"UserName":"fixture-user","Password":"fixture-password"}`))
	if _, err := f.engine.Asset(ctx, f.user, identityID); !errors.Is(err, ErrDeclarationNotFound) {
		t.Fatalf("useridentity asset read error = %v, want not found", err)
	}
}

func TestUserIdentityAssetRefusesAnUpload(t *testing.T) {
	t.Parallel()
	f := newAccountCredentialFixture(t)
	_, err := f.save(t, OperatorSaveRequest{DeclarationClass: "asset", DeclarationType: "com.apple.asset.useridentity", Identifier: "com.example.account.identity", Payload: []byte(`{"FullName":"Fixture User"}`), EnrolmentIDs: []string{f.user.String()}, Asset: credentialAsset(`{"FullName":"Fixture User"}`)}, "inline-identity-upload")
	if !errors.Is(err, ErrOperatorInvalidRequest) {
		t.Fatalf("useridentity with an upload error = %v, want ErrOperatorInvalidRequest", err)
	}
}
