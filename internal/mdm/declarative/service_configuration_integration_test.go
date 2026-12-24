package declarative

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/m7kni/brewmdm-control-plane/internal/audit"
)

// Based on Apple's 27.3 Services Configuration Files schema and its SMB
// service identifier. This is a server fixture, not an installation on a Mac.
func TestReleaseServiceConfigurationArchiveAuthoringAndDelivery(t *testing.T) {
	t.Parallel()
	const (
		kind       = "com.apple.configuration.services.configuration-files"
		policy     = "com.example.service-policy"
		activation = "com.example.service-policy.activation"
		archive    = "com.example.service-archive"
		plain      = "com.example.service-plain"
		device     = "operator-device-a"
	)
	ctx := t.Context()
	fixture := newOperatorFixture(t, false)
	id := fixture.enrolmentA
	pool := fixture.harness.ApplicationPool()
	if _, err := fixture.harness.AdminPool().Exec(ctx, `UPDATE mdm_devices SET os_version='27.3' WHERE device_channel_id=$1`, device); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_enrolment_declarative_state (enrolment_id, enabled_by) VALUES ($1, 'service-archive-fixture')`, id); err != nil {
		t.Fatal(err)
	}
	engine := NewPostgresEngine(pool, false)
	operator := NewOperatorService(pool, audit.NewPostgresAppender(), false, accountAssetOrigin)
	serve := func(endpoint, data string) (Response, error) {
		request := declarativeRequest(id, endpoint, []byte(data))
		request.Channel.NormalisedID, request.Channel.DeviceChannelID = device, device
		return engine.Serve(ctx, request)
	}
	fetch := func(endpoint, data string) []byte {
		t.Helper()
		response, err := serve(endpoint, data)
		if err != nil {
			t.Fatalf("serve %s: %v", endpoint, err)
		}
		return response.Body
	}
	fetch("status", `{"StatusItems":{"management":{"client-capabilities":{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"assets":["com.apple.asset.data"],"configurations":["com.apple.configuration.services.configuration-files"]}}}}},"Errors":[]}`)

	save := func(request OperatorSaveRequest, key string) string {
		t.Helper()
		result, err := operator.Save(ctx, fixture.session, request, key)
		if err != nil || result.Status != 200 {
			t.Fatalf("save %s: status=%d err=%v", request.Identifier, result.Status, err)
		}
		return savedDeclarationID(t, result)
	}
	asset := func(identifier, media string, content []byte) {
		t.Helper()
		save(OperatorSaveRequest{DeclarationClass: "asset", DeclarationType: "com.apple.asset.data", Identifier: identifier,
			Payload: []byte(`{}`), EnrolmentIDs: []string{id.String()}, Asset: &OperatorAssetInput{ContentType: media, Content: content}}, "service-asset-"+identifier)
	}
	asset(plain, "text/plain", []byte("fixture, not an archive"))
	request := OperatorSaveRequest{DeclarationClass: "configuration", DeclarationType: kind, Identifier: policy,
		Payload: []byte(`{"ServiceType":"com.apple.smbclient","DataAssetReference":"` + plain + `"}`), EnrolmentIDs: []string{id.String()}}
	before := operatorEffects(t, fixture)
	if result, err := operator.Save(ctx, fixture.session, request, "service-invalid-archive"); !errors.Is(err, ErrOperatorInvalidRequest) {
		t.Fatalf("service configuration accepted a non-ZIP data asset: status=%d err=%v", result.Status, err)
	}
	requireOperatorEffectsUnchanged(t, fixture, before)

	var data bytes.Buffer
	zw := zip.NewWriter(&data)
	file, err := zw.Create("etc/nsmb.conf")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fmt.Fprintln(file, "# synthetic configuration"); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	asset(archive, "application/zip", data.Bytes())
	wantPolicy := `{"ServiceType":"com.apple.smbclient","DataAssetReference":"` + archive + `"}`
	request.Payload = []byte(wantPolicy)
	policyID := save(request, "service-valid-archive")
	wantActivation := `{"StandardConfigurations":["` + policy + `"]}`
	activationID := save(OperatorSaveRequest{DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: activation,
		Payload: []byte(wantActivation), EnrolmentIDs: []string{id.String()}}, "service-activation")

	manifest := func() Manifest {
		t.Helper()
		var out Manifest
		if err := json.Unmarshal(fetch("declaration-items", ""), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	checkItem := func(items []Item, class, identifier string) json.RawMessage {
		t.Helper()
		index := slices.IndexFunc(items, func(item Item) bool { return item.Identifier == identifier })
		if index < 0 || items[index].ServerToken == "" {
			t.Fatalf("manifest omitted versioned %s %s", class, identifier)
		}
		var envelope struct {
			Identifier, ServerToken string
			Payload                 json.RawMessage
		}
		if err := json.Unmarshal(fetch("declaration/"+class+"/"+identifier, ""), &envelope); err != nil || envelope.Identifier != identifier || envelope.ServerToken != items[index].ServerToken {
			t.Fatalf("%s fetch did not match manifest: %v", identifier, err)
		}
		return envelope.Payload
	}
	first := manifest()
	if !sameDocumentPayload(checkItem(first.Declarations.Configurations, "configuration", policy), wantPolicy) ||
		!sameDocumentPayload(checkItem(first.Declarations.Activations, "activation", activation), wantActivation) {
		t.Fatal("configuration and activation did not retain the expected references")
	}
	var assetPayload struct {
		Reference struct {
			ContentType string
			Hash        string `json:"Hash-SHA-256"`
		}
		Authentication struct{ Type string }
	}
	digest := sha256.Sum256(data.Bytes())
	if err := json.Unmarshal(checkItem(first.Declarations.Assets, "asset", archive), &assetPayload); err != nil ||
		assetPayload.Authentication.Type != "MDM" || assetPayload.Reference.ContentType != "application/zip" || assetPayload.Reference.Hash != hex.EncodeToString(digest[:]) {
		t.Fatalf("archive Reference did not describe the uploaded ZIP and MDM authentication: %v", err)
	}
	read, err := engine.Asset(ctx, id, archive)
	if err != nil || read.ContentType != "application/zip" || !bytes.Equal(read.Bytes, data.Bytes()) {
		t.Fatalf("archive bytes did not round trip: %v", err)
	}

	// A fetched asset is not proof that the Mac accepted the service files.
	// This synthetic rejection binds the reason to the served configuration revision.
	configToken := first.Declarations.Configurations[0].ServerToken
	const reason = "fixture.archive-rejected"
	observation := fmt.Sprintf(`{"activations":[],"assets":[],"management":[],"configurations":[{"identifier":%q,"server-token":%q,"active":false,"valid":"invalid","reasons":[{"code":%q,"details":{"Key":"DataAssetReference"}}]}]}`, policy, configToken, reason)
	fetch("status", `{"StatusItems":{"management":{"declarations":`+observation+`}},"Errors":[]}`)
	if got := factValue(ctx, t, fixture.harness, id, "management.declarations"); !sameDocumentPayload([]byte(got), observation) {
		t.Fatal("reported rejection lost its revision, reason or dependency key")
	}

	for _, declarationID := range []string{activationID, policyID} {
		if _, err := operator.Unassign(ctx, fixture.session, declarationID, id.String(), "service-withdraw-"+declarationID); err != nil {
			t.Fatal(err)
		}
	}
	withdrawn := manifest()
	if withdrawn.DeclarationsToken == first.DeclarationsToken || len(withdrawn.Declarations.Configurations) != 0 || len(withdrawn.Declarations.Activations) != 0 {
		t.Fatal("withdrawal did not remove the service configuration and activation")
	}
	if _, err := serve("declaration/configuration/"+policy, ""); !errors.Is(err, ErrDeclarationNotFound) {
		t.Fatalf("withdrawn configuration fetch: %v", err)
	}
}
