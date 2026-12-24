package deviceread

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
)

// Uses Apple's 27.2 release (9e7fdbe23990) connection group configuration
// example 1 and unresolved-connection status examples 1 and 2. The member
// UUIDs deliberately have no connection declarations in this fixture.
func TestReleaseScreenSharingGroupDeliveryRemovalAndWithdrawal(t *testing.T) {
	t.Parallel()
	const (
		device           = "release-screen-group-device"
		declaration      = "com.example.release-screen-group"
		groupType        = "com.apple.configuration.screensharing.connection.group"
		subscriptionType = "com.apple.configuration.management.status-subscriptions"
		activationType   = "com.apple.activation.simple"
		statusItem       = "screensharing.connection.group.unresolved-connection"
		group            = "77777777-7777-4777-8777-777777777777"
		sibling          = "88888888-8888-4888-8888-888888888888"
		member           = "66666666-6666-4666-8666-666666666666"
		siblingMember    = "99999999-9999-4999-8999-999999999999"
		payload          = `{"ConnectionGroupUUID":"` + group + `","GroupName":"Fixture group","Members":["` + member + `"]}`
		groupFact        = `{"identifier":"` + group + `","unresolved_connections":["` + member + `"]}`
		siblingFact      = `{"identifier":"` + sibling + `","unresolved_connections":["` + siblingMember + `"]}`
	)
	ctx := t.Context()
	h := startDeviceReadHarness(t)
	pool := h.ApplicationPool()
	actor, session := seedDeviceReadSession(ctx, t, h)
	browser := auth.Session{ID: session.String(), UserID: actor.String(), Scope: authz.GeneralSession}
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := h.MigrationPool().Exec(ctx, query, args...); err != nil {
			t.Fatal(err)
		}
	}
	endpoint, enrolment := uuid.New(), uuid.New()
	exec(`INSERT INTO mdm_devices(device_channel_id,operating_system,os_version,platform,model_family,authentication_generation) VALUES ($1,'macOS','27.2','macos','Mac',gen_random_uuid())`, device)
	exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,supervised,topic,push_magic,token_hex,token_update_tally) VALUES ($1,$2,$2,'device',true,true,'topic','magic','aa',1)`, enrolment, device)
	exec(`INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix) VALUES ($1,'Fixture group','test','active',clock_timestamp(),$2,'macos','/opt/homebrew')`, endpoint, actor)
	_, evidence, digest, err := correlationEvidence(mdm.AgentDeviceCorrelation{Status: mdm.CorrelationHigh, Confidence: "high"})
	if err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at) VALUES ($1,$2,$3,'high','high',$4::jsonb,$5,clock_timestamp())`, uuid.New(), device, endpoint, string(evidence), digest[:])

	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	certificate := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, certificate, certificate, public, private)
	if err != nil {
		t.Fatal(err)
	}
	signer := sha256.Sum256(der)
	exec(`INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256) VALUES ($1,$2)`, device, signer[:])
	// The synthetic DDM channel is already enabled. No transport is started.
	exec(`INSERT INTO mdm_enrolment_declarative_state(enrolment_id,enabled_by) VALUES ($1,'release-screen-group-fixture')`, enrolment)
	engine := declarative.NewPostgresEngine(pool, false).WithStatusSubscriptionsEnabled(true)
	operator := declarative.NewOperatorService(pool, audit.NewPostgresAppender(), false).WithStatusSubscriptionsEnabled(true)
	reader, err := NewService(pool, ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}

	request := func(path, data string) declarative.Request {
		return declarative.Request{EnrolmentID: enrolment, Channel: mdm.EnrolmentChannel{NormalisedID: device, DeviceChannelID: device, Type: "device"}, Endpoint: path, SignerCertificateDER: der, Data: []byte(data)}
	}
	serve := func(path, data string) []byte {
		t.Helper()
		response, err := engine.Serve(ctx, request(path, data))
		if err != nil {
			t.Fatalf("serve %s: %v", path, err)
		}
		return response.Body
	}
	manifest := func() declarative.Manifest {
		t.Helper()
		var listed declarative.Manifest
		decodeCacheReleaseJSON(t, serve("declaration-items", ""), &listed)
		if listed.DeclarationsToken == "" {
			t.Fatal("manifest did not include a declarations token")
		}
		return listed
	}
	matches := func(identifier string) func(declarative.Item) bool {
		return func(item declarative.Item) bool { return item.Identifier == identifier }
	}
	fetch := func(items []declarative.Item, class, identifier, kind, want string) {
		t.Helper()
		index := slices.IndexFunc(items, matches(identifier))
		if index < 0 || items[index].ServerToken == "" {
			t.Fatalf("manifest missing versioned declaration %s", identifier)
		}
		var item struct {
			Type, Identifier, ServerToken string
			Payload                       json.RawMessage
		}
		decodeCacheReleaseJSON(t, serve("declaration/"+class+"/"+identifier, ""), &item)
		if item.Identifier != identifier || item.Type != kind || item.ServerToken != items[index].ServerToken {
			t.Fatalf("fetched declaration does not match manifest and type: %+v", item)
		}
		assertCacheReleaseJSON(t, item.Payload, want)
	}
	facts := func() map[string]json.RawMessage {
		t.Helper()
		view, err := reader.Device(ctx, browser, endpoint.String())
		if err != nil {
			t.Fatal(err)
		}
		for _, channel := range view.MDM.Declarative.Channels {
			if channel.EnrolmentID == enrolment.String() && channel.Channel == "device" {
				byPath := make(map[string]json.RawMessage, len(channel.StatusFacts))
				for _, fact := range channel.StatusFacts {
					byPath[fact.Path] = fact.Value
				}
				return byPath
			}
		}
		t.Fatal("owner read omitted the release system channel")
		return nil
	}

	serve("status", `{"StatusItems":{"management.client-capabilities":{"supported-versions":["1.0.0"],"supported-features":{},"supported-payloads":{"declarations":{"activations":["`+activationType+`"],"configurations":["`+groupType+`","`+subscriptionType+`"]},"status-items":["`+statusItem+`"]}}},"Errors":[]}`)
	saved, err := operator.Save(ctx, browser, declarative.OperatorSaveRequest{DeclarationClass: "configuration", DeclarationType: groupType, Identifier: declaration, Payload: []byte(payload), EnrolmentIDs: []string{enrolment.String()}}, "screen-group-release-save")
	if err != nil || saved.Status != 200 {
		t.Fatalf("save group: status=%d err=%v", saved.Status, err)
	}
	var receipt struct{ DeclarationID string }
	decodeCacheReleaseJSON(t, saved.Body, &receipt)
	if _, err := uuid.Parse(receipt.DeclarationID); err != nil {
		t.Fatalf("missing saved declaration ID: %v", err)
	}

	listed := manifest()
	itemPath := "declaration/configuration/" + declaration
	subscription := "com.brewmdm.status-subscriptions." + enrolment.String()
	subscriptionPayload := `{"StatusItems":[{"Name":"` + statusItem + `"}]}`
	fetch(listed.Declarations.Configurations, "configuration", declaration, groupType, payload)
	fetch(listed.Declarations.Configurations, "configuration", subscription, subscriptionType, subscriptionPayload)
	fetch(listed.Declarations.Activations, "activation", subscription+".activation", activationType, `{"StandardConfigurations":["`+subscription+`"]}`)

	groupPath, siblingPath := statusItem+"["+group+"]", statusItem+"["+sibling+"]"
	report := func(entries string) {
		t.Helper()
		serve("status", `{"StatusItems":{"`+statusItem+`":[`+entries+`]},"Errors":[]}`)
	}
	report(groupFact + "," + siblingFact)
	observed := facts()
	assertCacheReleaseJSON(t, observed[groupPath], groupFact)
	assertCacheReleaseJSON(t, observed[siblingPath], siblingFact)

	report(fmt.Sprintf(`{"identifier":%q,"_removed":true}`, group))
	afterRemoval := facts()
	if _, present := afterRemoval[groupPath]; present {
		t.Fatal("incremental removal left the unresolved group visible")
	}
	assertCacheReleaseJSON(t, afterRemoval[siblingPath], siblingFact)
	beforeWithdrawal := manifest()
	if beforeWithdrawal.DeclarationsToken != listed.DeclarationsToken || !slices.ContainsFunc(beforeWithdrawal.Declarations.Configurations, matches(declaration)) {
		t.Fatal("a status removal changed delivery of the assigned group")
	}

	result, err := operator.Unassign(ctx, browser, receipt.DeclarationID, enrolment.String(), "screen-group-release-unassign")
	if err != nil || result.Status != 200 {
		t.Fatalf("unassign group: status=%d err=%v", result.Status, err)
	}
	withdrawn := manifest()
	if withdrawn.DeclarationsToken == beforeWithdrawal.DeclarationsToken || slices.ContainsFunc(withdrawn.Declarations.Configurations, matches(declaration)) {
		t.Fatal("unassignment did not change the manifest token and withdraw the group")
	}
	if _, err := engine.Serve(ctx, request(itemPath, "")); !errors.Is(err, declarative.ErrDeclarationNotFound) {
		t.Fatalf("fetch after withdrawal: %v, want not found", err)
	}
	fetch(withdrawn.Declarations.Configurations, "configuration", subscription, subscriptionType, subscriptionPayload)
	assertCacheReleaseJSON(t, facts()[siblingPath], siblingFact)
}
