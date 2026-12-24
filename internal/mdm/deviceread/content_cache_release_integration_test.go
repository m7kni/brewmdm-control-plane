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
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
)

// Uses Apple's 27.2 release (9e7fdbe23990) Content Caching configuration
// example 1 and status shapes. This is an OTA server fixture, not a seed,
// local declaration profile, or device recording.
func TestReleaseContentCachingAuthoringDeliveryAndReadback(t *testing.T) {
	t.Parallel()
	const (
		device          = "release-cache-device"
		user            = "release-cache-user"
		policy          = "com.example.release-cache"
		activation      = policy + ".activation"
		policyType      = "com.apple.configuration.content-cache.settings"
		activationType  = "com.apple.activation.simple"
		statusType      = "com.apple.configuration.management.status-subscriptions"
		policyPayload   = `{"AutoActivation":true,"AllowPersonalCaching":true,"AllowSharedCaching":true,"KeepAwake":true,"Port":0}`
		activatePayload = `{"StandardConfigurations":["com.example.release-cache"]}`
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

	endpoint, enrolment, userEnrolment := uuid.New(), uuid.New(), uuid.New()
	exec(`INSERT INTO mdm_devices(device_channel_id,operating_system,os_version,platform,model_family,authentication_generation) VALUES ($1,'macOS','27.2','macos','Mac',gen_random_uuid())`, device)
	exec(`INSERT INTO mdm_users(user_channel_id,device_channel_id) VALUES ($1,$2)`, user, device)
	exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,user_channel_id,enrolment_type,enabled,supervised,topic,push_magic,token_hex,token_update_tally) VALUES
		($1,$3,$3,NULL,'device',true,true,'topic','magic','aa',1),
		($2,$3||':'||$4,$3,$4,'user',true,true,'topic','magic','aa',1)`, enrolment, userEnrolment, device, user)
	exec(`INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix) VALUES ($1,'Fixture cache','test','active',clock_timestamp(),$2,'macos','/opt/homebrew')`, endpoint, actor)
	_, evidence, digest, err := correlationEvidence(mdm.AgentDeviceCorrelation{Status: mdm.CorrelationHigh, Confidence: "high"})
	if err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at) VALUES ($1,$2,$3,'high','high',$4::jsonb,$5,clock_timestamp())`, uuid.New(), device, endpoint, string(evidence), digest[:])

	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	certificate := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, certificate, certificate, public, private)
	if err != nil {
		t.Fatal(err)
	}
	signer := sha256.Sum256(der)
	exec(`INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256) VALUES ($1,$2)`, device, signer[:])
	// Enablement transport and APNs are outside the fixture.
	exec(`INSERT INTO mdm_enrolment_declarative_state(enrolment_id,enabled_by) VALUES ($1,'release-cache-fixture')`, enrolment)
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
		var tokens struct {
			SyncTokens struct{ DeclarationsToken, Timestamp string }
		}
		decodeCacheReleaseJSON(t, serve("tokens", ""), &tokens)
		if listed.DeclarationsToken == "" || tokens.SyncTokens.DeclarationsToken != listed.DeclarationsToken {
			t.Fatal("tokens did not identify the served manifest")
		}
		if _, err := time.Parse(time.RFC3339, tokens.SyncTokens.Timestamp); err != nil {
			t.Fatalf("token timestamp: %v", err)
		}
		return listed
	}
	fetch := func(items []declarative.Item, class, name, kind, payload string) string {
		t.Helper()
		index := slices.IndexFunc(items, func(item declarative.Item) bool { return item.Identifier == name })
		if index < 0 || items[index].ServerToken == "" {
			t.Fatalf("manifest missing versioned declaration %s", name)
		}
		var envelope struct {
			Type, Identifier, ServerToken string
			Payload                       json.RawMessage
		}
		decodeCacheReleaseJSON(t, serve("declaration/"+class+"/"+name, ""), &envelope)
		if envelope.Type != kind || envelope.Identifier != name || envelope.ServerToken != items[index].ServerToken {
			t.Fatalf("fetch for %s does not match its manifest entry and type: %+v", name, envelope)
		}
		assertCacheReleaseJSON(t, envelope.Payload, payload)
		return envelope.ServerToken
	}

	// The same release target advertises three items, then adds peers. The
	// server-owned pair must track capabilities, not merely OS eligibility.
	capabilities := func(peers bool) string {
		items := `"content-cache.info","content-cache.parents","content-cache.status"`
		if peers {
			items += `,"content-cache.peers"`
		}
		return `"client-capabilities":{"supported-versions":["1.0.0"],"supported-features":{},"supported-payloads":{"declarations":{"activations":["` + activationType + `"],"configurations":["` + policyType + `","` + statusType + `"]},"status-items":[` + items + `]}}`
	}
	advertise := func(peers bool) {
		serve("status", `{"StatusItems":{"management":{`+capabilities(peers)+`}},"Errors":[]}`)
	}
	advertise(false)
	subscription := "com.brewmdm.status-subscriptions." + enrolment.String()
	initial := manifest()
	fetch(initial.Declarations.Configurations, "configuration", subscription, statusType,
		`{"StatusItems":[{"Name":"content-cache.info"},{"Name":"content-cache.parents"},{"Name":"content-cache.status"}]}`)
	advertise(true)

	policySave := declarative.OperatorSaveRequest{DeclarationClass: "configuration", DeclarationType: policyType, Identifier: policy, Payload: []byte(policyPayload), EnrolmentIDs: []string{enrolment.String()}}
	refused := func(label string, candidate declarative.OperatorSaveRequest) {
		t.Helper()
		if _, err := operator.Save(ctx, browser, candidate, "cache-release-denied-"+label); !errors.Is(err, declarative.ErrOperatorInvalidRequest) {
			t.Fatalf("%s: authoring error = %v, want invalid request", label, err)
		}
	}
	candidate := policySave
	candidate.EnrolmentIDs = []string{userEnrolment.String()}
	refused("user-channel", candidate)
	// Change one target axis at a time; the positive arm below uses the same payload and target ID.
	exec(`UPDATE mdm_devices SET os_version='26.4' WHERE device_channel_id=$1`, device)
	refused("below-floor", policySave)
	exec(`UPDATE mdm_devices SET os_version='27.2', operating_system='iOS', platform='ios', model_family='iPhone' WHERE device_channel_id=$1`, device)
	refused("non-mac", policySave)
	exec(`UPDATE mdm_devices SET operating_system='macOS', platform='macos', model_family='Mac' WHERE device_channel_id=$1`, device)
	exec(`UPDATE mdm_enrolments SET supervised=false WHERE id=$1`, enrolment)
	refused("unsupervised", policySave)
	exec(`UPDATE mdm_enrolments SET supervised=NULL WHERE id=$1`, enrolment)
	refused("unknown-supervision", policySave)
	exec(`UPDATE mdm_enrolments SET supervised=true WHERE id=$1`, enrolment)

	save := func(value declarative.OperatorSaveRequest, key string) string {
		t.Helper()
		result, err := operator.Save(ctx, browser, value, key)
		if err != nil || result.Status != 200 {
			t.Fatalf("save %s: status=%d err=%v", value.Identifier, result.Status, err)
		}
		var receipt struct{ DeclarationID string }
		decodeCacheReleaseJSON(t, result.Body, &receipt)
		if _, err := uuid.Parse(receipt.DeclarationID); err != nil {
			t.Fatalf("missing declaration ID: %v", err)
		}
		return receipt.DeclarationID
	}
	policyID := save(policySave, "cache-release-policy")
	activationID := save(declarative.OperatorSaveRequest{DeclarationClass: "activation", DeclarationType: activationType, Identifier: activation, Payload: []byte(activatePayload), EnrolmentIDs: []string{enrolment.String()}}, "cache-release-activate")
	opened, err := operator.ReadProductivityDocument(ctx, browser, policyID)
	if err != nil || opened.Type != policyType || opened.Identifier != policy || opened.DeclarationID != policyID {
		t.Fatalf("reopen Content Caching: %+v, %v", opened, err)
	}
	assertCacheReleaseJSON(t, opened.Payload, policyPayload)

	first := manifest()
	firstToken := fetch(first.Declarations.Configurations, "configuration", policy, policyType, policyPayload)
	fetch(first.Declarations.Activations, "activation", activation, activationType, activatePayload)
	fetch(first.Declarations.Configurations, "configuration", subscription, statusType,
		`{"StatusItems":[{"Name":"content-cache.info"},{"Name":"content-cache.parents"},{"Name":"content-cache.peers"},{"Name":"content-cache.status"}]}`)
	fetch(first.Declarations.Activations, "activation", subscription+".activation", activationType,
		`{"StandardConfigurations":["`+subscription+`"]}`)

	// Configure periodic content-cache.info reporting rather than relying on
	// the example's default (off). Revise without resubmitting assignments.
	const reportingPayload = `{"AutoActivation":true,"AllowPersonalCaching":true,"AllowSharedCaching":true,"KeepAwake":true,"Port":0,"DeclarativeStatusInterval":600}`
	policySave.DeclarationID, policySave.Payload, policySave.EnrolmentIDs = policyID, []byte(reportingPayload), nil
	if got := save(policySave, "cache-release-reporting"); got != policyID {
		t.Fatal("revision replaced the declaration identity")
	}
	current := manifest()
	policyToken := fetch(current.Declarations.Configurations, "configuration", policy, policyType, reportingPayload)
	if policyToken == firstToken || current.DeclarationsToken == first.DeclarationsToken {
		t.Fatal("revision did not change both declaration and manifest tokens")
	}

	read := func() (MDMDeclarativeChannel, MDMDeclarativeChannel) {
		t.Helper()
		view, err := reader.Device(ctx, browser, endpoint.String())
		if err != nil {
			t.Fatal(err)
		}
		byID := map[string]MDMDeclarativeChannel{}
		for _, channel := range view.MDM.Declarative.Channels {
			byID[channel.EnrolmentID] = channel
		}
		if byID[enrolment.String()].Channel != "device" || byID[userEnrolment.String()].Channel != "user" {
			t.Fatalf("owner view does not contain both channels: %+v", view.MDM.Declarative.Channels)
		}
		return byID[enrolment.String()], byID[userEnrolment.String()]
	}
	before, sibling := read()
	assertNoCacheReleaseFacts(t, before)
	assertNoCacheReleaseFacts(t, sibling)

	const info = `{"cache-used":4096}`
	const parent = `{"identifier":"parent-a","address":"192.0.2.1","port":8080,"healthy":true,"version":"1.0"}`
	const peer = `{"identifier":"peer-b","address":"192.0.2.2","port":8080,"friendly":true,"healthy":true,"version":"1.0"}`
	const observedStatus = `{"server-guid":"11111111-1111-4111-8111-111111111111","activated":true,"active":false,"version":"1.0"}`
	// Cache service observations do not mean the policy was applied. Report
	// the declaration's separate validity reason in management.declarations.
	serve("status", fmt.Sprintf(`{"StatusItems":{"management":{%s,"declarations":{"configurations":[{"identifier":%q,"server-token":%q,"active":false,"valid":"invalid","reasons":[{"code":"Error.ConfigurationIsInvalid"}]}]}},"content-cache":{"info":%s,"parents":[%s],"peers":[%s],"status":%s}},"Errors":[],"FullReport":true}`, capabilities(true), policy, policyToken, info, parent, peer, observedStatus))
	full, sibling := read()
	assertNoCacheReleaseFacts(t, sibling)
	if full.LastFullReportAt == nil || full.LastReportAt == nil || !full.LastFullReportAt.Equal(*full.LastReportAt) {
		t.Fatal("owner read omitted the current full report timestamp")
	}
	for path, value := range map[string]string{"content-cache.info": info, "content-cache.status": observedStatus, "content-cache.parents[parent-a]": parent, "content-cache.peers[peer-b]": peer} {
		assertCacheReleaseFact(t, full, path, value, *full.LastFullReportAt)
	}
	index := slices.IndexFunc(full.Declarations, func(state MDMDeclarationState) bool { return state.Identifier == policy })
	if index < 0 {
		t.Fatal("owner read omitted the reported configuration")
	}
	state := full.Declarations[index]
	if state.State != "invalid" || state.Valid == nil || *state.Valid != "invalid" || state.Active == nil || *state.Active ||
		!slices.Equal(state.ReasonCodes, []string{"Error.ConfigurationIsInvalid"}) {
		t.Fatalf("owner read omitted the device's configuration rejection: %+v", state)
	}

	// A current-generation report is not proof that the target still supports
	// these items. Lower only the recorded OS version; the report and its
	// declaration reason must still be visible, but the cache facts must not.
	exec(`UPDATE mdm_devices SET os_version='26.4' WHERE device_channel_id=$1`, device)
	belowFloor, _ := read()
	assertNoCacheReleaseFacts(t, belowFloor)
	if belowFloor.LastFullReportAt == nil || !belowFloor.LastFullReportAt.Equal(*full.LastFullReportAt) {
		t.Fatal("target eligibility hid the accepted full report timestamp")
	}
	if !slices.ContainsFunc(belowFloor.Declarations, func(item MDMDeclarationState) bool {
		return item.Identifier == policy && slices.Equal(item.ReasonCodes, []string{"Error.ConfigurationIsInvalid"})
	}) {
		t.Fatal("target eligibility hid the declaration rejection reason")
	}
	exec(`UPDATE mdm_devices SET os_version='27.2' WHERE device_channel_id=$1`, device)

	const newerInfo = `{"cache-used":8192}`
	serve("status", `{"StatusItems":{"content-cache":{"info":`+newerInfo+`,"parents":[{"identifier":"parent-a","_removed":true}]}},"Errors":[]}`)
	partial, sibling := read()
	assertNoCacheReleaseFacts(t, sibling)
	if partial.LastFullReportAt == nil || !partial.LastFullReportAt.Equal(*full.LastFullReportAt) || partial.LastReportAt == nil || partial.LastReportAt.Before(*full.LastReportAt) {
		t.Fatal("incremental report changed the full report timestamp or lost current report freshness")
	}
	if slices.ContainsFunc(partial.StatusFacts, func(fact MDMDeclarativeFact) bool { return strings.HasPrefix(fact.Path, "content-cache.parents") }) {
		t.Fatal("incremental removal left the parent visible")
	}
	assertCacheReleaseFact(t, partial, "content-cache.info", newerInfo, *partial.LastReportAt)
	assertCacheReleaseFact(t, partial, "content-cache.peers[peer-b]", peer, *full.LastFullReportAt)
	assertCacheReleaseFact(t, partial, "content-cache.status", observedStatus, *full.LastFullReportAt)

	// Withdraw the referencing activation before withdrawing its configuration.
	for _, item := range []struct{ id, class, name string }{{activationID, "activation", activation}, {policyID, "configuration", policy}} {
		result, err := operator.Unassign(ctx, browser, item.id, enrolment.String(), "cache-release-unassign-"+item.class)
		if err != nil || result.Status != 200 {
			t.Fatalf("unassign %s: status=%d err=%v", item.name, result.Status, err)
		}
		if _, err := engine.Serve(ctx, request("declaration/"+item.class+"/"+item.name, "")); !errors.Is(err, declarative.ErrDeclarationNotFound) {
			t.Fatalf("cached request for withdrawn %s: %v, want not found", item.name, err)
		}
	}
	withdrawn := manifest()
	if withdrawn.DeclarationsToken == current.DeclarationsToken ||
		slices.ContainsFunc(withdrawn.Declarations.Configurations, func(item declarative.Item) bool { return item.Identifier == policy }) ||
		slices.ContainsFunc(withdrawn.Declarations.Activations, func(item declarative.Item) bool { return item.Identifier == activation }) {
		t.Fatal("withdrawal did not change the token and remove both declarations")
	}
	if !slices.ContainsFunc(withdrawn.Declarations.Configurations, func(item declarative.Item) bool { return item.Identifier == subscription }) {
		t.Fatal("withdrawing the policy removed the independent status subscription")
	}
	stillObserved, _ := read()
	assertCacheReleaseFact(t, stillObserved, "content-cache.status", observedStatus, *full.LastFullReportAt)

	// Rotate only the generation, not the identifier or clock. An old
	// observation must stop being current without pretending the cache stopped.
	exec(`UPDATE mdm_devices SET authentication_generation=gen_random_uuid() WHERE device_channel_id=$1`, device)
	stale, sibling := read()
	assertNoCacheReleaseFacts(t, stale)
	assertNoCacheReleaseFacts(t, sibling)
	if stale.LastReportAt != nil || stale.LastFullReportAt != nil {
		t.Fatal("last report timestamps survived an authentication generation change")
	}
}

func decodeCacheReleaseJSON(t *testing.T, raw []byte, dst any) {
	t.Helper()
	if err := json.Unmarshal(raw, dst); err != nil {
		t.Fatal(err)
	}
}

func assertCacheReleaseJSON(t *testing.T, raw []byte, expected string) {
	t.Helper()
	var got, want any
	decodeCacheReleaseJSON(t, raw, &got)
	decodeCacheReleaseJSON(t, []byte(expected), &want)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("JSON = %s, want %s", raw, expected)
	}
}

func assertCacheReleaseFact(t *testing.T, channel MDMDeclarativeChannel, path, value string, at time.Time) {
	t.Helper()
	for _, fact := range channel.StatusFacts {
		if fact.Path == path {
			assertCacheReleaseJSON(t, fact.Value, value)
			if at.IsZero() || !fact.ObservedAt.Equal(at) {
				t.Fatalf("%s observed at %s, want %s", path, fact.ObservedAt, at)
			}
			return
		}
	}
	t.Fatalf("owner read omitted %s", path)
}

func assertNoCacheReleaseFacts(t *testing.T, channel MDMDeclarativeChannel) {
	t.Helper()
	for _, fact := range channel.StatusFacts {
		if strings.HasPrefix(fact.Path, "content-cache.") {
			t.Fatalf("%s channel presented an unwitnessed cache fact: %s", channel.Channel, fact.Path)
		}
	}
}
