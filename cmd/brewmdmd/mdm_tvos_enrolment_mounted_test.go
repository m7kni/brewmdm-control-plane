package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrolmentlife"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
	"github.com/micromdm/nanomdm/test/protocol"
	"github.com/micromdm/plist"
	"github.com/smallstep/pkcs7"
)

func TestMountedTVOSEnrolmentAndDeclarativeStatus(t *testing.T) {
	ctx := t.Context()
	h, _, _, _ := hostRenewalFixture(t)
	pool := h.ApplicationPool()
	process, err := config.LoadOperational(os.LookupEnv)
	if err != nil {
		t.Fatal(err)
	}
	process.PublicOrigin, process.MDM.DeviceOrigin = firstOwnerOrigin, ""
	manager, factory, err := mdmImportCrypto(ctx, process, pool)
	if err != nil {
		t.Fatal(err)
	}
	prep, err := newMDMPreparations(process, pool, factory)
	if err != nil {
		t.Fatal(err)
	}
	routes, err := newMDMRuntime(process, pool, manager, prep.core, prep.credentials, prep.escrow, prep.verifier, nil)
	if err != nil {
		t.Fatal(err)
	}
	provider := newFixtureIdentityProvider(t)
	provider.claims = map[string]map[string]any{oidcOnlySubject: {oidcOnlyClaim: true}}
	console := startFirstOwnerConsole(ctx, t, h, provider, servingEnvironment(provider.server.URL), func(cfg *httpapi.RouterConfig) {
		cfg.MDM = routes
		lifecycle, err := newMDMEnrolmentLifecycleRuntime(process, pool, manager, cfg.BrowserSessions, routes, prep.core)
		if err != nil {
			t.Fatal(err)
		}
		cfg.MDMEnrolmentLifecycle = lifecycle
	})
	owner := console.signIn(oidcOnlySubject)
	request := httptest.NewRequestWithContext(ctx, http.MethodPost, firstOwnerOrigin+"/api/v1/mdm/enrolment-profiles", strings.NewReader(`{"platform":"tvOS"}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", firstOwnerOrigin)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	request.Header.Set("Idempotency-Key", "synthetic-tv-enrolment-profile")
	request.Header.Set("X-CSRF-Token", owner.csrf.Value)
	request.AddCookie(owner.session)
	request.AddCookie(owner.csrf)
	issuedResponse := console.record(request)
	defer clear(issuedResponse.Body.Bytes())
	var issued enrolmentlife.IssueResult
	if issuedResponse.Code != http.StatusCreated || json.Unmarshal(issuedResponse.Body.Bytes(), &issued) != nil || !issued.Valid() || issued.Delivery != "issued" || issued.Platform != enrol.PlatformTVOS {
		t.Fatalf("mounted tvOS issuance did not return a new profile: HTTP %d", issuedResponse.Code)
	}
	defer clear(issued.Profile)
	authority := routes.SCEP.(*mdmSCEPHandler).authority
	chain := []*x509.Certificate{authority.Certificate, authority.Root}
	cms, err := pkcs7.Parse(issued.Profile)
	if err != nil || !enrol.VerifyProfile(enrol.Profile{Signed: issued.Profile, Payload: cms.Content}, chain, issued.Receipt.IssuedAt) {
		t.Fatal("mounted tvOS profile did not verify against the fixture authority")
	}
	defer clear(cms.Content)
	challenge, identityUUID := hostRenewalFixtureProfileIdentity(t, cms.Content)
	var document struct {
		PayloadContent []struct {
			PayloadType, ServerURL, CheckInURL, Topic, IdentityCertificateUUID, EnrollmentMode string
			SignMessage                                                                        bool
			ServerCapabilities                                                                 []string
			PayloadContent                                                                     struct{ URL string }
		}
	}
	if err := plist.Unmarshal(cms.Content, &document); err != nil {
		t.Fatal("could not decode the signed tvOS profile")
	}
	var connectURL, checkinURL, scepURL, topic string
	for _, item := range document.PayloadContent {
		switch item.PayloadType {
		case "com.apple.security.scep":
			scepURL = item.PayloadContent.URL
		case "com.apple.mdm":
			if !item.SignMessage || item.IdentityCertificateUUID != identityUUID || item.EnrollmentMode != "" || len(item.ServerCapabilities) != 0 {
				t.Fatal("issued tvOS profile did not describe signed device enrolment")
			}
			connectURL, checkinURL, topic = item.ServerURL, item.CheckInURL, item.Topic
		}
	}
	if connectURL != firstOwnerOrigin+"/mdm/v1/connect" || checkinURL != firstOwnerOrigin+"/mdm/v1/checkin" || scepURL != firstOwnerOrigin+"/mdm/v1/scep" || topic != "com.apple.mgmt.fixture" {
		t.Fatal("issued profile did not name the fixture's mounted endpoints and topic")
	}
	client := &http.Client{Transport: lifecycleTransportFixture(func(r *http.Request) (*http.Response, error) {
		if r.URL.Scheme+"://"+r.URL.Host != firstOwnerOrigin {
			return nil, errors.New("unexpected tvOS fixture origin")
		}
		return console.record(r).Result(), nil
	})}
	certificate, key := redeemMountedHostChallenge(t, client, scepURL, chain, challenge, identityUUID)
	transport := protocol.NewTransport(protocol.WithClient(client), protocol.WithSignMessage(), protocol.WithMDMURLs(connectURL, checkinURL),
		protocol.WithIdentityProvider(func(context.Context) (*x509.Certificate, crypto.PrivateKey, error) { return certificate, key, nil }))
	const channel, product, version = "synthetic-tv-channel", "AppleTV14,1", "18.4"
	send := func(stage string, message map[string]any, checkIn bool) []byte {
		t.Helper()
		message["UDID"] = channel
		body, err := plist.Marshal(message)
		if err != nil {
			t.Fatal(err)
		}
		var response *http.Response
		if checkIn {
			response, err = transport.DoCheckIn(ctx, bytes.NewReader(body))
		} else {
			response, err = transport.DoReportResultsAndFetchNext(ctx, bytes.NewReader(body))
		}
		if err != nil {
			t.Fatalf("signed %s request failed", stage)
		}
		defer func() { _ = response.Body.Close() }()
		if response.StatusCode != http.StatusOK {
			t.Fatalf("signed %s: HTTP %d", stage, response.StatusCode)
		}
		_, raw := mountedHostResponse(t, response)
		return raw
	}
	send("Authenticate", map[string]any{"MessageType": "Authenticate", "Topic": topic, "ProductName": product, "OSVersion": version}, true)
	send("TokenUpdate", map[string]any{"MessageType": "TokenUpdate", "Topic": topic, "PushMagic": "synthetic-tv-push", "Token": []byte{1, 2, 3}}, true)
	certDigest, lineage := sha256.Sum256(certificate.Raw), sha256.Sum256([]byte(challenge))
	var enrolment uuid.UUID
	if err := pool.QueryRow(ctx, `SELECT e.id FROM mdm_enrolments e
 JOIN mdm_certificate_auth_associations a USING(device_channel_id)
 JOIN mdm_issued_profile_identities i USING(certificate_sha256)
 JOIN mdm_scep_challenges c ON c.digest=i.challenge_sha256
 JOIN mdm_profile_issuance_receipts r ON r.challenge_sha256=c.digest
 WHERE e.device_channel_id=$1 AND e.enabled AND NOT e.checked_out AND e.topic=$2 AND e.token_hex='010203'
 AND a.certificate_sha256=$3 AND c.digest=$4 AND c.consumed_at IS NOT NULL AND r.id=$5`,
		channel, topic, certDigest[:], lineage[:], issued.Receipt.IssuanceID).Scan(&enrolment); err != nil {
		t.Fatalf("TokenUpdate did not commit a channel for the issued profile's SCEP identity: %v", err)
	}
	commandUUID := func(raw []byte, want string, queries ...string) string {
		t.Helper()
		var command struct {
			CommandUUID string
			Command     struct {
				RequestType string
				Queries     []string
			}
		}
		if plist.Unmarshal(raw, &command) != nil || command.Command.RequestType != want || command.CommandUUID == "" {
			t.Fatalf("signed Connect command = %q, want %s", command.Command.RequestType, want)
		}
		for _, query := range queries {
			if !slices.Contains(command.Command.Queries, query) {
				t.Fatalf("%s did not request %s", want, query)
			}
		}
		return command.CommandUUID
	}
	info := commandUUID(send("Idle", map[string]any{"Status": "Idle"}, false), "DeviceInformation", "ProductName", "OSVersion", "IsSupervised")
	ddm := commandUUID(send("DeviceInformation reply", map[string]any{"Status": "Acknowledged", "CommandUUID": info,
		"QueryResponses": map[string]any{"ProductName": product, "OSVersion": version, "IsSupervised": false}}, false), "DeclarativeManagement")
	send("DeclarativeManagement acknowledgement", map[string]any{"Status": "Acknowledged", "CommandUUID": ddm}, false)
	target, err := validationtarget.Read(ctx, mdmdb.New(pool), enrolment)
	if err != nil || target.OS != "tvOS" || target.Platform != "tvos" || target.ModelFamily != "Apple TV" || target.OSVersion != version || target.Enrollment != "device" || target.Channel != "device" || !target.SupervisionKnown || target.Supervised || target.ADE {
		t.Fatalf("mounted device inventory produced target %+v, err %v", target, err)
	}

	declare := func(endpoint string, data []byte) []byte {
		t.Helper()
		message := map[string]any{"MessageType": "DeclarativeManagement", "Endpoint": endpoint}
		if data != nil {
			message["Data"] = data
		}
		return send(endpoint, message, true)
	}
	const capabilities = `{"StatusItems":{"management.client-capabilities":{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"configurations":["com.apple.configuration.management.status-subscriptions"]},"status-items":["device.model.family","softwareupdate.install-state","passcode.is-present"]}}},"Errors":[]}`
	if body := declare("status", []byte(capabilities)); len(body) != 0 {
		t.Fatal("status acknowledgement was not empty")
	}
	var manifest declarative.Manifest
	if err := json.Unmarshal(declare("declaration-items", nil), &manifest); err != nil || manifest.DeclarationsToken == "" || len(manifest.Declarations.Configurations) != 1 {
		t.Fatalf("tvOS manifest did not contain the status subscription: %v", err)
	}
	var tokens struct {
		SyncTokens struct{ DeclarationsToken string }
	}
	if err := json.Unmarshal(declare("tokens", nil), &tokens); err != nil || tokens.SyncTokens.DeclarationsToken != manifest.DeclarationsToken {
		t.Fatalf("tvOS synchronisation token did not identify the served manifest: %v", err)
	}
	item := manifest.Declarations.Configurations[0]
	var subscription struct {
		Type, Identifier, ServerToken string
		Payload                       struct{ StatusItems []struct{ Name string } }
	}
	if err := json.Unmarshal(declare("declaration/configuration/"+item.Identifier, nil), &subscription); err != nil ||
		subscription.Type != "com.apple.configuration.management.status-subscriptions" || subscription.Identifier != item.Identifier || item.ServerToken == "" || subscription.ServerToken != item.ServerToken {
		t.Fatalf("mounted declaration did not match the manifest's status subscription: %v", err)
	}
	var names []string
	for _, status := range subscription.Payload.StatusItems {
		names = append(names, status.Name)
	}
	slices.Sort(names)
	if !slices.Equal(names, []string{"device.model.family", "softwareupdate.install-state"}) {
		t.Fatalf("tvOS subscribed status items = %v", names)
	}
	const updateReport = `{"StatusItems":{"softwareupdate":{"install-state":"prepared"}},"Errors":[]}`
	if body := declare("status", []byte(updateReport)); len(body) != 0 {
		t.Fatal("install-state acknowledgement was not empty")
	}
	var facts statusfacts.DeviceFacts
	if err := store.WithTx(ctx, pool, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		var err error
		facts, err = statusfacts.ReadEnrolment(ctx, tx, enrolment)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(facts.Items, func(item statusfacts.Item) bool {
		return item.StatusItem == "softwareupdate.install-state" && item.State == "reported" && string(item.Value) == `"prepared"` && item.ReportID != nil && item.ObservedAt != nil
	}) {
		t.Fatal("the signed Apple TV install state did not reach current typed status")
	}
}
