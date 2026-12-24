package main

import (
	"bytes"
	"context"
	"crypto"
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
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adebridge"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrolmentlife"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/machineinfo"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/micromdm/nanomdm/test/protocol"
	"github.com/micromdm/plist"
	"github.com/smallstep/pkcs7"
)

const (
	watchMountedPhone   = "synthetic-pairing-phone"
	watchMountedChannel = "synthetic-pairing-watch"
	watchMountedPath    = "/mdm/v1/watch/enrol"
)

type mountedWatchChannel struct {
	id        string
	transport *protocol.Transport
	cert      *x509.Certificate
}

func (c mountedWatchChannel) send(t *testing.T, stage string, fields map[string]any, checkIn bool, wantStatus int) []byte {
	t.Helper()
	fields["UDID"] = c.id
	body, err := plist.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(body)
	var response *http.Response
	if checkIn {
		response, err = c.transport.DoCheckIn(t.Context(), bytes.NewReader(body))
	} else {
		response, err = c.transport.DoReportResultsAndFetchNext(t.Context(), bytes.NewReader(body))
	}
	if err != nil {
		t.Fatalf("signed %s request failed", stage)
	}
	defer func() { _ = response.Body.Close() }()
	status, raw := mountedHostResponse(t, response)
	if status != wantStatus {
		t.Fatalf("signed %s = HTTP %d, want %d", stage, status, wantStatus)
	}
	return raw
}

type mountedWatchFixture struct {
	h              *testdb.Harness
	pool           *pgxpool.Pool
	console        *firstOwnerConsole
	client         *http.Client
	issue          func(string, string) *httptest.ResponseRecorder
	phone          mountedWatchChannel
	phoneEnrolment uuid.UUID
	chain          []*x509.Certificate
	assetOrigin    string
}

func newMountedWatchFixture(t *testing.T, verifier *machineinfo.Verifier) mountedWatchFixture {
	t.Helper()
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
	if verifier != nil {
		prep.verifier = verifier
		prep.core, err = adebridge.NewBridgeCore(prep.credentials, verifier)
		if err != nil {
			t.Fatal(err)
		}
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
	issue := func(body string, key string) *httptest.ResponseRecorder {
		request := httptest.NewRequestWithContext(ctx, http.MethodPost, firstOwnerOrigin+"/api/v1/mdm/enrolment-profiles", strings.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		request.Header.Set("Origin", firstOwnerOrigin)
		request.Header.Set("Sec-Fetch-Site", "same-origin")
		request.Header.Set("Sec-Fetch-Mode", "cors")
		request.Header.Set("Idempotency-Key", key)
		request.Header.Set("X-CSRF-Token", owner.csrf.Value)
		request.AddCookie(owner.session)
		request.AddCookie(owner.csrf)
		return console.record(request)
	}
	response := issue(`{"platform":"iOS"}`, "synthetic-pairing-phone-profile")
	defer clear(response.Body.Bytes())
	var issued enrolmentlife.IssueResult
	if response.Code != http.StatusCreated || json.Unmarshal(response.Body.Bytes(), &issued) != nil || !issued.Valid() || issued.Platform != enrol.PlatformIOS {
		t.Fatalf("mounted iPhone profile issuance = HTTP %d", response.Code)
	}
	defer clear(issued.Profile)
	authority := routes.SCEP.(*mdmSCEPHandler).authority
	chain := []*x509.Certificate{authority.Certificate, authority.Root}
	cms, err := pkcs7.Parse(issued.Profile)
	if err != nil || !enrol.VerifyProfile(enrol.Profile{Signed: issued.Profile, Payload: cms.Content}, chain, issued.Receipt.IssuedAt) {
		t.Fatal("iPhone profile did not verify against the fixture authority")
	}
	defer clear(cms.Content)
	challenge, identityUUID := hostRenewalFixtureProfileIdentity(t, cms.Content)
	var profile struct {
		PayloadContent []struct {
			PayloadType, ServerURL, CheckInURL, Topic, IdentityCertificateUUID string
			ServerCapabilities                                                 []string
			SignMessage                                                        bool
			PayloadContent                                                     struct{ URL string }
		}
	}
	if err := plist.Unmarshal(cms.Content, &profile); err != nil {
		t.Fatal("could not decode the issued iPhone profile")
	}
	var connectURL, checkinURL, scepURL, topic string
	for _, payload := range profile.PayloadContent {
		switch payload.PayloadType {
		case "com.apple.security.scep":
			scepURL = payload.PayloadContent.URL
		case "com.apple.mdm":
			if !payload.SignMessage || payload.IdentityCertificateUUID != identityUUID || !slices.Contains(payload.ServerCapabilities, "com.apple.mdm.token") {
				t.Fatal("iPhone profile must require signed check-in and advertise the GetToken capability")
			}
			connectURL, checkinURL, topic = payload.ServerURL, payload.CheckInURL, payload.Topic
		}
	}
	if connectURL != firstOwnerOrigin+"/mdm/v1/connect" || checkinURL != firstOwnerOrigin+"/mdm/v1/checkin" || scepURL != firstOwnerOrigin+"/mdm/v1/scep" || topic == "" {
		t.Fatal("iPhone profile did not name the mounted service")
	}
	client := &http.Client{Transport: lifecycleTransportFixture(func(r *http.Request) (*http.Response, error) {
		if r.URL.Scheme+"://"+r.URL.Host != firstOwnerOrigin {
			return nil, errors.New("unexpected Watch pairing fixture origin")
		}
		return console.record(r).Result(), nil
	})}
	certificate, key := redeemMountedHostChallenge(t, client, scepURL, chain, challenge, identityUUID)
	transport := protocol.NewTransport(protocol.WithClient(client), protocol.WithSignMessage(), protocol.WithMDMURLs(connectURL, checkinURL),
		protocol.WithIdentityProvider(func(context.Context) (*x509.Certificate, crypto.PrivateKey, error) { return certificate, key, nil }))
	channel := mountedWatchChannel{id: watchMountedPhone, transport: transport, cert: certificate}
	send := func(stage string, fields map[string]any, checkIn bool, wantStatus int) []byte {
		t.Helper()
		return channel.send(t, stage, fields, checkIn, wantStatus)
	}
	const model, version = "iPhone16,2", "17.0"
	send("Authenticate", map[string]any{"MessageType": "Authenticate", "Topic": topic, "ProductName": model, "OSVersion": version}, true, http.StatusOK)
	send("TokenUpdate", map[string]any{"MessageType": "TokenUpdate", "Topic": topic, "Token": []byte{1, 2, 3}, "PushMagic": "synthetic-pairing-phone-push"}, true, http.StatusOK)
	var command struct {
		CommandUUID string
		Command     struct{ RequestType string }
	}
	idle := send("Idle", map[string]any{"Status": "Idle"}, false, http.StatusOK)
	if err := plist.Unmarshal(idle, &command); err != nil || command.CommandUUID == "" || command.Command.RequestType != "DeviceInformation" {
		t.Fatal("mounted iPhone did not receive its DeviceInformation command")
	}
	send("DeviceInformation reply", map[string]any{"Status": "Acknowledged", "CommandUUID": command.CommandUUID,
		"QueryResponses": map[string]any{"ProductName": model, "OSVersion": version, "IsSupervised": true}}, false, http.StatusOK)
	var phone uuid.UUID
	if err := pool.QueryRow(ctx, `SELECT id FROM mdm_enrolments WHERE device_channel_id=$1 AND enabled AND NOT checked_out`, watchMountedPhone).Scan(&phone); err != nil {
		t.Fatalf("signed iPhone did not have an active channel: %v", err)
	}
	target, err := validationtarget.Read(ctx, mdmdb.New(pool), phone)
	if err != nil || target.ModelFamily != "iPhone" || target.Channel != "device" || target.Scope != "system" || !target.SupervisionKnown || !target.Supervised {
		t.Fatalf("pairing iPhone fixture did not report as a supervised iPhone: %+v, %v", target, err)
	}

	return mountedWatchFixture{h: h, pool: pool, console: console, client: client, issue: issue, phone: channel, phoneEnrolment: phone, chain: chain, assetOrigin: process.MDM.AssetOrigin}
}

type mountedWatchEnrolmentState struct {
	receipts, challenges, channels int64
}

func (f mountedWatchFixture) readState(t *testing.T) mountedWatchEnrolmentState {
	t.Helper()
	var state mountedWatchEnrolmentState
	err := f.pool.QueryRow(t.Context(), `SELECT (SELECT count(*) FROM mdm_profile_issuance_receipts),
 (SELECT count(*) FROM mdm_scep_challenges), (SELECT count(*) FROM mdm_enrolments)`).Scan(&state.receipts, &state.challenges, &state.channels)
	if err != nil {
		t.Fatal(err)
	}
	return state
}

func (f mountedWatchFixture) post(t *testing.T, body []byte) *httptest.ResponseRecorder {
	t.Helper()
	request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, firstOwnerOrigin+watchMountedPath, bytes.NewReader(body))
	request.Header.Set("Content-Type", "application/pkcs7-signature")
	return f.console.record(request)
}

func watchGetTokenRequest(phone, watch, challenge string) map[string]any {
	return map[string]any{
		"MessageType":      "GetToken",
		"TokenServiceType": "com.apple.watch.pairing",
		"TokenParameters":  map[string]any{"PhoneUDID": phone, "WatchUDID": watch, "SecurityToken": challenge},
	}
}

func TestMountedWatchEnrolmentPairingUnavailable(t *testing.T) {
	f := newMountedWatchFixture(t, nil)
	before := f.readState(t)
	refused := f.issue(`{"platform":"watchOS"}`, "synthetic-standalone-watch-profile")
	defer clear(refused.Body.Bytes())
	if refused.Code != http.StatusBadRequest {
		t.Fatalf("standalone Watch profile request = HTTP %d, want 400", refused.Code)
	}
	reply := f.phone.send(t, "Watch pairing GetToken without a declaration", watchGetTokenRequest(watchMountedPhone, watchMountedChannel, uuid.NewString()), true, http.StatusBadRequest)
	defer clear(reply)
	if len(reply) != 0 {
		t.Fatal("Watch pairing refusal returned a body")
	}
	unsigned := f.post(t, []byte(`<plist version="1.0"><dict><key>PRODUCT</key><string>Watch7,1</string></dict></plist>`))
	if unsigned.Code != http.StatusBadRequest || unsigned.Body.Len() != 0 {
		t.Fatalf("unsigned Watch MachineInfo = HTTP %d, want bare 400", unsigned.Code)
	}
	if after := f.readState(t); after != before {
		t.Fatalf("refused Watch enrolment changed receipt, challenge or channel counts: %+v to %+v", before, after)
	}
}
