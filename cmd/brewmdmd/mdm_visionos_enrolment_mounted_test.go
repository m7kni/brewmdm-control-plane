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
	"github.com/m7kni/brewmdm-control-plane/internal/config"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrolmentlife"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/inventory"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
	"github.com/micromdm/nanomdm/test/protocol"
	"github.com/micromdm/plist"
	"github.com/smallstep/pkcs7"
)

// The signed check-in suite exercises Vision device and User Enrollment with
// pre-issued identities. Start this scenario at the mounted profile issuer
// with a new device profile, then use its SCEP identity on CheckIn and Connect.
func TestMountedVisionOSProfileStartsDistinctDeviceInventory(t *testing.T) {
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

	request := httptest.NewRequestWithContext(ctx, http.MethodPost, firstOwnerOrigin+"/api/v1/mdm/enrolment-profiles", strings.NewReader(`{"platform":"visionOS"}`))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Origin", firstOwnerOrigin)
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	request.Header.Set("Idempotency-Key", "synthetic-vision-enrolment-profile")
	request.Header.Set("X-CSRF-Token", owner.csrf.Value)
	request.AddCookie(owner.session)
	request.AddCookie(owner.csrf)
	response := console.record(request)
	defer clear(response.Body.Bytes())
	var issued enrolmentlife.IssueResult
	if response.Code != http.StatusCreated || json.Unmarshal(response.Body.Bytes(), &issued) != nil || !issued.Valid() ||
		issued.Delivery != "issued" || issued.Platform != enrol.PlatformVisionOS {
		t.Fatalf("mounted Vision profile issuance: HTTP %d", response.Code)
	}
	defer clear(issued.Profile)
	authority := routes.SCEP.(*mdmSCEPHandler).authority
	chain := []*x509.Certificate{authority.Certificate, authority.Root}
	cms, err := pkcs7.Parse(issued.Profile)
	if err != nil || !enrol.VerifyProfile(enrol.Profile{Signed: issued.Profile, Payload: cms.Content}, chain, issued.Receipt.IssuedAt) {
		t.Fatal("mounted Vision profile did not verify against the fixture authority")
	}
	defer clear(cms.Content)
	challenge, identity := hostRenewalFixtureProfileIdentity(t, cms.Content)
	var profile struct {
		PayloadContent []struct {
			PayloadType, IdentityCertificateUUID, ServerURL, CheckInURL, Topic, EnrollmentMode string
			SignMessage                                                                        bool
			ServerCapabilities                                                                 []string
			PayloadContent                                                                     struct{ URL string }
		}
	}
	if err := plist.Unmarshal(cms.Content, &profile); err != nil {
		t.Fatal("could not decode the issued Vision profile")
	}
	var scepURL, connectURL, checkinURL, topic string
	for _, payload := range profile.PayloadContent {
		switch payload.PayloadType {
		case "com.apple.security.scep":
			scepURL = payload.PayloadContent.URL
		case "com.apple.mdm":
			if !payload.SignMessage || payload.IdentityCertificateUUID != identity ||
				payload.EnrollmentMode != "" || len(payload.ServerCapabilities) != 0 {
				t.Fatal("Vision device profile did not describe signed device-only management")
			}
			connectURL, checkinURL, topic = payload.ServerURL, payload.CheckInURL, payload.Topic
		}
	}
	if scepURL == "" || checkinURL == "" || connectURL == "" || topic == "" {
		t.Fatal("Vision profile omitted a management endpoint or the topic")
	}
	client := &http.Client{Transport: lifecycleTransportFixture(func(r *http.Request) (*http.Response, error) {
		if r.URL.Scheme+"://"+r.URL.Host != firstOwnerOrigin {
			return nil, errors.New("unexpected Vision fixture origin")
		}
		return console.record(r).Result(), nil
	})}
	cert, key := redeemMountedHostChallenge(t, client, scepURL, chain, challenge, identity)
	transport := protocol.NewTransport(protocol.WithClient(client), protocol.WithSignMessage(), protocol.WithMDMURLs(connectURL, checkinURL),
		protocol.WithIdentityProvider(func(context.Context) (*x509.Certificate, crypto.PrivateKey, error) { return cert, key, nil }))
	const channel, product, version = "synthetic-vision-channel", "RealityDevice14,1", "27.0"
	// Use the endpoints and certificate that the issued profile advertised.
	send := func(stage string, message map[string]any, checkin bool) []byte {
		t.Helper()
		message["UDID"] = channel
		body, err := plist.Marshal(message)
		if err != nil {
			t.Fatal(err)
		}
		var reply *http.Response
		if checkin {
			reply, err = transport.DoCheckIn(ctx, bytes.NewReader(body))
		} else {
			reply, err = transport.DoReportResultsAndFetchNext(ctx, bytes.NewReader(body))
		}
		if err != nil {
			t.Fatalf("signed %s request failed", stage)
		}
		defer func() { _ = reply.Body.Close() }()
		status, data := mountedHostResponse(t, reply)
		if status != http.StatusOK {
			t.Fatalf("signed %s: HTTP %d", stage, status)
		}
		return data
	}
	send("Authenticate", map[string]any{"MessageType": "Authenticate", "Topic": topic, "ProductName": product, "OSVersion": version}, true)
	send("TokenUpdate", map[string]any{"MessageType": "TokenUpdate", "Topic": topic, "PushMagic": "synthetic-vision-push", "Token": []byte{1, 2, 3}}, true)

	var information struct {
		CommandUUID string
		Command     struct {
			RequestType string
			Queries     []string
		}
	}
	if err := plist.Unmarshal(send("Idle", map[string]any{"Status": "Idle"}, false), &information); err != nil ||
		information.Command.RequestType != "DeviceInformation" || information.CommandUUID == "" {
		t.Fatalf("first Vision Connect response = %q, want DeviceInformation", information.Command.RequestType)
	}
	queries := information.Command.Queries
	for _, want := range []string{"ProductName", "OSVersion", "IsSupervised", "DeviceCapacity", "AvailableDeviceCapacity"} {
		if !slices.Contains(queries, want) {
			t.Errorf("Vision inventory omitted %s", want)
		}
	}
	for _, unsupported := range []string{"IsAppleSilicon", "IMEI", "ServiceSubscriptions", "IsMDMLostModeEnabled"} {
		if slices.Contains(queries, unsupported) {
			t.Errorf("Vision inventory requested %s", unsupported)
		}
	}

	raw := send("DeviceInformation reply", map[string]any{
		"Status": "Acknowledged", "CommandUUID": information.CommandUUID,
		"QueryResponses": map[string]any{"ProductName": product, "OSVersion": version, "IsSupervised": false, "DeviceCapacity": 128.0, "AvailableDeviceCapacity": 31.5},
	}, false)
	var declaration struct {
		CommandUUID string
		Command     struct{ RequestType string }
	}
	if err := plist.Unmarshal(raw, &declaration); err != nil || declaration.Command.RequestType != "DeclarativeManagement" || declaration.CommandUUID == "" {
		t.Fatalf("Vision Connect after inventory = %q, want DeclarativeManagement", declaration.Command.RequestType)
	}
	send("DeclarativeManagement acknowledgement", map[string]any{"Status": "Acknowledged", "CommandUUID": declaration.CommandUUID}, false)

	certificateDigest := sha256.Sum256(cert.Raw)
	var enrolment uuid.UUID
	if err := pool.QueryRow(ctx, `SELECT e.id FROM mdm_enrolments e
 JOIN mdm_certificate_auth_associations a USING(device_channel_id)
 JOIN mdm_issued_profile_identities i USING(certificate_sha256)
 JOIN mdm_profile_issuance_receipts r ON r.challenge_sha256=i.challenge_sha256
 WHERE e.device_channel_id=$1 AND e.enabled AND NOT e.checked_out AND a.certificate_sha256=$2 AND r.id=$3`,
		channel, certificateDigest[:], issued.Receipt.IssuanceID).Scan(&enrolment); err != nil {
		t.Fatalf("Vision channel did not retain the issued profile's SCEP lineage: %v", err)
	}
	target, err := validationtarget.Read(ctx, mdmdb.New(pool), enrolment)
	if err != nil || target.OS != "visionOS" || target.Platform != "visionos" || target.ModelFamily != "Apple Vision" ||
		target.OSVersion != version || target.Enrollment != "device" || target.Channel != "device" ||
		target.Scope != "system" || !target.SupervisionKnown || target.Supervised {
		t.Fatalf("Vision validation target = %+v, err %v", target, err)
	}
	for path, want := range map[string]float64{inventory.DeviceCapacityPath: 128.0, inventory.AvailableCapacityPath: 31.5} {
		var value float64
		if err := pool.QueryRow(ctx, `SELECT (value #>> '{}')::double precision FROM mdm_inventory_facts
 WHERE enrolment_id=$1 AND path=$2 AND request_type='DeviceInformation'`, enrolment, path).Scan(&value); err != nil || value != want {
			t.Errorf("Vision inventory %s = %v, err %v, want %v", path, value, err, want)
		}
	}
}
