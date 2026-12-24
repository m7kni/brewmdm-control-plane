//go:build brewmdm_ade_fixture

package main

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"mime"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/assetdelivery"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/machineinfo"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/validationtarget"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/mdmdb"
	"github.com/micromdm/nanomdm/test/protocol"
	"github.com/micromdm/plist"
	"github.com/smallstep/pkcs7"
)

const (
	watchMountedProduct  = "Watch7,1"
	watchMountedVersion  = "27.0"
	watchMountedSerial   = "SYNTHETIC-WATCH-SERIAL"
	watchDeclarationType = "com.apple.configuration.watch.enrollment"
	watchActivationType  = "com.apple.activation.simple"
	watchConfigurationID = "com.example.pairing"
	watchActivationID    = "com.example.pairing.active"
	watchAssetType       = "com.apple.asset.credential.certificate"
	watchAnchorID        = "com.example.pairing.anchor"
)

// Exercise the documented pair of MachineInfo requests with a synthetic
// device identity and the production verification path behind the trust seam.
func TestMountedWatchEnrolmentPairing(t *testing.T) {
	t.Setenv(machineinfo.FixtureClockVariable, "")
	machineRoot := newWatchFixtureCA(t, "Synthetic Watch MachineInfo root")
	device := machineRoot.issue(t, x509.Certificate{SerialNumber: big.NewInt(2), KeyUsage: x509.KeyUsageDigitalSignature})
	verifier, err := machineinfo.NewFixtureVerifier(machineRoot.pem())
	if err != nil {
		t.Fatal(err)
	}
	f := newMountedWatchFixture(t, verifier)
	before := f.readState(t)
	initial := device.machineInfo(t, watchMountedChannel, nil)
	defer clear(initial)
	challenge := f.post(t, initial)
	defer clear(challenge.Body.Bytes())
	var missing struct {
		Code    string `json:"code"`
		Details struct {
			SecurityToken string `json:"security-token"`
		} `json:"details"`
	}
	media, _, _ := mime.ParseMediaType(challenge.Header().Get("Content-Type"))
	if challenge.Code != http.StatusForbidden || media != "application/json" || challenge.Header().Get("Cache-Control") != "no-store" ||
		json.Unmarshal(challenge.Body.Bytes(), &missing) != nil || missing.Code != "com.apple.watch.pairing.token.missing" {
		t.Fatalf("signed Watch MachineInfo without token = HTTP %d, expected Apple pairing challenge", challenge.Code)
	}
	if id, err := uuid.Parse(missing.Details.SecurityToken); err != nil || id.Version() != 4 {
		t.Fatal("Watch challenge did not contain a random UUID security token")
	}

	tokenRequest := func(phone, watch string) map[string]any {
		return watchGetTokenRequest(phone, watch, missing.Details.SecurityToken)
	}
	f.phone.send(t, "Watch GetToken without assignment", tokenRequest(watchMountedPhone, watchMountedChannel), true, http.StatusBadRequest)
	f.assignWatchDeclaration(t)
	f.phone.send(t, "Watch GetToken with a different phone UDID", tokenRequest("synthetic-different-phone", watchMountedChannel), true, http.StatusBadRequest)
	f.phone.send(t, "Watch GetToken with a different Watch UDID", tokenRequest(watchMountedPhone, "synthetic-different-watch"), true, http.StatusBadRequest)
	raw := f.phone.send(t, "Watch GetToken", tokenRequest(watchMountedPhone, watchMountedChannel), true, http.StatusOK)
	defer clear(raw)
	var pairing struct{ TokenData []byte }
	if err := plist.Unmarshal(raw, &pairing); err != nil || len(pairing.TokenData) == 0 || string(pairing.TokenData) == missing.Details.SecurityToken {
		t.Fatal("iPhone GetToken did not return a separate pairing token in plist data")
	}
	defer clear(pairing.TokenData)
	f.phone.send(t, "Watch GetToken with a consumed security token", tokenRequest(watchMountedPhone, watchMountedChannel), true, http.StatusBadRequest)

	for _, tc := range []struct {
		name string
		body []byte
	}{
		{"wrong Watch UDID", device.machineInfo(t, "synthetic-different-watch", pairing.TokenData)},
		{"wrong MachineInfo signer", machineRoot.issue(t, x509.Certificate{SerialNumber: big.NewInt(3), KeyUsage: x509.KeyUsageDigitalSignature}).machineInfo(t, watchMountedChannel, pairing.TokenData)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			defer clear(tc.body)
			response := f.post(t, tc.body)
			if response.Code != http.StatusBadRequest || response.Body.Len() != 0 {
				t.Fatalf("Watch pairing for %s = HTTP %d, want bare 400", tc.name, response.Code)
			}
		})
	}
	if after := f.readState(t); after != before {
		t.Fatalf("pairing refusals created a Watch profile or channel: %+v to %+v", before, after)
	}

	final := device.machineInfo(t, watchMountedChannel, pairing.TokenData)
	defer clear(final)
	issued := f.post(t, final)
	defer clear(issued.Body.Bytes())
	media, _, _ = mime.ParseMediaType(issued.Header().Get("Content-Type"))
	if issued.Code != http.StatusOK || media != "application/x-apple-aspen-config" || issued.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("redeeming Watch pairing = HTTP %d, want a signed mobileconfig", issued.Code)
	}
	afterIssue := f.readState(t)
	if afterIssue.challenges != before.challenges+1 || afterIssue.channels != before.channels {
		t.Fatalf("issuing Watch profile = %+v, want one new SCEP reservation and no enrolment channel", afterIssue)
	}
	if replay := f.post(t, final); replay.Code != http.StatusBadRequest || replay.Body.Len() != 0 {
		t.Fatalf("Watch pairing replay = HTTP %d, want bare 400", replay.Code)
	}
	if afterReplay := f.readState(t); afterReplay != afterIssue {
		t.Fatal("Watch pairing replay changed issuance or channel state")
	}
	f.enrolWatch(t, issued.Body.Bytes())
}

// The phone obtains the Watch configuration and its anchor reference through
// signed DDM. Follow the authenticated asset URL and verify the enrolment host
// chain against the bytes served there.
func (f mountedWatchFixture) assignWatchDeclaration(t *testing.T) {
	t.Helper()
	ctx := t.Context()
	tlsRoot := newWatchFixtureCA(t, "Synthetic Watch enrolment TLS root")
	origin, err := url.Parse(firstOwnerOrigin)
	if err != nil {
		t.Fatal(err)
	}
	tlsLeaf := tlsRoot.issue(t, x509.Certificate{SerialNumber: big.NewInt(2), DNSNames: []string{origin.Hostname()}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	wrapping := sha256.Sum256([]byte("synthetic mounted Watch anchor custody"))
	keys, err := brewcrypto.NewStaticKeyCustody(brewcrypto.WrappingKey{Version: 1, Material: wrapping[:]})
	if err != nil {
		t.Fatal(err)
	}
	cipher, err := assetdelivery.LoadHostedAssetCipher(ctx, f.h.AssetPool(), keys)
	if err != nil {
		t.Fatal(err)
	}
	engine := declarative.NewPostgresEngine(f.pool, true, f.assetOrigin).WithStatusSubscriptionsEnabled(true).WithHostedAssetCipher(cipher)
	if err := engine.Enable(ctx, f.phoneEnrolment, "synthetic-watch-fixture"); err != nil {
		t.Fatal(err)
	}
	report := fmt.Sprintf(`{"StatusItems":{"device.model.family":"iPhone","management.client-capabilities":{"supported-payloads":{"declarations":{"activations":[%q],"assets":[%q],"configurations":[%q,"com.apple.configuration.management.status-subscriptions"]},"status-items":["device.model.family"]}}},"Errors":[]}`, watchActivationType, watchAssetType, watchDeclarationType)
	f.phone.ddm(t, "status", []byte(report))
	endpoint := firstOwnerOrigin + watchMountedPath
	for _, request := range []declarative.SaveRequest{
		{DeclarationClass: "asset", DeclarationType: watchAssetType, Identifier: watchAnchorID, Payload: []byte(`{"Authentication":{"Type":"MDM"}}`), Asset: &declarative.AssetInput{ContentType: "application/pem", Content: tlsRoot.pem()}},
		{DeclarationClass: "configuration", DeclarationType: watchDeclarationType, Identifier: watchConfigurationID,
			Payload: []byte(fmt.Sprintf(`{"EnrollmentProfileURL":%q,"AnchorCertificateAssetReferences":[%q]}`, endpoint, watchAnchorID))},
		{DeclarationClass: "activation", DeclarationType: watchActivationType, Identifier: watchActivationID,
			Payload: []byte(fmt.Sprintf(`{"StandardConfigurations":[%q]}`, watchConfigurationID))},
	} {
		request.EnrolmentIDs = []uuid.UUID{f.phoneEnrolment}
		if _, err := engine.Save(ctx, request); err != nil {
			t.Fatalf("save %s: %v", request.DeclarationType, err)
		}
	}
	var manifest declarative.Manifest
	if err := json.Unmarshal(f.phone.ddm(t, "declaration-items", nil), &manifest); err != nil ||
		!slices.ContainsFunc(manifest.Declarations.Activations, func(item declarative.Item) bool { return item.Identifier == watchActivationID }) ||
		!slices.ContainsFunc(manifest.Declarations.Configurations, func(item declarative.Item) bool { return item.Identifier == watchConfigurationID }) ||
		!slices.ContainsFunc(manifest.Declarations.Assets, func(item declarative.Item) bool { return item.Identifier == watchAnchorID }) {
		t.Fatal("iPhone manifest omitted the Watch activation, enrolment configuration or anchor")
	}
	var config struct {
		Payload struct {
			EnrollmentProfileURL             string
			AnchorCertificateAssetReferences []string
		}
	}
	if err := json.Unmarshal(f.phone.ddm(t, "declaration/configuration/"+watchConfigurationID, nil), &config); err != nil ||
		config.Payload.EnrollmentProfileURL != endpoint || !slices.Equal(config.Payload.AnchorCertificateAssetReferences, []string{watchAnchorID}) {
		t.Fatal("Watch declaration did not describe the mounted enrolment route and its anchor")
	}
	var asset struct {
		Payload struct {
			Reference struct{ DataURL, ContentType string }
		}
	}
	const certificateMedia = "application/pem"
	if err := json.Unmarshal(f.phone.ddm(t, "declaration/asset/"+watchAnchorID, nil), &asset); err != nil ||
		asset.Payload.Reference.DataURL == "" || asset.Payload.Reference.ContentType != certificateMedia {
		t.Fatal("iPhone received no hosted certificate asset")
	}
	repository := assetdelivery.NewPostgresRepository(f.h.AssetPool()).WithHostedAssetCipher(cipher)
	request := httptest.NewRequestWithContext(ctx, http.MethodGet, asset.Payload.Reference.DataURL, nil)
	request.Header.Set("X-Forwarded-Tls-Client-Cert", base64.StdEncoding.EncodeToString(f.phone.cert.Raw))
	response := httptest.NewRecorder()
	assetdelivery.NewHandler(repository).ServeHTTP(response, request)
	roots := x509.NewCertPool()
	if response.Code != http.StatusOK || response.Header().Get("Content-Type") != certificateMedia ||
		!roots.AppendCertsFromPEM(response.Body.Bytes()) {
		t.Fatalf("certificate asset returned HTTP %d without the enrolment host anchor", response.Code)
	}
	if _, err := tlsLeaf.certificate.Verify(x509.VerifyOptions{DNSName: origin.Hostname(), Roots: roots}); err != nil {
		t.Fatalf("Watch enrolment host did not chain to delivered anchor: %v", err)
	}
}

func (c mountedWatchChannel) ddm(t *testing.T, endpoint string, data []byte) []byte {
	t.Helper()
	fields := map[string]any{"MessageType": "DeclarativeManagement", "Endpoint": endpoint}
	if data != nil {
		fields["Data"] = data
	}
	return c.send(t, "DDM "+endpoint, fields, true, http.StatusOK)
}

func (f mountedWatchFixture) enrolWatch(t *testing.T, signed []byte) {
	t.Helper()
	cms, err := pkcs7.Parse(signed)
	if err != nil || !enrol.VerifyProfile(enrol.Profile{Signed: signed, Payload: cms.Content}, f.chain, time.Now()) {
		t.Fatal("Watch profile failed signature verification")
	}
	defer clear(cms.Content)
	challenge, identity := hostRenewalFixtureProfileIdentity(t, cms.Content)
	var profile struct {
		PayloadContent []struct {
			PayloadType, ServerURL, CheckInURL, Topic, IdentityCertificateUUID, EnrollmentMode string
			ServerCapabilities                                                                 []string
			SignMessage                                                                        bool
			PayloadContent                                                                     struct{ URL string }
		}
	}
	if err := plist.Unmarshal(cms.Content, &profile); err != nil {
		t.Fatal("could not decode the signed Watch profile")
	}
	var connect, checkin, scep, topic string
	for _, payload := range profile.PayloadContent {
		switch payload.PayloadType {
		case "com.apple.security.scep":
			scep = payload.PayloadContent.URL
		case "com.apple.mdm":
			if !payload.SignMessage || payload.IdentityCertificateUUID != identity ||
				payload.EnrollmentMode != "" || len(payload.ServerCapabilities) != 0 {
				t.Fatal("Watch profile did not describe signed device-only management")
			}
			connect, checkin, topic = payload.ServerURL, payload.CheckInURL, payload.Topic
		}
	}
	if connect != firstOwnerOrigin+"/mdm/v1/connect" || checkin != firstOwnerOrigin+"/mdm/v1/checkin" ||
		scep != firstOwnerOrigin+"/mdm/v1/scep" || topic == "" {
		t.Fatal("Watch profile did not name the mounted MDM service and push topic")
	}
	cert, key := redeemMountedHostChallenge(t, f.client, scep, f.chain, challenge, identity)
	if cert.Equal(f.phone.cert) {
		t.Fatal("Watch inherited its phone's identity")
	}
	transport := protocol.NewTransport(protocol.WithClient(f.client), protocol.WithSignMessage(), protocol.WithMDMURLs(connect, checkin),
		protocol.WithIdentityProvider(func(context.Context) (*x509.Certificate, crypto.PrivateKey, error) { return cert, key, nil }))
	watch := mountedWatchChannel{id: watchMountedChannel, transport: transport, cert: cert}
	authenticate := func(product string) map[string]any {
		return map[string]any{"MessageType": "Authenticate", "Topic": topic, "SerialNumber": watchMountedSerial,
			"ProductName": product, "OSVersion": watchMountedVersion}
	}
	before := f.readState(t)
	wrongChannel := watch
	wrongChannel.id = "synthetic-different-watch"
	wrongChannel.send(t, "Watch Authenticate for a different UDID", authenticate(watchMountedProduct), true, http.StatusBadRequest)
	watch.send(t, "Watch Authenticate for a different product family", authenticate("iPhone16,2"), true, http.StatusBadRequest)
	if after := f.readState(t); after != before {
		t.Fatal("misdirected Watch Authenticate changed issuance or channel state")
	}
	watch.send(t, "Watch Authenticate", authenticate(watchMountedProduct), true, http.StatusOK)
	watch.send(t, "Watch TokenUpdate", map[string]any{"MessageType": "TokenUpdate", "Topic": topic, "Token": []byte{4, 5, 6}, "PushMagic": "synthetic-watch-push"}, true, http.StatusOK)
	f.observeWatch(t, watch)
}

func (f mountedWatchFixture) observeWatch(t *testing.T, watch mountedWatchChannel) {
	t.Helper()
	ctx := t.Context()
	var command struct {
		CommandUUID string
		Command     struct{ RequestType string }
	}
	if err := plist.Unmarshal(watch.send(t, "Watch Idle", map[string]any{"Status": "Idle"}, false, http.StatusOK), &command); err != nil ||
		command.CommandUUID == "" || command.Command.RequestType != "DeviceInformation" {
		t.Fatal("Watch did not receive its own inventory command")
	}
	watch.send(t, "Watch DeviceInformation", map[string]any{"Status": "Acknowledged", "CommandUUID": command.CommandUUID,
		"QueryResponses": map[string]any{"ProductName": watchMountedProduct, "OSVersion": watchMountedVersion, "IsSupervised": true}}, false, http.StatusOK)

	var enrolment uuid.UUID
	digest := sha256.Sum256(watch.cert.Raw)
	if err := f.pool.QueryRow(ctx, `SELECT e.id FROM mdm_enrolments e
 JOIN mdm_certificate_auth_associations a USING(device_channel_id)
 JOIN mdm_issued_profile_identities i USING(certificate_sha256)
 WHERE e.device_channel_id=$1 AND e.enabled AND NOT e.checked_out AND a.certificate_sha256=$2`,
		watchMountedChannel, digest[:]).Scan(&enrolment); err != nil || enrolment == f.phoneEnrolment {
		t.Fatalf("Watch was not enrolled as a separate device channel with its issued identity: %v", err)
	}
	target, err := validationtarget.Read(ctx, mdmdb.New(f.pool), enrolment)
	if err != nil || target.OS != "watchOS" || target.Platform != "watchos" || target.ModelFamily != "Apple Watch" ||
		target.OSVersion != watchMountedVersion || target.Enrollment != "supervised" || target.Channel != "device" ||
		target.Scope != "system" || !target.SupervisionKnown || !target.Supervised {
		t.Fatalf("Watch inventory target = %+v, %v", target, err)
	}

	engine := declarative.NewPostgresEngine(f.pool, true, f.assetOrigin).WithStatusSubscriptionsEnabled(true)
	if err := engine.Enable(ctx, enrolment, "synthetic-watch-fixture"); err != nil {
		t.Fatal(err)
	}
	const passcode = "com.apple.configuration.passcode.settings"
	report := []byte(fmt.Sprintf(`{"StatusItems":{"device.model.family":"Apple Watch","management.client-capabilities":{"supported-payloads":{"declarations":{"activations":[%q],"assets":[],"configurations":[%q,%q,"com.apple.configuration.management.status-subscriptions"]},"status-items":["device.model.family"]}}},"Errors":[]}`, watchActivationType, passcode, watchDeclarationType))
	watch.ddm(t, "status", report)
	forged := f.phone
	forged.id = watchMountedChannel
	forged.send(t, "iPhone reporting as Watch", map[string]any{"MessageType": "DeclarativeManagement", "Endpoint": "status",
		"Data": []byte(`{"StatusItems":{"device.model.family":"iPhone"},"Errors":[]}`)}, true, http.StatusBadRequest)
	if err := store.WithTx(ctx, f.pool, pgx.TxOptions{AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		facts, err := statusfacts.ReadEnrolment(ctx, tx, enrolment)
		if err != nil {
			return err
		}
		if !slices.ContainsFunc(facts.Items, func(item statusfacts.Item) bool {
			return item.StatusItem == "device.model.family" && item.State == "reported" && string(item.Value) == `"Apple Watch"` && item.ReportID != nil
		}) {
			return fmt.Errorf("Watch status was not attributed to its device channel and current generation")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	const passcodeID = "com.example.watch-passcode"
	if _, err := engine.Save(ctx, declarative.SaveRequest{DeclarationClass: "configuration", DeclarationType: passcode, Identifier: passcodeID,
		Payload: []byte(`{"RequirePasscode":true}`), EnrolmentIDs: []uuid.UUID{enrolment}}); err != nil {
		t.Fatal(err)
	}
	var applied struct {
		Payload struct{ RequirePasscode bool }
	}
	if err := json.Unmarshal(watch.ddm(t, "declaration/configuration/"+passcodeID, nil), &applied); err != nil || !applied.Payload.RequirePasscode {
		t.Fatal("Watch did not receive its supported passcode configuration")
	}
	if _, err := engine.Save(ctx, declarative.SaveRequest{DeclarationClass: "configuration", DeclarationType: watchDeclarationType,
		Identifier: "com.example.invalid-watch-pairing", Payload: []byte(fmt.Sprintf(`{"EnrollmentProfileURL":%q}`, firstOwnerOrigin+watchMountedPath)), EnrolmentIDs: []uuid.UUID{enrolment}}); err == nil {
		t.Fatal("Watch accepted an iPhone-only pairing declaration")
	}
}

type watchFixtureCertificate struct {
	certificate *x509.Certificate
	key         *rsa.PrivateKey
}

func newWatchFixtureCA(t *testing.T, name string) watchFixtureCertificate {
	t.Helper()
	now := time.Now()
	return watchFixtureCertificate{}.issue(t, x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	})
}

func (issuer watchFixtureCertificate) issue(t *testing.T, template x509.Certificate) watchFixtureCertificate {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	parent, signer := issuer.certificate, issuer.key
	if parent == nil {
		parent, signer = &template, key
	} else {
		template.NotBefore, template.NotAfter = parent.NotBefore, parent.NotAfter
	}
	der, err := x509.CreateCertificate(rand.Reader, &template, parent, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return watchFixtureCertificate{certificate: cert, key: key}
}

func (c watchFixtureCertificate) pem() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.certificate.Raw})
}

func (c watchFixtureCertificate) machineInfo(t *testing.T, udid string, token []byte) []byte {
	t.Helper()
	fields := map[string]any{"UDID": udid, "SERIAL": watchMountedSerial, "PRODUCT": watchMountedProduct, "VERSION": "24R100"}
	if token != nil {
		fields["PAIRING_TOKEN"] = token
	}
	payload, err := plist.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(payload)
	data, err := pkcs7.NewSignedData(payload)
	if err != nil {
		t.Fatal(err)
	}
	data.SetDigestAlgorithm(pkcs7.OIDDigestAlgorithmSHA256)
	if err := data.AddSigner(c.certificate, c.key, pkcs7.SignerInfoConfig{}); err != nil {
		t.Fatal(err)
	}
	raw, err := data.Finish()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
