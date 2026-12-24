//go:build brewmdm_ade_fixture

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"math/big"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/adebridge"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/enrol"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/machineinfo"
	"github.com/m7kni/brewmdm-control-plane/tools/adefixture"
	"github.com/micromdm/plist"
	"github.com/smallstep/pkcs7"
)

// The synthetic trust root is the only substitute at the device boundary.
// Both ADE epochs use the mounted issuer, SCEP and signed check-in; the
// production operator route and signed queue create and deliver the handoff.
func TestADEIssuerFixtureConfirmedReturnCycle(t *testing.T) {
	t.Setenv(machineinfo.FixtureClockVariable, "")
	const unrelatedSerial, unrelatedChannel = "SYNTHETIC-OTHER-SERIAL", "fixture-unrelated-return"
	f := newRuntimeADEFixtureForProfile(t, "ios", operatorReturnProfile(), time.Hour, nil, unrelatedSerial)
	root := newWatchFixtureCA(t, "Synthetic ADE return MachineInfo root")
	device := root.issue(t, x509.Certificate{SerialNumber: big.NewInt(2), KeyUsage: x509.KeyUsageDigitalSignature})
	unrelatedDevice := root.issue(t, x509.Certificate{SerialNumber: big.NewInt(3), KeyUsage: x509.KeyUsageDigitalSignature})
	var err error
	f.prep.verifier, err = machineinfo.NewFixtureVerifier(root.pem())
	if err != nil {
		t.Fatal(err)
	}
	f.prep.core, err = adebridge.NewBridgeCore(f.prep.credentials, f.prep.verifier)
	if err != nil {
		t.Fatal(err)
	}
	op := mountADEReturnOperator(t, f)
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()

	predecessor, _ := issueADEReturnDevice(t, f, device, operatorReturnDevice, operatorReturnSerial, false)
	authenticateADEReturnDevice(t, predecessor, operatorReturnSerial)
	activateADEReturnDevice(t, predecessor)
	commandUUID := func(raw []byte, want string) string {
		t.Helper()
		defer clear(raw)
		var command struct {
			CommandUUID string
			Command     struct{ RequestType string }
		}
		if plist.Unmarshal(raw, &command) != nil || command.CommandUUID == "" || command.Command.RequestType != want {
			t.Fatalf("predecessor did not receive the expected %s command", want)
		}
		return command.CommandUUID
	}
	info := commandUUID(predecessor.send(t, "predecessor inventory poll", map[string]any{"Status": "Idle"}, false, http.StatusOK), "DeviceInformation")
	// The signed inventory reply also offers automatic declarative activation.
	// Settle it through Connect: a later Idle re-offers any outstanding command
	// before sending even a priority erase.
	ddm := commandUUID(predecessor.send(t, "predecessor supervision report", map[string]any{"Status": "Acknowledged", "CommandUUID": info,
		"QueryResponses": map[string]any{"ProductName": operatorReturnModel, "OSVersion": operatorReturnOS, "IsSupervised": true}}, false, http.StatusOK), "DeclarativeManagement")
	if raw := predecessor.send(t, "predecessor declarative activation acknowledgement", map[string]any{"Status": "Acknowledged", "CommandUUID": ddm}, false, http.StatusOK); len(raw) != 0 {
		clear(raw)
		t.Fatal("predecessor declarative activation acknowledgement did not end the session")
	}
	var enrolment uuid.UUID
	if err := f.pool.QueryRow(ctx, `SELECT id FROM mdm_enrolments WHERE device_channel_id=$1 AND enabled AND NOT checked_out AND ade AND supervised`, operatorReturnDevice).Scan(&enrolment); err != nil {
		t.Fatalf("signed predecessor did not enrol as a supervised ADE device: %v", err)
	}

	set := func(token string) map[string]any {
		return map[string]any{"MessageType": "SetBootstrapToken", "BootstrapToken": []byte(token)}
	}
	get := func() map[string]any { return map[string]any{"MessageType": "GetBootstrapToken"} }
	readEscrow := func(c mountedWatchChannel, want string) {
		t.Helper()
		raw := c.send(t, "bootstrap readback", get(), true, http.StatusOK)
		defer clear(raw)
		var opened struct{ BootstrapToken []byte }
		defer func() { clear(opened.BootstrapToken) }()
		if err := plist.Unmarshal(raw, &opened); err != nil || !bytes.Equal(opened.BootstrapToken, []byte(want)) {
			t.Fatal("bootstrap readback did not return the expected synthetic token")
		}
	}
	const oldToken, freshToken = "synthetic-before-return", "synthetic-after-return"
	predecessor.send(t, "predecessor bootstrap escrow", set(oldToken), true, http.StatusOK)
	readEscrow(predecessor, oldToken)
	handoff := op.confirmAndPoll(ctx, t, enrolment, predecessor.transport)

	// A genuinely issued ADE profile for another device must not reserve this
	// handoff or advertise escrow. Its signed requests below use a valid,
	// already activated identity, not a bad signature as the negative control.
	unrelated, _ := issueADEReturnDevice(t, f, unrelatedDevice, unrelatedChannel, unrelatedSerial, false)
	authenticateADEReturnDevice(t, unrelated, unrelatedSerial)
	activateADEReturnDevice(t, unrelated)
	var exact bool
	if err := f.pool.QueryRow(ctx, `SELECT state='delivered' AND successor_challenge_sha256 IS NULL FROM mdm_rts_successor_handoffs WHERE id=$1`, handoff).Scan(&exact); err != nil || !exact {
		t.Fatalf("unrelated ADE profile did not leave the delivered handoff unclaimed: %v", err)
	}
	readEscrow(predecessor, oldToken)

	successor, challenge := issueADEReturnDevice(t, f, device, operatorReturnDevice, operatorReturnSerial, true)
	if successor.cert.Equal(predecessor.cert) || successor.cert.Equal(unrelated.cert) {
		t.Fatal("successor did not receive a distinct SCEP identity")
	}
	authenticateADEReturnDevice(t, successor, operatorReturnSerial)
	assertPendingWithoutEscrow := func() {
		t.Helper()
		if err := f.pool.QueryRow(ctx, `SELECT h.state='delivered' AND h.successor_challenge_sha256=$2
 AND h.successor_authentication_generation IS NULL
 AND NOT EXISTS(SELECT 1 FROM mdm_device_escrow WHERE device_channel_id=h.device_channel_id AND token_kind='bootstrap')
 FROM mdm_rts_successor_handoffs h WHERE h.id=$1`, handoff, challenge[:]).Scan(&exact); err != nil || !exact {
			t.Fatalf("the bound handoff or empty successor escrow changed before fresh authorised escrow: %v", err)
		}
	}
	assertPendingWithoutEscrow()
	successor.send(t, "bootstrap before successor activation", set(freshToken), true, http.StatusBadRequest)
	assertPendingWithoutEscrow()
	activateADEReturnDevice(t, successor)
	predecessor.send(t, "former signer writing bootstrap escrow", set(oldToken), true, http.StatusBadRequest)
	unrelated.id = operatorReturnDevice
	unrelated.send(t, "unrelated ADE signer writing bootstrap escrow", set(freshToken), true, http.StatusBadRequest)
	assertPendingWithoutEscrow()

	successor.send(t, "activated successor writing fresh bootstrap escrow", set(freshToken), true, http.StatusOK)
	signer := sha256.Sum256(successor.cert.Raw)
	if err := f.pool.QueryRow(ctx, `SELECT h.state='completed' AND h.terminal_at IS NOT NULL
 AND h.successor_challenge_sha256=$2 AND h.successor_certificate_sha256=$3
 AND h.successor_authentication_generation=d.authentication_generation
 AND h.successor_authentication_generation<>h.predecessor_authentication_generation
 AND NOT EXISTS(SELECT 1 FROM mdm_rts_successor_bootstrap_escrow WHERE handoff_id=h.id)
 FROM mdm_rts_successor_handoffs h JOIN mdm_devices d USING(device_channel_id) WHERE h.id=$1`, handoff, challenge[:], signer[:]).Scan(&exact); err != nil || !exact {
		t.Fatalf("fresh escrow did not complete the exact delivered operator handoff: %v", err)
	}
	readEscrow(successor, freshToken)
	predecessor.send(t, "former signer reading successor escrow", get(), true, http.StatusBadRequest)
	unrelated.send(t, "unrelated signer reading successor escrow", get(), true, http.StatusBadRequest)
}

func issueADEReturnDevice(t *testing.T, f *runtimeADEFixture, signer watchFixtureCertificate, channel, serial string, wantBootstrap bool) (mountedWatchChannel, [32]byte) {
	t.Helper()
	const path = "/mdm/v1/ade/enroll"
	data, err := pkcs7.NewSignedData(adefixture.Plist(serial, channel, operatorReturnModel, operatorReturnOS))
	if err != nil {
		t.Fatal(err)
	}
	data.SetDigestAlgorithm(pkcs7.OIDDigestAlgorithmSHA256)
	if err := data.AddSigner(signer.certificate, signer.key, pkcs7.SignerInfoConfig{}); err != nil {
		t.Fatal(err)
	}
	raw, err := data.Finish()
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, path, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/pkcs7-signature")
	w := httptest.NewRecorder()
	f.router.ServeHTTP(w, req)
	signed := w.Body.Bytes()
	defer clear(signed)
	if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Content-Type") != "application/x-apple-aspen-config" {
		t.Fatalf("ADE profile issuance (return escrow %t) = HTTP %d", wantBootstrap, w.Code)
	}
	authority := f.routes.SCEP.(*mdmSCEPHandler).authority
	chain := []*x509.Certificate{authority.Certificate, authority.Root}
	cms, err := pkcs7.Parse(signed)
	if err != nil || !enrol.VerifyProfile(enrol.Profile{Signed: signed, Payload: cms.Content}, chain, time.Now()) {
		t.Fatal("ADE profile did not verify against the fixture authority")
	}
	defer clear(cms.Content)
	challenge, identity := hostRenewalFixtureProfileIdentity(t, cms.Content)
	var profile struct {
		PayloadContent []struct {
			PayloadType, IdentityCertificateUUID, Topic, ServerURL, CheckInURL string
			ServerCapabilities                                                 []string
			SignMessage                                                        bool
			PayloadContent                                                     struct{ URL string }
		}
	}
	if err := plist.Unmarshal(cms.Content, &profile); err != nil {
		t.Fatal("could not read the signed ADE profile")
	}
	const scepPath = "/mdm/v1/scep"
	origin := f.process.PublicOrigin
	var foundMDM, foundSCEP bool
	for _, payload := range profile.PayloadContent {
		switch payload.PayloadType {
		case "com.apple.security.scep":
			foundSCEP = payload.PayloadContent.URL == origin+scepPath
		case "com.apple.mdm":
			foundMDM = payload.SignMessage && payload.IdentityCertificateUUID == identity && payload.Topic == runtimeADEPushTopic &&
				payload.ServerURL == origin+"/mdm/v1/connect" && payload.CheckInURL == origin+"/mdm/v1/checkin" &&
				slices.Contains(payload.ServerCapabilities, "com.apple.mdm.bootstraptoken") == wantBootstrap
		}
	}
	if !foundMDM || !foundSCEP {
		t.Fatalf("issued ADE profile did not describe mounted signed management with return escrow %t", wantBootstrap)
	}
	cert, key := redeemMountedHostChallenge(t, f.server.Client(), f.server.URL+scepPath, chain, challenge, identity)
	return mountedWatchChannel{id: channel, transport: operatorReturnTransport(f, cert, key), cert: cert}, sha256.Sum256([]byte(challenge))
}

func authenticateADEReturnDevice(t *testing.T, c mountedWatchChannel, serial string) {
	t.Helper()
	c.send(t, "ADE Authenticate", map[string]any{"MessageType": "Authenticate", "SerialNumber": serial, "ProductName": operatorReturnModel, "OSVersion": operatorReturnOS, "Topic": runtimeADEPushTopic}, true, http.StatusOK)
}

func activateADEReturnDevice(t *testing.T, c mountedWatchChannel) {
	t.Helper()
	c.send(t, "ADE TokenUpdate", map[string]any{"MessageType": "TokenUpdate", "Topic": runtimeADEPushTopic, "PushMagic": "synthetic-return-push", "Token": []byte{1, 2, 3}}, true, http.StatusOK)
}
