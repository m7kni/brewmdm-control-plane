//go:build two_node_proof

package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
	"github.com/m7kni/brewmdm-protocol/go/enrollmentcommitment"
	inventoryprotocol "github.com/m7kni/brewmdm-protocol/go/protocol"
	"github.com/micromdm/nanomdm/test/protocol"
	"github.com/micromdm/plist"
	"github.com/smallstep/pkcs7"
	"github.com/smallstep/scep"
	"github.com/smallstep/scep/x509util"
)

const (
	twoNodeHomebrewVersion = "two-node-homebrew"
	twoNodeMacModel        = "MacBookPro18,1"
	twoNodeMacOS           = "26.0"
)

// twoNodeFixture is what every journey shares. A journey reports a failure as
// an error, because the control run needs the same journey to fail.
type twoNodeFixture struct {
	t         *testing.T
	front     *twoNodeFront
	telemetry *twoNodeTelemetry
	provider  *fixtureIdentityProvider
	database  *pgxpool.Pool // fixture reads and seeds only; no journey step uses it to pass

	// What every node container starts with.
	image, namespace string
	values           map[string]string
	secrets          []byte
}

type twoNodeOwner struct {
	fixture       *twoNodeFixture
	flow          string
	session, csrf *http.Cookie
}

type twoNodeAgent struct {
	flow                    string
	key                     *ecdsa.PrivateKey
	claimID, secret, device string
	name                    string
	token                   string
}

type twoNodeApple struct {
	flow, udid, topic string
	enrolment         string
	transport         *protocol.Transport
}

type twoNodeJourney struct {
	owner twoNodeOwner
	agent twoNodeAgent
	apple twoNodeApple
}

// journey takes every path a deployment must keep serving, with a fresh agent
// and a fresh Apple device: an Owner signs in, an agent enrols and reports its
// inventory, the Owner reads that device, and an Apple device redeems its SCEP
// challenge, checks in and answers a queued command. interrupt, when set, runs
// while both enrolments are half done.
func (fixture *twoNodeFixture) journey(ctx context.Context, interrupt func() error) (twoNodeJourney, error) {
	var journey twoNodeJourney
	owner, err := fixture.signIn(ctx)
	if err != nil {
		return journey, fmt.Errorf("owner sign-in: %w", err)
	}
	journey.owner = owner
	if journey.agent, err = fixture.claim(ctx); err != nil {
		return journey, fmt.Errorf("agent claim: %w", err)
	}
	if journey.apple, err = fixture.authenticate(ctx, owner); err != nil {
		return journey, fmt.Errorf("apple device authenticate: %w", err)
	}
	if interrupt != nil {
		if err := interrupt(); err != nil {
			return journey, fmt.Errorf("interrupt the enrolments: %w", err)
		}
	}
	if err := fixture.completeClaim(ctx, owner, &journey.agent); err != nil {
		return journey, fmt.Errorf("agent enrolment: %w", err)
	}
	if err := fixture.reportInventory(ctx, journey.agent); err != nil {
		return journey, fmt.Errorf("agent inventory: %w", err)
	}
	if err := owner.readDevice(ctx, journey.agent.device); err != nil {
		return journey, fmt.Errorf("owner device read: %w", err)
	}
	if err := fixture.tokenUpdate(ctx, &journey.apple); err != nil {
		return journey, fmt.Errorf("apple device token update: %w", err)
	}
	command, err := owner.queueDeviceInformation(ctx, journey.apple.enrolment)
	if err != nil {
		return journey, fmt.Errorf("queue a command: %w", err)
	}
	if err := fixture.answerCommand(ctx, journey.apple, command); err != nil {
		return journey, fmt.Errorf("apple device answer: %w", err)
	}
	if err := owner.readAnswer(ctx, journey.apple.enrolment, command); err != nil {
		return journey, fmt.Errorf("owner command read: %w", err)
	}
	return journey, nil
}

// exchange sends one request and requires one status. An error names the route,
// the status and the server's own reason code, never any other part of a body,
// header or query.
func (fixture *twoNodeFixture) exchange(client *http.Client, request *http.Request, want int) (*http.Response, []byte, error) {
	response, err := client.Do(request)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = response.Body.Close() }()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		return nil, nil, fmt.Errorf("%s %s: read the answer: %w", request.Method, request.URL.Path, err)
	}
	if response.StatusCode != want {
		var refusal struct {
			Reason string `json:"reason"`
		}
		if json.Unmarshal(body, &refusal) != nil || refusal.Reason == "" {
			refusal.Reason = "no reason given"
		}
		return nil, nil, fmt.Errorf("%s %s = %d (%s), want %d", request.Method, request.URL.Path, response.StatusCode, refusal.Reason, want)
	}
	return response, body, nil
}

func twoNodeCookie(response *http.Response, name string) (*http.Cookie, error) {
	for _, cookie := range response.Cookies() {
		if cookie.Name == name {
			return cookie, nil
		}
	}
	return nil, fmt.Errorf("the answer set no %s cookie", name)
}

// signIn takes the browser's path: start, the provider, and the callback.
func (fixture *twoNodeFixture) signIn(ctx context.Context) (twoNodeOwner, error) {
	owner := twoNodeOwner{fixture: fixture, flow: "owner " + uuid.NewString()}
	client := fixture.front.client(owner.flow, "")
	navigate := func(address, site string, cookies ...*http.Cookie) (*http.Response, error) {
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
		if err != nil {
			return nil, err
		}
		request.Header.Set("Sec-Fetch-Site", site)
		request.Header.Set("Sec-Fetch-Mode", "navigate")
		request.Header.Set("Sec-Fetch-Dest", "document")
		request.Header.Set("Accept", "text/html,application/xhtml+xml,*/*;q=0.8")
		for _, cookie := range cookies {
			request.AddCookie(cookie)
		}
		response, _, err := fixture.exchange(client, request, http.StatusSeeOther)
		return response, err
	}
	start, err := navigate(fixture.front.origin()+"/api/v1/auth/oidc/start", "same-origin")
	if err != nil {
		return owner, err
	}
	correlation, err := twoNodeCookie(start, "__Host-brewmdm-oidc-correlation")
	if err != nil {
		return owner, err
	}
	authorization := start.Header.Get("Location")
	if !strings.HasPrefix(authorization, fixture.provider.server.URL+"/authorize?") {
		return owner, errors.New("sign-in did not go to the fixture provider")
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, authorization, nil)
	if err != nil {
		return owner, err
	}
	provider := *fixture.provider.server.Client()
	provider.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	authorized, _, err := fixture.exchange(&provider, request, http.StatusSeeOther)
	if err != nil {
		return owner, err
	}
	callback := authorized.Header.Get("Location")
	if !strings.HasPrefix(callback, fixture.front.origin()+"/api/v1/auth/oidc/callback?") {
		return owner, errors.New("the fixture provider did not return to the callback")
	}
	finished, err := navigate(callback, "cross-site", correlation)
	if err != nil {
		return owner, err
	}
	if finished.Header.Get("Location") != "/" {
		return owner, errors.New("the callback did not return to the console")
	}
	if owner.session, err = twoNodeCookie(finished, "__Host-brewmdm-session"); err != nil {
		return owner, err
	}
	owner.csrf, err = twoNodeCookie(finished, "__Host-brewmdm-csrf")
	return owner, err
}

// call sends a console API request. target is empty unless it must reach one
// node.
func (owner twoNodeOwner) call(ctx context.Context, target, method, path, contentType string, body []byte, want int) ([]byte, error) {
	var payload io.Reader
	if body != nil {
		payload = bytes.NewReader(body)
	}
	request, err := http.NewRequestWithContext(ctx, method, owner.fixture.front.origin()+path, payload)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Sec-Fetch-Mode", "cors")
	request.Header.Set("X-CSRF-Token", owner.csrf.Value)
	request.AddCookie(owner.session)
	request.AddCookie(owner.csrf)
	if method != http.MethodGet {
		request.Header.Set("Origin", owner.fixture.front.origin())
		request.Header.Set("Content-Type", contentType)
	}
	if method == http.MethodPost {
		request.Header.Set("Idempotency-Key", uuid.NewString())
	}
	_, answer, err := owner.fixture.exchange(owner.fixture.front.client(owner.flow, target), request, want)
	return answer, err
}

func (owner twoNodeOwner) post(ctx context.Context, path, body string, want int) ([]byte, error) {
	return owner.call(ctx, "", http.MethodPost, path, "application/json", []byte(body), want)
}

func (owner twoNodeOwner) readDevice(ctx context.Context, device string) error {
	raw, err := owner.call(ctx, "", http.MethodGet, "/api/v1/devices/"+device, "", nil, http.StatusOK)
	if err != nil {
		return err
	}
	var answer struct {
		ID             string `json:"id"`
		SourceVersions *struct {
			HomebrewVersion string `json:"homebrewVersion"`
		} `json:"sourceVersions"`
	}
	if err := json.Unmarshal(raw, &answer); err != nil {
		return err
	}
	if answer.ID != device || answer.SourceVersions == nil || answer.SourceVersions.HomebrewVersion != twoNodeHomebrewVersion {
		return errors.New("the device does not carry the inventory its agent reported")
	}
	return nil
}

func (owner twoNodeOwner) queueDeviceInformation(ctx context.Context, enrolment string) (string, error) {
	raw, err := owner.post(ctx, "/api/v1/mdm/inventory-queries", `{"enrolmentId":"`+enrolment+`","requestType":"DeviceInformation"}`, http.StatusAccepted)
	if err != nil {
		return "", err
	}
	var delivery struct {
		CommandUUID string `json:"commandUuid"`
	}
	if err := json.Unmarshal(raw, &delivery); err != nil || delivery.CommandUUID == "" {
		return "", errors.New("the queued command has no identifier")
	}
	return delivery.CommandUUID, nil
}

func (owner twoNodeOwner) readAnswer(ctx context.Context, enrolment, command string) error {
	raw, err := owner.call(ctx, "", http.MethodGet, "/api/v1/mdm/enrolments/"+enrolment+"/commands", "", nil, http.StatusOK)
	if err != nil {
		return err
	}
	var history struct {
		Commands []struct {
			CommandUUID string `json:"commandUuid"`
			State       string `json:"state"`
		} `json:"commands"`
	}
	if err := json.Unmarshal(raw, &history); err != nil {
		return err
	}
	for _, item := range history.Commands {
		if item.CommandUUID == command {
			if item.State != "acknowledged" {
				return fmt.Errorf("the answered command is %s", item.State)
			}
			return nil
		}
	}
	return errors.New("the answered command is not in the device's history")
}

func twoNodeSignature(key *ecdsa.PrivateKey, signed []byte) (string, error) {
	digest := sha256.Sum256(signed)
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		return "", err
	}
	if s.Cmp(new(big.Int).Rsh(new(big.Int).Set(key.Params().N), 1)) > 0 {
		s.Sub(key.Params().N, s)
	}
	raw := make([]byte, 64)
	r.FillBytes(raw[:32])
	s.FillBytes(raw[32:])
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// agentPost sends an agent's JSON request. Without a session token it authenticates
// as the claim, once there is one.
func (fixture *twoNodeFixture) agentPost(ctx context.Context, agent twoNodeAgent, path, idempotencyKey string, value any, want int) ([]byte, error) {
	body, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, fixture.front.origin()+path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Content-Type", "application/json")
	switch {
	case agent.token != "":
		request.Header.Set("Authorization", "Bearer "+agent.token)
	case agent.claimID != "":
		request.Header.Set("BrewMDM-Claim-Id", agent.claimID)
		request.Header.Set("Authorization", "BrewMDM-Claim "+agent.secret)
	}
	if idempotencyKey != "" {
		request.Header.Set("Idempotency-Key", idempotencyKey)
	}
	_, answer, err := fixture.exchange(fixture.front.client(agent.flow, ""), request, want)
	return answer, err
}

// claim starts an interactive enrolment and proves possession of its key.
func (fixture *twoNodeFixture) claim(ctx context.Context) (twoNodeAgent, error) {
	// Two active Macs cannot share a name: the server refuses the second with
	// active-name-conflict until an Owner renames one.
	id := uuid.NewString()
	agent := twoNodeAgent{flow: "agent " + id, name: "Two node Mac " + id[:8]}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return agent, err
	}
	agent.key = key
	public, err := key.PublicKey.Bytes()
	if err != nil {
		return agent, err
	}
	raw, err := fixture.agentPost(ctx, agent, "/agent/v1/enrollment/claims", "", map[string]any{
		"messageType": "interactive-claim-initiation", "protocolVersion": deviceauthv2.DeviceAuthenticationV2ProtocolVersion,
		"proposedDeviceName": agent.name, "proposedPlacement": nil,
		"publicKey": base64.RawURLEncoding.EncodeToString(public), "endpointUpdateVariant": "test",
	}, http.StatusCreated)
	if err != nil {
		return agent, err
	}
	var created struct {
		InstanceID         string `json:"instanceId"`
		ClaimID            string `json:"claimId"`
		ClaimSecret        string `json:"claimSecret"`
		Challenge          string `json:"challenge"`
		ChallengeID        string `json:"challengeId"`
		DeviceID           string `json:"deviceId"`
		KeyID              string `json:"keyId"`
		IssuedAt           uint64 `json:"issuedAt"`
		ChallengeExpiresAt uint64 `json:"challengeExpiresAt"`
		BodyDigest         string `json:"bodyDigest"`
	}
	if err := json.Unmarshal(raw, &created); err != nil {
		return agent, err
	}
	agent.claimID, agent.secret, agent.device = created.ClaimID, created.ClaimSecret, created.DeviceID
	signed, err := deviceauthv2.BuildSignedBytes(deviceauthv2.SignedEnvelope{
		ProtocolVersion: uint8(deviceauthv2.DeviceAuthenticationV2ProtocolVersion),
		InstanceID:      created.InstanceID, ProofKind: "enrollment-key-possession",
		Challenge: created.Challenge, ChallengeID: created.ChallengeID,
		DeviceID: created.DeviceID, KeyID: created.KeyID,
		Method: http.MethodPost, RegisteredRoute: "/agent/v1/enrollment/complete",
		IssuedAt: created.IssuedAt, ExpiresAt: created.ChallengeExpiresAt, BodyDigest: created.BodyDigest,
	})
	if err != nil {
		return agent, err
	}
	signature, err := twoNodeSignature(key, signed)
	if err != nil {
		return agent, err
	}
	// Without an idempotency key this route takes the proof of possession that
	// makes the claim ready for an Owner's decision.
	_, err = fixture.agentPost(ctx, agent, "/agent/v1/enrollment/complete", "", map[string]any{
		"messageType": "proof-submission", "protocolVersion": deviceauthv2.DeviceAuthenticationV2ProtocolVersion,
		"challenge": created.Challenge, "challengeId": created.ChallengeID,
		"deviceId": created.DeviceID, "keyId": created.KeyID,
		"bodyDigest": created.BodyDigest, "signature": signature,
	}, http.StatusNoContent)
	return agent, err
}

// completeClaim has the Owner approve the claim and trades it for a session.
func (fixture *twoNodeFixture) completeClaim(ctx context.Context, owner twoNodeOwner, agent *twoNodeAgent) error {
	if _, err := owner.post(ctx, "/api/v1/device-enrollment/claims/"+agent.claimID+"/approve", "{}", http.StatusOK); err != nil {
		return err
	}
	raw, err := fixture.agentPost(ctx, *agent, "/agent/v1/enrollment/challenges", "", map[string]any{
		"homebrewPrefix": "/opt/homebrew", "platform": "macos",
	}, http.StatusOK)
	if err != nil {
		return err
	}
	challenge, err := enrollmentcommitment.DecodeChallengeTransport(raw)
	if err != nil {
		return err
	}
	signed, err := enrollmentcommitment.BuildSignedBytes(challenge.SignedEnvelope)
	if err != nil {
		return err
	}
	signature, err := twoNodeSignature(agent.key, signed)
	if err != nil {
		return err
	}
	submission := enrollmentcommitment.Submission{
		MessageType: "enrollment-commitment-submission", ProtocolVersion: challenge.ProtocolVersion,
		Challenge: challenge.Challenge, ChallengeID: challenge.ChallengeID,
		DeviceID: challenge.DeviceID, KeyID: challenge.KeyID,
		DeviceAuthorityVersion: challenge.DeviceAuthorityVersion, ExpectedPolicyKeyEpoch: challenge.ExpectedPolicyKeyEpoch,
		Platform: challenge.Platform, HomebrewPrefix: challenge.HomebrewPrefix,
		BodyDigest: challenge.BodyDigest, Signature: signature,
	}
	type completion struct {
		CredentialState string          `json:"credentialState"`
		Receipt         json.RawMessage `json:"receipt"`
		Session         struct {
			SessionToken string `json:"sessionToken"`
		} `json:"session"`
	}
	idempotencyKey := uuid.NewString()
	complete := func() (completion, error) {
		var answer completion
		raw, err := fixture.agentPost(ctx, *agent, "/agent/v1/enrollment/complete", idempotencyKey, submission, http.StatusOK)
		if err != nil {
			return answer, err
		}
		return answer, json.Unmarshal(raw, &answer)
	}
	completed, err := complete()
	if err != nil {
		return err
	}
	if completed.Session.SessionToken == "" {
		return errors.New("the completed enrolment carries no session")
	}
	// An agent that loses the answer sends the same body and key again. While
	// both nodes serve, the front gives this repeat to the other node.
	repeated, err := complete()
	if err != nil {
		return fmt.Errorf("repeat the completion: %w", err)
	}
	if repeated.CredentialState != "not-reissued" || repeated.Session.SessionToken != "" || len(repeated.Receipt) == 0 || !bytes.Equal(repeated.Receipt, completed.Receipt) {
		return errors.New("a repeated completion did not return the first one's receipt alone")
	}
	var endpoints, own int
	if err := fixture.database.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE id=$2) FROM managed_endpoints WHERE name=$1`, agent.name, agent.device).Scan(&endpoints, &own); err != nil {
		return err
	}
	if endpoints != 1 || own != 1 {
		return fmt.Errorf("the Mac is enrolled %d times, want once", endpoints)
	}
	agent.token = completed.Session.SessionToken
	return nil
}

func (fixture *twoNodeFixture) reportInventory(ctx context.Context, agent twoNodeAgent) error {
	tap, description := "example/tools", "A database client"
	snapshot := inventoryprotocol.HomebrewInventorySnapshotV2{
		CollectedAt: time.Now().UTC().Format("2006-01-02T15:04:05.000Z"), AgentVersion: "two-node-agent",
		SourceVersions: inventoryprotocol.HomebrewInventorySourceVersionsV1{HomebrewVersion: twoNodeHomebrewVersion},
		Content: inventoryprotocol.HomebrewInventoryContentV2{
			HashRevision: "brewmdm.homebrew-inventory-content/v2.2",
			Installed: inventoryprotocol.HomebrewInventoryContentV1{
				HashRevision: "brewmdm.homebrew-inventory-content/v1.2", SourceFormat: "homebrew-info-json-v2",
				Formulae: []inventoryprotocol.HomebrewInventoryFormulaV1{{
					Identity:  inventoryprotocol.HomebrewInventoryIdentityV1{Kind: inventoryprotocol.HomebrewInventoryPackageKindV1Formula, Tap: &tap, Token: "query-tool"},
					Installed: []inventoryprotocol.HomebrewInventoryInstalledVersionV1{{Version: "1", InstalledOnRequest: true}},
				}},
			},
			Outdated: inventoryprotocol.HomebrewInventoryOutdatedProjectionV2{SourceFormat: "homebrew-outdated-json-v2"},
			CatalogueMetadata: []inventoryprotocol.HomebrewInventoryCatalogueMetadataEntryV2{{
				Kind: inventoryprotocol.HomebrewInventoryPackageKindV1Formula, Identity: "example/tools/query-tool", DisplayName: "query-tool", Description: &description,
				Availability: inventoryprotocol.HomebrewInventoryCatalogueAvailabilityV2{Platform: "macos", Architecture: "arm64", Status: "no-bottle"},
			}},
		},
	}
	hash, err := inventoryprotocol.HashHomebrewInventoryContentV2(snapshot.Content)
	if err != nil {
		return err
	}
	snapshot.ContentHash = hash
	raw, err := json.Marshal(snapshot)
	if err != nil {
		return err
	}
	var body map[string]any
	if err := json.Unmarshal(raw, &body); err != nil {
		return err
	}
	body["endpointUpdateVariant"] = "test"
	if raw, err = fixture.agentPost(ctx, agent, "/agent/v1/inventory/homebrew/snapshots", "", body, http.StatusOK); err != nil {
		return err
	}
	var answer struct {
		Status  string `json:"status"`
		Receipt struct {
			BecameCurrent bool `json:"becameCurrent"`
		} `json:"receipt"`
	}
	if err := json.Unmarshal(raw, &answer); err != nil || answer.Status != "committed" || !answer.Receipt.BecameCurrent {
		return errors.New("the inventory was not committed as the device's current one")
	}
	return nil
}

// authenticate has the Owner issue an enrolment profile, then acts as the Mac
// that installs it: it redeems the SCEP challenge and sends Authenticate.
func (fixture *twoNodeFixture) authenticate(ctx context.Context, owner twoNodeOwner) (twoNodeApple, error) {
	udid := strings.ToUpper(uuid.NewString())
	apple := twoNodeApple{flow: "apple " + udid, udid: udid}
	raw, err := owner.post(ctx, "/api/v1/mdm/enrolment-profiles", `{"platform":"macOS"}`, http.StatusCreated)
	if err != nil {
		return apple, err
	}
	var issued struct {
		Profile []byte `json:"profile"`
	}
	if err := json.Unmarshal(raw, &issued); err != nil {
		return apple, err
	}
	archive, err := pkcs7.Parse(issued.Profile)
	if err != nil {
		return apple, errors.New("the issued profile is not a signed archive")
	}
	var profile struct {
		PayloadContent []struct {
			PayloadType    string
			PayloadUUID    string
			ServerURL      string
			CheckInURL     string
			Topic          string
			PayloadContent struct{ URL, Challenge string }
		}
	}
	if err := plist.Unmarshal(archive.Content, &profile); err != nil {
		return apple, errors.New("the issued profile is not a property list")
	}
	var connectURL, checkInURL, scepURL, challenge, identity string
	for _, item := range profile.PayloadContent {
		switch item.PayloadType {
		case "com.apple.mdm":
			connectURL, checkInURL, apple.topic = item.ServerURL, item.CheckInURL, item.Topic
		case "com.apple.security.scep":
			scepURL, challenge, identity = item.PayloadContent.URL, item.PayloadContent.Challenge, item.PayloadUUID
		}
	}
	for _, address := range []string{connectURL, checkInURL, scepURL} {
		if !strings.HasPrefix(address, fixture.front.origin()+"/mdm/v1/") {
			return apple, errors.New("the issued profile does not send the device to the front")
		}
	}
	client := fixture.front.client(apple.flow, "")
	certificate, key, err := fixture.redeem(ctx, client, scepURL, challenge, identity)
	if err != nil {
		return apple, err
	}
	apple.transport = protocol.NewTransport(protocol.WithClient(client), protocol.WithSignMessage(), protocol.WithMDMURLs(connectURL, checkInURL),
		protocol.WithIdentityProvider(func(context.Context) (*x509.Certificate, crypto.PrivateKey, error) { return certificate, key, nil }))
	_, err = apple.send(ctx, true, map[string]any{
		"MessageType": "Authenticate", "Topic": apple.topic, "ProductName": twoNodeMacModel, "OSVersion": twoNodeMacOS,
	})
	return apple, err
}

func (fixture *twoNodeFixture) redeem(ctx context.Context, client *http.Client, endpoint, challenge, identity string) (*x509.Certificate, crypto.PrivateKey, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint+"?operation=GetCACert", nil)
	if err != nil {
		return nil, nil, err
	}
	_, raw, err := fixture.exchange(client, request, http.StatusOK)
	if err != nil {
		return nil, nil, err
	}
	// The issuing certificate comes first, then its chain.
	chain, err := scep.CACerts(raw)
	if err != nil || len(chain) == 0 {
		return nil, nil, errors.New("SCEP returned no authority certificate")
	}
	selfSigned, key := runtimeUserTokenSigner(fixture.t)
	der, err := x509util.CreateCertificateRequest(rand.Reader, &x509util.CertificateRequest{
		CertificateRequest: x509.CertificateRequest{Subject: pkix.Name{CommonName: identity}}, ChallengePassword: challenge,
	}, key)
	if err != nil {
		return nil, nil, errors.New("could not make the certificate request")
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return nil, nil, errors.New("could not read the certificate request back")
	}
	message, err := scep.NewCSRRequest(csr, &scep.PKIMessage{MessageType: scep.PKCSReq, Recipients: chain[:1], SignerCert: selfSigned, SignerKey: key})
	if err != nil {
		return nil, nil, errors.New("could not make the SCEP request")
	}
	if request, err = http.NewRequestWithContext(ctx, http.MethodPost, endpoint+"?operation=PKIOperation", bytes.NewReader(message.Raw)); err != nil {
		return nil, nil, err
	}
	request.Header.Set("Content-Type", "application/x-pki-message")
	if _, raw, err = fixture.exchange(client, request, http.StatusOK); err != nil {
		return nil, nil, err
	}
	reply, err := scep.ParsePKIMessage(raw, scep.WithCACerts(chain))
	if err != nil || reply.DecryptPKIEnvelope(selfSigned, key) != nil || reply.Certificate == nil {
		return nil, nil, errors.New("SCEP did not issue an identity")
	}
	return reply.Certificate, key, nil
}

// send signs one message as the device and returns the body of a 200 answer.
func (apple twoNodeApple) send(ctx context.Context, checkIn bool, message map[string]any) ([]byte, error) {
	message["UDID"] = apple.udid
	body, err := plist.Marshal(message)
	if err != nil {
		return nil, err
	}
	send, stage := apple.transport.DoReportResultsAndFetchNext, "connect"
	if checkIn {
		send, stage = apple.transport.DoCheckIn, fmt.Sprint(message["MessageType"])
	}
	response, err := send(ctx, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("signed %s = %d", stage, response.StatusCode)
	}
	return io.ReadAll(response.Body)
}

func (fixture *twoNodeFixture) tokenUpdate(ctx context.Context, apple *twoNodeApple) error {
	token := sha256.Sum256([]byte(apple.udid))
	if _, err := apple.send(ctx, true, map[string]any{
		"MessageType": "TokenUpdate", "Topic": apple.topic, "PushMagic": "two-node-push", "Token": token[:],
	}); err != nil {
		return err
	}
	return fixture.database.QueryRow(ctx, `SELECT id::text FROM mdm_enrolments
 WHERE device_channel_id=$1 AND enabled AND NOT checked_out AND user_channel_id IS NULL`, apple.udid).Scan(&apple.enrolment)
}

// answerCommand polls until the device has been given command and answered it.
// The server queues commands of its own for a new Mac, and they come first.
func (fixture *twoNodeFixture) answerCommand(ctx context.Context, apple twoNodeApple, command string) error {
	report := map[string]any{"Status": "Idle"}
	for range 40 {
		raw, err := apple.send(ctx, false, report)
		if err != nil {
			return err
		}
		if report["CommandUUID"] == command {
			return nil
		}
		if len(raw) == 0 {
			return errors.New("the queue ended before the queued command")
		}
		var next struct {
			CommandUUID string
			Command     struct{ RequestType string }
		}
		if err := plist.Unmarshal(raw, &next); err != nil || next.CommandUUID == "" {
			return errors.New("the device was not given a command")
		}
		report = map[string]any{"CommandUUID": next.CommandUUID, "Status": "Acknowledged"}
		switch next.Command.RequestType {
		case "DeviceInformation":
			report["QueryResponses"] = map[string]any{"ProductName": twoNodeMacModel, "OSVersion": twoNodeMacOS, "IsSupervised": false}
		case "DeclarativeManagement":
		default:
			// This fixture carries no data for any other command.
			report["Status"] = "Error"
			report["ErrorChain"] = []map[string]any{{
				"ErrorCode": 12021, "ErrorDomain": "MCMDMErrorDomain",
				"LocalizedDescription": "Unknown command", "USEnglishDescription": "Unknown command",
			}}
		}
	}
	return errors.New("the queued command did not reach the device in 40 polls")
}
