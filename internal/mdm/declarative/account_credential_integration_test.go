package declarative

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	brewcrypto "github.com/m7kni/brewmdm-control-plane/internal/crypto"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
)

// Issue #369 (BMC-0239) AC1: account declarations name their credentials as
// asset declarations, never carry them in the configuration payload, and the
// credential bytes leave the server only through the authenticated asset read.
// Every fixture is constructed from the pinned Apple schema
// (declarative/declarations/configurations/account.*.yaml and
// assets/credential.userpassword.yaml); none is recorded device evidence.

const accountAssetOrigin = "https://assets.example.test"

type accountCredentialFixture struct {
	operatorFixture
	service *OperatorService
	engine  *PostgresEngine
	cipher  *brewcrypto.HostedAssetCipher
	user    uuid.UUID
	channel mdmboundary.EnrolmentChannel
}

func newAccountCredentialFixture(t *testing.T) accountCredentialFixture {
	t.Helper()
	f := newOperatorFixture(t, false)
	ctx := context.Background()
	const device, userChannel = "operator-device-a", "operator-device-a-account-user"
	user := uuid.New()
	if _, err := f.harness.AdminPool().Exec(ctx, `INSERT INTO mdm_users(user_channel_id,device_channel_id) VALUES($1,$2)`, userChannel, device); err != nil {
		t.Fatal(err)
	}
	capabilities := `{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"assets":["com.apple.asset.credential.userpassword","com.apple.asset.data","com.apple.asset.useridentity"],"configurations":["com.apple.configuration.account.mail","com.apple.configuration.account.caldav","com.apple.configuration.account.subscribed-calendar"]}}}`
	if _, err := f.harness.AdminPool().Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,user_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally,supervised,ddm_client_capabilities) VALUES($1,$2,$3,$4,'user','topic','magic','aa',true,1,true,$5::jsonb)`, user, device+":"+userChannel, device, userChannel, capabilities); err != nil {
		t.Fatal(err)
	}
	seedCapabilityReport(ctx, t, f.harness, user)
	engine := NewPostgresEngine(f.harness.ApplicationPool(), false, accountAssetOrigin)
	if err := engine.Enable(ctx, user, "test"); err != nil {
		t.Fatal(err)
	}
	cipher := fixtureHostedAssetCipher(t, f.harness)
	return accountCredentialFixture{
		operatorFixture: f,
		service:         NewOperatorService(f.harness.ApplicationPool(), audit.NewPostgresAppender(), false, accountAssetOrigin).WithHostedAssetCipher(cipher),
		engine:          engine,
		cipher:          cipher,
		user:            user,
		channel:         mdmboundary.EnrolmentChannel{NormalisedID: device + ":" + userChannel, DeviceChannelID: device, UserChannelID: userChannel, Type: "user"},
	}
}

func (f accountCredentialFixture) save(t *testing.T, request OperatorSaveRequest, key string) (string, error) {
	t.Helper()
	result, err := f.service.Save(context.Background(), f.session, request, key)
	if err != nil {
		return "", err
	}
	var receipt struct {
		DeclarationID string `json:"declarationId"`
	}
	if err := json.Unmarshal(result.Body, &receipt); err != nil || receipt.DeclarationID == "" {
		t.Fatalf("save receipt body=%s err=%v", result.Body, err)
	}
	return receipt.DeclarationID, nil
}

func (f accountCredentialFixture) serve(t *testing.T, endpoint string) []byte {
	t.Helper()
	response, err := f.engine.Serve(context.Background(), Request{EnrolmentID: f.user, SignerCertificateDER: append([]byte(nil), declarativeSignerDER...), Channel: f.channel, Endpoint: endpoint})
	if err != nil {
		t.Fatalf("serve %s: %v", endpoint, err)
	}
	return response.Body
}

func credentialAsset(content string) *OperatorAssetInput {
	return &OperatorAssetInput{ContentType: "application/json", Content: []byte(content)}
}

func mailAccountPayload(reference string) []byte {
	return []byte(`{"VisibleName":"Example mail","IncomingServer":{"ServerType":"IMAP","HostName":"imap.example.test","AuthenticationMethod":"Password","AuthenticationCredentialsAssetReference":"` + reference + `"},"OutgoingServer":{"HostName":"smtp.example.test","AuthenticationMethod":"Password","AuthenticationCredentialsAssetReference":"` + reference + `"}}`)
}

// captureDefaultLog records everything written through the default slog
// logger while the test runs, so a test can prove a secret never reaches it.
func captureDefaultLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(previous) })
	return &logs
}

func TestAccountDeclarationDeliversCredentialOnlyThroughItsAsset(t *testing.T) {
	f := newAccountCredentialFixture(t)
	logs := captureDefaultLog(t)
	ctx := context.Background()
	secret := "fixture-secret-" + uuid.NewString()
	content := `{"UserName":"fixture-user","Password":"` + secret + `"}`
	if _, err := f.save(t, OperatorSaveRequest{DeclarationClass: "asset", DeclarationType: "com.apple.asset.credential.userpassword", Identifier: "com.example.account.credential", Payload: []byte(`{}`), EnrolmentIDs: []string{f.user.String()}, Asset: credentialAsset(content)}, "account-credential-asset"); err != nil {
		t.Fatalf("save credential asset: %v", err)
	}
	accounts := []struct{ name, kind, payload string }{
		{"mail", "com.apple.configuration.account.mail", string(mailAccountPayload("com.example.account.credential"))},
		{"caldav", "com.apple.configuration.account.caldav", `{"VisibleName":"Example calendar","HostName":"calendar.example.test","Port":8443,"Path":"/principals","AuthenticationCredentialsAssetReference":"com.example.account.credential"}`},
		{"subscribed-calendar", "com.apple.configuration.account.subscribed-calendar", `{"VisibleName":"Example holidays","CalendarURL":"https://calendar.example.test/holidays.ics","AuthenticationCredentialsAssetReference":"com.example.account.credential"}`},
	}
	for _, account := range accounts {
		if _, err := f.save(t, OperatorSaveRequest{DeclarationClass: "configuration", DeclarationType: account.kind, Identifier: "com.example.account." + account.name, Payload: []byte(account.payload), EnrolmentIDs: []string{f.user.String()}}, "account-configuration-"+account.name); err != nil {
			t.Fatalf("save %s account: %v", account.name, err)
		}
	}

	var manifest Manifest
	if err := json.Unmarshal(f.serve(t, endpointDeclarationItems), &manifest); err != nil {
		t.Fatal(err)
	}
	listed := map[string]bool{}
	for _, item := range append(append([]Item(nil), manifest.Declarations.Assets...), manifest.Declarations.Configurations...) {
		listed[item.Identifier] = true
	}
	for _, identifier := range []string{"com.example.account.credential", "com.example.account.mail", "com.example.account.caldav", "com.example.account.subscribed-calendar"} {
		if !listed[identifier] {
			t.Fatalf("%s is not in the served manifest", identifier)
		}
	}

	served := f.serve(t, "declaration/asset/com.example.account.credential")
	var envelope struct {
		Type    string
		Payload struct {
			Reference      map[string]any
			Authentication map[string]any
		}
	}
	if err := json.Unmarshal(served, &envelope); err != nil {
		t.Fatal(err)
	}
	if envelope.Type != "com.apple.asset.credential.userpassword" || envelope.Payload.Reference["DataURL"] == nil || envelope.Payload.Reference["ContentType"] != "application/json" || envelope.Payload.Authentication["Type"] != "MDM" {
		t.Fatalf("served credential asset declaration = %s", served)
	}
	// An unsalted SHA-256 of a short JSON credential is an offline password
	// verifier, and the size tells its length: neither leaves the asset read.
	for _, member := range []string{"Hash-SHA-256", "Size"} {
		if _, present := envelope.Payload.Reference[member]; present {
			t.Errorf("served credential Reference carries %s", member)
		}
	}
	mail := f.serve(t, "declaration/configuration/com.example.account.mail")
	if !bytes.Contains(mail, []byte(`"AuthenticationCredentialsAssetReference":"com.example.account.credential"`)) {
		t.Fatalf("served mail account does not name its credential asset: %s", mail)
	}

	if asset, err := f.engine.Asset(ctx, f.user, "com.example.account.credential"); !errors.Is(err, ErrDeclarationNotFound) || len(asset.Bytes) != 0 {
		t.Fatal("ordinary declaration read revealed credential bytes")
	}
	assertStoredHostedAsset(t, f.harness, f.cipher, "com.example.account.credential", "application/json", []byte(content))

	digest := sha256.Sum256([]byte(content))
	forbidden := map[string]string{
		"password":                 secret,
		"content digest (hex)":     hex.EncodeToString(digest[:]),
		"content digest (b64)":     base64.StdEncoding.EncodeToString(digest[:]),
		"content digest (b64 raw)": base64.RawStdEncoding.EncodeToString(digest[:]),
	}
	surfaces := map[string]string{"log": logs.String()}
	for table, rows := range operatorEffects(t, f.operatorFixture) {
		surfaces[table] = rows
	}
	for _, body := range [][]byte{served, mail} {
		surfaces["served declarations"] += string(body)
	}
	for surface, text := range surfaces {
		for name, value := range forbidden {
			if strings.Contains(text, value) {
				t.Errorf("%s carries the credential %s", surface, name)
			}
		}
	}
}

func TestAccountDeclarationRefusesCredentialMaterialOutsideAssets(t *testing.T) {
	f := newAccountCredentialFixture(t)
	logs := captureDefaultLog(t)
	secret := "fixture-secret-" + uuid.NewString()
	if _, err := f.save(t, OperatorSaveRequest{DeclarationClass: "asset", DeclarationType: "com.apple.asset.data", Identifier: "com.example.account.data", Payload: []byte(`{}`), EnrolmentIDs: []string{f.user.String()}, Asset: &OperatorAssetInput{ContentType: "application/octet-stream", Content: []byte("not a credential")}}, "account-data-asset"); err != nil {
		t.Fatalf("save data asset: %v", err)
	}
	if _, err := f.save(t, OperatorSaveRequest{DeclarationClass: "activation", DeclarationType: "com.apple.activation.simple", Identifier: "com.example.account.activation", Payload: []byte(`{"StandardConfigurations":[]}`), EnrolmentIDs: []string{f.user.String()}}, "account-activation"); err != nil {
		t.Fatalf("save activation: %v", err)
	}
	cases := []struct {
		name    string
		request OperatorSaveRequest
	}{
		{"password in a nested server dictionary", OperatorSaveRequest{DeclarationClass: "configuration", DeclarationType: "com.apple.configuration.account.mail", Payload: []byte(`{"IncomingServer":{"ServerType":"IMAP","HostName":"imap.example.test","AuthenticationMethod":"Password","Password":"` + secret + `"},"OutgoingServer":{"HostName":"smtp.example.test","AuthenticationMethod":"None"}}`)}},
		{"password at the top level", OperatorSaveRequest{DeclarationClass: "configuration", DeclarationType: "com.apple.configuration.account.caldav", Payload: []byte(`{"HostName":"calendar.example.test","Password":"` + secret + `"}`)}},
		{"credential reference names a data asset", OperatorSaveRequest{DeclarationClass: "configuration", DeclarationType: "com.apple.configuration.account.mail", Payload: mailAccountPayload("com.example.account.data")}},
		{"credential reference names an activation", OperatorSaveRequest{DeclarationClass: "configuration", DeclarationType: "com.apple.configuration.account.caldav", Payload: []byte(`{"HostName":"calendar.example.test","AuthenticationCredentialsAssetReference":"com.example.account.activation"}`)}},
		{"credential under a string key", OperatorSaveRequest{DeclarationClass: "configuration", DeclarationType: "com.apple.configuration.account.caldav", Payload: []byte(`{"HostName":"calendar.example.test","VisibleName":{"Password":"` + secret + `"}}`)}},
		{"credential under a nested string key", OperatorSaveRequest{DeclarationClass: "configuration", DeclarationType: "com.apple.configuration.account.mail", Payload: []byte(`{"IncomingServer":{"ServerType":"IMAP","HostName":{"Password":"` + secret + `"},"AuthenticationMethod":"None"},"OutgoingServer":{"HostName":"smtp.example.test","AuthenticationMethod":"None"}}`)}},
		{"credential under an integer key", OperatorSaveRequest{DeclarationClass: "configuration", DeclarationType: "com.apple.configuration.account.caldav", Payload: []byte(`{"HostName":"calendar.example.test","Port":{"Password":"` + secret + `"}}`)}},
		{"credential in an array under a string key", OperatorSaveRequest{DeclarationClass: "configuration", DeclarationType: "com.apple.configuration.account.ldap", Payload: []byte(`{"HostName":"ldap.example.test","VisibleName":["x",{"Secret":"` + secret + `"}]}`)}},
		{"credential under an Exchange string key", OperatorSaveRequest{DeclarationClass: "configuration", DeclarationType: "com.apple.configuration.account.exchange", Payload: []byte(`{"HostName":"exchange.example.test","EnabledProtocolTypes":["EAS"],"VisibleName":{"Password":"` + secret + `"}}`)}},
		{"credential in URL userinfo", OperatorSaveRequest{DeclarationClass: "configuration", DeclarationType: "com.apple.configuration.account.subscribed-calendar", Payload: []byte(`{"CalendarURL":"https://fixture-user:` + secret + `@calendar.example.test/holidays.ics"}`)}},
		{"credential asset has lower-case members", OperatorSaveRequest{DeclarationClass: "asset", DeclarationType: "com.apple.asset.credential.userpassword", Payload: []byte(`{}`), Asset: credentialAsset(`{"username":"fixture-user","password":"` + secret + `"}`)}},
		{"credential asset repeats a member", OperatorSaveRequest{DeclarationClass: "asset", DeclarationType: "com.apple.asset.credential.userpassword", Payload: []byte(`{}`), Asset: credentialAsset(`{"UserName":"fixture-user","Password":"` + secret + `","UserName":"other-user"}`)}},
		{"credential asset media type has a parameter", OperatorSaveRequest{DeclarationClass: "asset", DeclarationType: "com.apple.asset.credential.userpassword", Payload: []byte(`{}`), Asset: &OperatorAssetInput{ContentType: "application/json; charset=utf-8", Content: []byte(`{"UserName":"fixture-user","Password":"` + secret + `"}`)}}},
		{"credential asset is not JSON media", OperatorSaveRequest{DeclarationClass: "asset", DeclarationType: "com.apple.asset.credential.userpassword", Payload: []byte(`{}`), Asset: &OperatorAssetInput{ContentType: "text/plain", Content: []byte(`{"UserName":"fixture-user","Password":"` + secret + `"}`)}}},
		{"credential asset has no user name", OperatorSaveRequest{DeclarationClass: "asset", DeclarationType: "com.apple.asset.credential.userpassword", Payload: []byte(`{}`), Asset: credentialAsset(`{"Password":"` + secret + `"}`)}},
		{"credential asset has an unknown member", OperatorSaveRequest{DeclarationClass: "asset", DeclarationType: "com.apple.asset.credential.userpassword", Payload: []byte(`{}`), Asset: credentialAsset(`{"UserName":"fixture-user","Password":"` + secret + `","Token":"` + secret + `"}`)}},
		{"credential asset password is not a string", OperatorSaveRequest{DeclarationClass: "asset", DeclarationType: "com.apple.asset.credential.userpassword", Payload: []byte(`{}`), Asset: credentialAsset(`{"UserName":"fixture-user","Password":["` + secret + `"]}`)}},
		{"credential asset is not a JSON object", OperatorSaveRequest{DeclarationClass: "asset", DeclarationType: "com.apple.asset.credential.userpassword", Payload: []byte(`{}`), Asset: credentialAsset(`"` + secret + `"`)}},
		{"credential asset has trailing data", OperatorSaveRequest{DeclarationClass: "asset", DeclarationType: "com.apple.asset.credential.userpassword", Payload: []byte(`{}`), Asset: credentialAsset(`{"UserName":"fixture-user"} {"Password":"` + secret + `"}`)}},
	}
	for index, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			before := operatorEffects(t, f.operatorFixture)
			c.request.Identifier = "com.example.account.refused-" + uuid.NewString()
			c.request.EnrolmentIDs = []string{f.user.String()}
			_, err := f.save(t, c.request, "account-refusal-"+strings.Repeat("x", index+1))
			if !errors.Is(err, ErrOperatorInvalidRequest) {
				t.Fatalf("save error = %v, want ErrOperatorInvalidRequest", err)
			}
			if strings.Contains(err.Error(), secret) {
				t.Fatal("the refusal echoes the credential")
			}
			requireOperatorEffectsUnchanged(t, f.operatorFixture, before)
		})
	}
	if strings.Contains(logs.String(), secret) {
		t.Fatal("a refusal logged the credential")
	}
}

// The DNS, relay and content-filter declarations are closed the same way: a
// credential may not ride in a described member or a free-form one.
func TestNetworkDeclarationRefusesCredentialMaterialOutsideAssets(t *testing.T) {
	t.Parallel()
	f := newAccountCredentialFixture(t)
	ctx := context.Background()
	if _, err := f.harness.AdminPool().Exec(ctx, `UPDATE mdm_devices SET os_version='27.0' WHERE device_channel_id='operator-device-a'`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.save(t, OperatorSaveRequest{DeclarationClass: "asset", DeclarationType: "com.apple.asset.data", Identifier: "com.example.network.data", Payload: []byte(`{}`), EnrolmentIDs: []string{f.enrolmentA.String()}, Asset: &OperatorAssetInput{ContentType: "application/octet-stream", Content: []byte("not a credential")}}, "network-data-asset"); err != nil {
		t.Fatalf("save data asset: %v", err)
	}
	secret := "fixture-secret-" + uuid.NewString()
	filter := func(extra string) []byte {
		return []byte(`{"VisibleName":"Example filter","PluginBundleID":"com.example.filter","Filter":{"Sockets":{"Enabled":true,"ProviderComposedIdentifier":"com.example.filter.extension"}}` + extra + `}`)
	}
	accepted := OperatorSaveRequest{DeclarationClass: "configuration", DeclarationType: "com.apple.configuration.webcontent-filter.plugin", Identifier: "com.example.network.filter", Payload: filter(`,"VendorConfig":{"Mode":"strict","Rules":[{"Name":"default"}]}`), EnrolmentIDs: []string{f.enrolmentA.String()}}
	if _, err := f.save(t, accepted, "network-filter-accepted"); err != nil {
		t.Fatalf("a credential-free vendor configuration was refused: %v", err)
	}
	cases := []struct {
		name, kind string
		payload    []byte
	}{
		{"secret-named vendor configuration key", "com.apple.configuration.webcontent-filter.plugin", filter(`,"VendorConfig":{"Password":"` + secret + `"}`)},
		{"string under a boolean-exempt secret name", "com.apple.configuration.webcontent-filter.plugin", filter(`,"VendorConfig":{"OneTimeUserPassword":"` + secret + `"}`)},
		{"string under another boolean-exempt secret name", "com.apple.configuration.webcontent-filter.plugin", filter(`,"VendorConfig":{"Upstream":{"AllowPassword":"` + secret + `"}}`)},
		{"secret-named key deep in a vendor configuration", "com.apple.configuration.webcontent-filter.plugin", filter(`,"VendorConfig":{"Upstream":[{"ApiToken":"` + secret + `"}]}`)},
		{"secret-named provider configuration key", "com.apple.configuration.network.dns-proxy", []byte(`{"VisibleName":"Example DNS proxy","AppBundleIdentifier":"com.example.dnsproxy","ProviderConfiguration":{"ClientSecret":"` + secret + `"}}`)},
		{"undescribed DNS settings key", "com.apple.configuration.network.dns-settings", []byte(`{"VisibleName":"Example encrypted DNS","DNSSettings":{"DNSProtocol":"HTTPS","ServerURL":"https://dns.example.test/dns-query","Password":"` + secret + `"}}`)},
		{"API key in a vendor configuration", "com.apple.configuration.webcontent-filter.plugin", filter(`,"VendorConfig":{"Upstream":[{"ApiKey":"` + secret + `"}]}`)},
		{"access key in a vendor configuration", "com.apple.configuration.webcontent-filter.plugin", filter(`,"VendorConfig":{"AccessKey":"` + secret + `"}`)},
		{"API key in a provider configuration", "com.apple.configuration.network.dns-proxy", []byte(`{"VisibleName":"Example DNS proxy","AppBundleIdentifier":"com.example.dnsproxy","ProviderConfiguration":{"api_key":"` + secret + `"}}`)},
		{"access key in a provider configuration", "com.apple.configuration.network.dns-proxy", []byte(`{"VisibleName":"Example DNS proxy","AppBundleIdentifier":"com.example.dnsproxy","ProviderConfiguration":{"Storage":{"AccessKey":"` + secret + `"}}}`)},
		{"filter credential reference names a data asset", "com.apple.configuration.webcontent-filter.plugin", filter(`,"Authentication":{"CredentialsAssetReference":"com.example.network.data"}`)},
	}
	for index, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			before := operatorEffects(t, f.operatorFixture)
			request := OperatorSaveRequest{DeclarationClass: "configuration", DeclarationType: c.kind, Identifier: "com.example.network.refused-" + uuid.NewString(), Payload: c.payload, EnrolmentIDs: []string{f.enrolmentA.String()}}
			_, err := f.save(t, request, "network-refusal-"+strings.Repeat("x", index+1))
			if !errors.Is(err, ErrOperatorInvalidRequest) {
				t.Fatalf("save error = %v, want ErrOperatorInvalidRequest", err)
			}
			if strings.Contains(err.Error(), secret) {
				t.Fatal("the refusal echoes the credential")
			}
			requireOperatorEffectsUnchanged(t, f.operatorFixture, before)
		})
	}
}

func TestCredentialAssetSaveWithoutCustodyRollsBack(t *testing.T) {
	t.Parallel()
	f := newAccountCredentialFixture(t)
	before := operatorEffects(t, f.operatorFixture)
	f.service.WithHostedAssetCipher(nil)
	_, err := f.save(t, OperatorSaveRequest{
		DeclarationClass: "asset", DeclarationType: userPasswordAssetType,
		Identifier: "com.example.account.no-custody", Payload: []byte(`{}`),
		EnrolmentIDs: []string{f.user.String()}, Asset: credentialAsset(`{"UserName":"example","Password":"fixture"}`),
	}, "unavailable-custody-key-0001")
	if !errors.Is(err, ErrOperatorUnavailable) {
		t.Fatalf("credential save without custody = %v", err)
	}
	requireOperatorEffectsUnchanged(t, f.operatorFixture, before)
}

// guessableOperatorSaveFingerprint is what anyone who can read the receipt
// table could compute for a candidate password: every other input to the
// save fingerprint is stored beside it. It mirrors operatorSaveFingerprint
// with the credential bound by a plain SHA-256.
func guessableOperatorSaveFingerprint(t *testing.T, request OperatorSaveRequest, ids []string) []byte {
	t.Helper()
	digest := sha256.Sum256(request.Asset.Content)
	value, err := json.Marshal(struct {
		Operation                string   `json:"operation"`
		DeclarationID            string   `json:"declarationId"`
		Class                    string   `json:"class"`
		Type                     string   `json:"type"`
		Identifier               string   `json:"identifier"`
		Payload                  string   `json:"payload"`
		EnrolmentIDs             []string `json:"enrolmentIds"`
		AssetType                string   `json:"assetContentType"`
		AssetSHA256              string   `json:"assetSHA256"`
		DeadlineAcknowledgements []string `json:"deadlineAcknowledgements,omitempty"`
		DisplayName              string   `json:"displayName,omitempty"`
	}{"save", request.DeclarationID, request.DeclarationClass, request.DeclarationType, request.Identifier, base64.StdEncoding.EncodeToString(request.Payload), ids, request.Asset.ContentType, base64.RawStdEncoding.EncodeToString(digest[:]), nil, request.DisplayName})
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := operatorDigest("brewmdm.ddm.operator-request/v1", value)
	return fingerprint[:]
}

// The idempotency receipt of a credential asset save must not let a reader of
// mdm_declaration_operator_receipts test password guesses offline, and must
// keep its idempotency: the same key and bytes replay, other bytes conflict.
func TestCredentialAssetReceiptIsNotAPasswordVerifier(t *testing.T) {
	t.Parallel()
	f := newAccountCredentialFixture(t)
	ctx := context.Background()
	secret := "fixture-secret-" + uuid.NewString()
	request := OperatorSaveRequest{DeclarationClass: "asset", DeclarationType: "com.apple.asset.credential.userpassword", Identifier: "com.example.account.receipt-credential", Payload: []byte(`{}`), EnrolmentIDs: []string{f.user.String()}, Asset: credentialAsset(`{"UserName":"fixture-user","Password":"` + secret + `"}`)}
	const key = "credential-receipt-key-0001"
	first, err := f.service.Save(ctx, f.session, request, key)
	if err != nil {
		t.Fatal(err)
	}
	var stored []byte
	if err := f.harness.AdminPool().QueryRow(ctx, `SELECT request_fingerprint FROM mdm_declaration_operator_receipts WHERE operation='save' ORDER BY created_at DESC LIMIT 1`).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(stored, guessableOperatorSaveFingerprint(t, request, request.EnrolmentIDs)) {
		t.Fatal("the stored save fingerprint confirms the password from readable inputs alone")
	}
	replayed, err := f.service.Save(ctx, f.session, request, key)
	if err != nil || !bytes.Equal(replayed.Body, first.Body) {
		t.Fatalf("replay with the same key and bytes = %s, %v; want the first response", replayed.Body, err)
	}
	changed := request
	changed.Asset = credentialAsset(`{"UserName":"fixture-user","Password":"other-` + secret + `"}`)
	if _, err := f.service.Save(ctx, f.session, changed, key); !errors.Is(err, ErrOperatorConflict) {
		t.Fatalf("same key with other credential bytes error = %v, want ErrOperatorConflict", err)
	}
}
