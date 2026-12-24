package mdmreadsuite

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
)

const (
	mailType       = "com.apple.configuration.account.mail"
	mailIdentifier = "com.example.release-mail"
	mailIncoming   = "account.list.mail.incoming"
	mailOutgoing   = "account.list.mail.outgoing"
	mailSubscribe  = "com.apple.configuration.management.status-subscriptions"
	mailCapability = `"client-capabilities":{"supported-versions":["1.0.0"],"supported-features":{},"supported-payloads":{"declarations":{"activations":["` + activationType + `"],"configurations":["` + mailType + `","` + mailSubscribe + `"]},"status-items":["` + mailIncoming + `","` + mailOutgoing + `"]}}`
)

// Constructed from account.mail.yaml and the two account.list.mail status
// schemas and examples at Apple's 27.2 pin (9e7fdbe23990). The fixture
// uses an ephemeral test certificate and does not contact a device or server.
func TestMDMReleaseMailAuthoringDeliveryAndStatus(t *testing.T) {
	t.Parallel()
	const mailSettings = `"VisibleName":"Fixture mail","IncomingServer":{"ServerType":"IMAP","HostName":"imap.example.test","AuthenticationMethod":"None"},"OutgoingServer":{"HostName":"smtp.example.test","AuthenticationMethod":"None"}`
	const basePayload = `{` + mailSettings + `}`
	const withSMIME = `{"SMIME":{"Signing":{"Enabled":false}},` + mailSettings + `}`
	const activation = mailIdentifier + ".activation"
	const activationPayload = `{"StandardConfigurations":["` + mailIdentifier + `"]}`
	const incomingRecord = `{"identifier":"incoming-fixture","declaration-identifier":"` + mailIdentifier + `","hostname":"imap.example.test","is-mail-enabled":true}`
	const outgoingRecord = `{"identifier":"outgoing-fixture","declaration-identifier":"` + mailIdentifier + `","hostname":"smtp.example.test"}`
	const fullReport = `{"StatusItems":{"management":{` + mailCapability + `},"account":{"list":{"mail":{"incoming":[` + incomingRecord + `],"outgoing":[` + outgoingRecord + `]}}}},"Errors":[],"FullReport":true}`

	for _, platform := range []struct{ os, platform, family, payload string }{
		{"macOS", "macos", "Mac", basePayload},
		{"iOS", "ios", "iPhone", withSMIME},
	} {
		t.Run(platform.os, func(t *testing.T) {
			device := newManagementFixture(t)
			ctx := t.Context()
			exec := func(query string, args ...any) {
				t.Helper()
				if _, err := device.harness.MigrationPool().Exec(ctx, query, args...); err != nil {
					t.Fatal(err)
				}
			}
			exec(`UPDATE mdm_devices SET operating_system=$2, platform=$3, model_family=$4, os_version='27.2' WHERE device_channel_id=$1`, device.channel.DeviceChannelID, platform.os, platform.platform, platform.family)
			var endpoint string
			if platform.platform == "macos" {
				endpoint = releaseMailMacEndpoint(device, exec)
			}
			reader := newReleaseMailReader(t, device, endpoint)
			advertise := `{"StatusItems":{"management":{` + mailCapability + `}},"Errors":[]}`
			device.status(advertise)

			target := device
			if platform.platform == "macos" {
				before := releasePolicyManifest(t, device)
				if len(before.Declarations.Configurations) != 0 || len(before.Declarations.Activations) != 0 {
					t.Fatal("Mac system channel subscribed to user-scoped Mail status")
				}
				if status, _ := device.save("", "configuration", mailType, mailIdentifier, basePayload, "mail-wrong-channel"); status != http.StatusBadRequest {
					t.Fatalf("Mail authoring on Mac system channel = %d, want 400", status)
				}
				// The same capability and report as on the eligible channels do
				// not make volunteered Mail data valid on the Mac system channel.
				device.status(fullReport)
				wrong := reader(device)
				for _, name := range []string{mailIncoming, mailOutgoing} {
					assertReleaseMailItem(t, wrong, name, "unreported")
					if slices.ContainsFunc(wrong.StatusFacts, func(fact deviceread.MDMDeclarativeFact) bool { return fact.Source == name }) {
						t.Fatalf("Mac system channel projected a volunteered %s fact", name)
					}
				}
				target = newManagementUserChannel(t, device, "release-mail-user", exec)
				target.status(advertise)
				if status, _ := target.save("", "configuration", mailType, mailIdentifier, withSMIME, "mail-wrong-field"); status != http.StatusBadRequest {
					t.Fatalf("S/MIME authoring on eligible Mac user channel = %d, want 400", status)
				}
			}

			subscription := "com.brewmdm.status-subscriptions." + target.identity.enrolment.String()
			initial := releasePolicyManifest(t, target)
			requireReleasePolicyItem(t, target, initial.Declarations.Configurations, "configuration", subscription, mailSubscribe,
				`{"StatusItems":[{"Name":"`+mailIncoming+`"},{"Name":"`+mailOutgoing+`"}]}`)
			requireReleasePolicyItem(t, target, initial.Declarations.Activations, "activation", subscription+".activation", activationType,
				`{"StandardConfigurations":["`+subscription+`"]}`)
			id := target.mustSave("", "configuration", mailType, mailIdentifier, platform.payload, "mail-save")
			target.mustSave("", "activation", activationType, activation, activationPayload, "mail-activate")
			assigned := releasePolicyManifest(t, target)
			first := requireReleasePolicyItem(t, target, assigned.Declarations.Configurations, "configuration", mailIdentifier, mailType, platform.payload)
			requireReleasePolicyItem(t, target, assigned.Declarations.Activations, "activation", activation, activationType, activationPayload)
			if initial.DeclarationsToken == assigned.DeclarationsToken {
				t.Fatal("Mail assignment did not change the manifest token")
			}
			if target != device {
				result, err := device.engine.Serve(ctx, declarative.Request{
					SignerCertificateDER: device.signer, EnrolmentID: device.identity.enrolment,
					Channel: device.channel, Endpoint: "declaration/configuration/" + mailIdentifier,
				})
				if !errors.Is(err, declarative.ErrDeclarationNotFound) || len(result.Body) != 0 {
					t.Fatalf("Mac system channel fetched a user declaration: %d bytes, %v", len(result.Body), err)
				}
			}
			// Keep the same assignment and channel. This changes a label, not
			// the server settings that Apple says may recreate the account.
			revised := strings.Replace(platform.payload, "Fixture mail", "Revised fixture mail", 1)
			target.mustSave(id, "configuration", mailType, mailIdentifier, revised, "mail-revise")
			updated := releasePolicyManifest(t, target)
			second := requireReleasePolicyItem(t, target, updated.Declarations.Configurations, "configuration", mailIdentifier, mailType, revised)
			if first == second || assigned.DeclarationsToken == updated.DeclarationsToken {
				t.Fatal("Mail revision did not change the item and manifest tokens")
			}
			assertReleaseMailItem(t, reader(target), mailIncoming, "unreported")
			target.status(fullReport)
			observed := reader(target)
			incoming := releaseMailAccount{"incoming-fixture", "imap.example.test", mailIdentifier}
			outgoing := releaseMailAccount{"outgoing-fixture", "smtp.example.test", mailIdentifier}
			assertReleaseMailItem(t, observed, mailIncoming, "reported", incoming)
			assertReleaseMailItem(t, observed, mailOutgoing, "reported", outgoing)
			if target != device {
				for _, path := range []string{mailIncoming + "[incoming-fixture]", mailOutgoing + "[outgoing-fixture]"} {
					if !slices.ContainsFunc(observed.StatusFacts, func(fact deviceread.MDMDeclarativeFact) bool { return fact.Path == path }) {
						t.Fatalf("Mac user channel omitted the reported fact %s", path)
					}
				}
			}
			target.status(`{"StatusItems":{"account":{"list":{"mail":{"incoming":[{"identifier":"incoming-fixture","_removed":true}]}}}},"Errors":[]}`)
			partial := reader(target)
			assertReleaseMailItem(t, partial, mailIncoming, "reported")
			assertReleaseMailItem(t, partial, mailOutgoing, "reported", outgoing)
		})
	}
}

func newManagementUserChannel(t *testing.T, device *managementFixture, userChannel string, exec func(string, ...any)) *managementFixture {
	t.Helper()
	user := *device
	user.identity.enrolment = uuid.New()
	user.channel.Type = "user"
	user.channel.UserChannelID = userChannel
	user.channel.NormalisedID = device.channel.DeviceChannelID + ":" + userChannel
	exec(`INSERT INTO mdm_users(user_channel_id,device_channel_id) VALUES($1,$2)`, userChannel, user.channel.DeviceChannelID)
	exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,user_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally,supervised) VALUES($1,$2,$3,$4,'user','com.example.fixture','magic','aa',true,1,true)`, user.identity.enrolment, user.channel.NormalisedID, user.channel.DeviceChannelID, userChannel)
	if err := user.engine.Enable(t.Context(), user.identity.enrolment, user.identity.session.UserID); err != nil {
		t.Fatal(err)
	}
	return &user
}

func newReleaseMailReader(t *testing.T, f *managementFixture, endpoint string) func(*managementFixture) deviceread.MDMDeclarativeChannel {
	t.Helper()
	pool := f.harness.ApplicationPool()
	service, err := deviceread.NewService(pool, deviceread.ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	if err := httpapi.MountMDMDeviceRoutes(router, httpapi.MDMDeviceRoutesConfig{Sessions: auth.NewStore(pool), Service: service, ExpectedOrigin: ownerEnrollmentTestOrigin, ResponseBytes: 1 << 20}); err != nil {
		t.Fatal(err)
	}
	return func(target *managementFixture) deviceread.MDMDeclarativeChannel {
		t.Helper()
		request := mountedSyncRequest(f.identity)
		request.Method, request.URL.Path = http.MethodGet, "/api/v1/devices/"+endpoint+"/mdm"
		if endpoint == "" {
			request.URL.Path = "/api/v1/mdm/enrolments/" + target.identity.enrolment.String()
		}
		request.Body, request.ContentLength = http.NoBody, 0
		request.Header.Del("Content-Type")
		request.Header.Del("Idempotency-Key")
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Fatalf("MDM read = %d %s", response.Code, response.Body)
		}
		if endpoint == "" {
			var body deviceread.EnrolmentDetail
			if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil || body.Enrolment.EnrolmentID != target.identity.enrolment.String() {
				t.Fatalf("wrong iPhone enrolment in read: %v, %s", err, response.Body)
			}
			return deviceread.MDMDeclarativeChannel{Channel: "device", DeviceFacts: body.DeviceFacts}
		}
		var body deviceread.Device
		if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		for _, channel := range body.MDM.Declarative.Channels {
			if channel.EnrolmentID == target.identity.enrolment.String() && channel.Channel == target.channel.Type {
				return channel
			}
		}
		t.Fatalf("device read omitted the %s channel", target.channel.Type)
		return deviceread.MDMDeclarativeChannel{}
	}
}

type releaseMailAccount struct {
	Identifier string `json:"identifier"`
	Host       string `json:"hostname"`
	DeclaredBy string `json:"declaration-identifier"`
}

func assertReleaseMailItem(t *testing.T, channel deviceread.MDMDeclarativeChannel, name, state string, accounts ...releaseMailAccount) {
	t.Helper()
	for _, item := range channel.DeviceFacts.Items {
		if item.StatusItem != name {
			continue
		}
		if item.Kind != "accounts" || item.State != state {
			t.Fatalf("%s channel %s typed state = %s, want %s", channel.Channel, name, item.State, state)
		}
		if state == "unreported" {
			if item.ReportID != nil || item.ObservedAt != nil || string(item.Value) != "null" {
				t.Fatalf("unreported %s has a projected value or provenance", name)
			}
			return
		}
		var rows []releaseMailAccount
		if json.Unmarshal(item.Value, &rows) != nil || rows == nil || item.ReportID == nil || item.ObservedAt == nil {
			t.Fatalf("%s lacks typed list evidence or report provenance: %+v", name, item)
		}
		if !slices.Equal(accounts, rows) {
			t.Fatalf("%s has unexpected accounts: %s", name, item.Value)
		}
		return
	}
	t.Fatalf("%s is missing from the %s channel read", name, channel.Channel)
}

func releaseMailMacEndpoint(device *managementFixture, exec func(string, ...any)) string {
	endpoint := uuid.NewString()
	exec(`INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix) VALUES($1,'Mail fixture','test','active',clock_timestamp(),$2,'macos','/opt/homebrew')`, endpoint, device.identity.session.UserID)
	evidence := []byte(`{"basis":"complete-current-tuple","tuple":"complete"}`)
	digest := sha256.Sum256(evidence)
	exec(`INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at) VALUES($1,$2,$3,'high','high',$4::jsonb,$5,clock_timestamp())`, uuid.New(), device.channel.DeviceChannelID, endpoint, string(evidence), digest[:])
	return endpoint
}

// Synthetic account.list.exchange status from the 27.3 release (4247d808).
func TestMDMReleaseExchangeStatusInMountedDeviceView(t *testing.T) {
	t.Parallel()
	device := newManagementFixture(t)
	exec := func(query string, args ...any) {
		t.Helper()
		if _, err := device.harness.MigrationPool().Exec(t.Context(), query, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`UPDATE mdm_devices SET operating_system='macOS', platform='macos', model_family='Mac', os_version='27.2' WHERE device_channel_id=$1`, device.channel.DeviceChannelID)
	reader := newReleaseMailReader(t, device, releaseMailMacEndpoint(device, exec))
	user := newManagementUserChannel(t, device, "release-exchange-user", exec)
	read := func() map[string]json.RawMessage {
		t.Helper()
		for _, fact := range reader(user).StatusFacts {
			if fact.Path == "account.list.exchange[exchange-fixture]" {
				var account map[string]json.RawMessage
				if err := json.Unmarshal(fact.Value, &account); err != nil {
					t.Fatal(err)
				}
				return account
			}
		}
		return nil
	}
	user.status(`{"StatusItems":{"account.list.exchange":[{"identifier":"exchange-fixture","protocol-type":"EWS","graph-support":"supported","graph-migration-state":{"mail":"converting","contacts":"eligible"}}]},"Errors":[]}`)
	if row := read(); string(row["identifier"]) != `"exchange-fixture"` || row["protocol-type"] != nil || row["graph-support"] != nil || row["graph-migration-state"] != nil {
		t.Fatalf("27.2 Exchange account shape: %s", row)
	}
	device.status(`{"StatusItems":{"device.operating-system.version":"27.3"},"Errors":[]}`)
	if row := read(); string(row["protocol-type"]) != `"EWS"` || string(row["graph-support"]) != `"supported"` || string(row["graph-migration-state"]) != `{"contacts":"eligible","mail":"converting"}` {
		t.Fatalf("27.3 Exchange status without a build: %s", row)
	}
	user.status(`{"StatusItems":{"account.list.exchange":[{"identifier":"exchange-fixture","protocol-type":"Graph","graph-migration-state":{"mail":"failed","other":"migrated"}}]},"Errors":[]}`)
	if row := read(); string(row["protocol-type"]) != `"Graph"` || row["graph-support"] != nil || string(row["graph-migration-state"]) != `{"mail":"failed","other":"migrated"}` {
		t.Fatalf("incremental Exchange migration status: %s", row)
	}
	user.status(`{"StatusItems":{"account.list.exchange":[{"identifier":"exchange-fixture","_removed":true}]},"Errors":[]}`)
	if row := read(); row != nil {
		t.Fatalf("removed Exchange account still visible: %s", row)
	}
}
