package httpapi

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/policy"
	"github.com/m7kni/brewmdm-control-plane/internal/policyack"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
	protocol "github.com/m7kni/brewmdm-protocol/go/protocol"
)

const localWritesSettingsPath = "/api/v1/settings/runtime"
const localWritesSettingsKey = "homebrew.allowLocalWrites"

func TestAuthenticatedHTTPV6LocalHomebrewWritesFollowFleetSetting(t *testing.T) {
	t.Parallel()
	f := newVersionLockReaderHTTPFixture(t)
	const origin = "https://control.example.test"
	app := f.h.ApplicationPool()
	if err := MountRuntimeSettingsRoutes(f.router, RuntimeSettingsRoutesConfig{
		Sessions: auth.NewStore(app), Service: runtimesettings.NewStore(app, runtimesettings.Shipped),
		Features: func(context.Context) []runtimesettings.FeatureStatus { return nil }, ExpectedOrigin: origin,
	}); err != nil {
		t.Fatal(err)
	}
	browserCredentials := func(actor auth.Session) auth.SessionCredentials {
		t.Helper()
		credentials, err := auth.NewSessionCredentials(auth.GeneralSession, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		token := profileRemovalHTTPDigest("brewmdm.session-token/v1", credentials.SessionToken)
		csrf := profileRemovalHTTPDigest("brewmdm.session-csrf/v1", credentials.CSRFToken)
		if _, err := app.Exec(t.Context(), `UPDATE sessions SET token_digest=$2,csrf_digest=$3 WHERE id=$1`, actor.ID, token[:], csrf[:]); err != nil {
			t.Fatal(err)
		}
		return credentials
	}
	owner := browserCredentials(f.owner)
	settings := func(credentials auth.SessionCredentials, method, suffix, body string, want int) []byte {
		t.Helper()
		request := httptest.NewRequest(method, localWritesSettingsPath+suffix, strings.NewReader(body))
		addBrowserSessionCredentials(request, credentials.SessionToken, credentials.CSRFToken)
		request.Header.Set("Sec-Fetch-Site", "same-origin")
		request.Header.Set("Sec-Fetch-Mode", "cors")
		if method == http.MethodPut {
			request.Header.Set("Origin", origin)
			request.Header.Set("Content-Type", "application/json")
		}
		response := httptest.NewRecorder()
		f.router.ServeHTTP(response, request)
		if response.Code != want {
			t.Fatalf("settings %s %s status %d, want %d: %s", method, suffix, response.Code, want, response.Body.String())
		}
		return response.Body.Bytes()
	}
	readSetting := func(wantValue string, wantRevision int64, followsDefault, invalid bool) {
		t.Helper()
		var read runtimeSettingsReadResponse
		if err := json.Unmarshal(settings(owner, http.MethodGet, "", "", http.StatusOK), &read); err != nil {
			t.Fatal(err)
		}
		for _, got := range read.Settings {
			if got.Key == localWritesSettingsKey {
				if string(got.Value) != wantValue || got.Revision != wantRevision || got.FollowsDefault != followsDefault || got.SavedValueIgnored != invalid {
					t.Fatalf("fleet setting state = %s, revision %d, follows default %t, invalid %t", got.Value, got.Revision, got.FollowsDefault, got.SavedValueIgnored)
				}
				return
			}
		}
		t.Fatal("local Homebrew write setting is not available through the Settings route")
	}
	readSetting("true", 0, true, false)

	material := sha256.Sum256([]byte("local writes HTTP fixture wrapping material"))
	keys, err := policy.NewStaticWrappingKeyProvider(1, material[:])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.MigrationPool().Exec(t.Context(), `UPDATE brewmdm_instance_identity SET public_origin=$1 WHERE singleton`, origin); err != nil {
		t.Fatal(err)
	}
	service := policy.NewService(app, keys, audit.NewPostgresAppender())
	authority := NewAgentSessionAuthorizer(app)
	if err := MountAgentWaveTwoRoutes(f.router, AgentWaveTwoRoutesConfig{
		Authority: authority, Policy: service, Inventory: NewAgentInventoryHTTPService(nil), Compliance: NewAgentComplianceHTTPService(nil),
	}); err != nil {
		t.Fatal(err)
	}
	if err := MountPolicyAcknowledgementRoutes(f.router, PolicyAcknowledgementRoutesConfig{Authority: authority, Service: policyack.NewService(app)}); err != nil {
		t.Fatal(err)
	}
	oldReaders := []string{deviceauthv2.UpgradeSafetyReaderCapabilityV1, deviceauthv2.VersionCeilingsEnforcementCapabilityV1}
	readers := append([]string{deviceauthv2.LocalHomebrewWritesReaderCapabilityV1}, oldReaders...)
	legacy := f.session(t, "local-writes-older", deviceauthv2.ReaderCapabilityCandidateSchemaIDV2, oldReaders)
	capable := f.session(t, "local-writes-v9", deviceauthv2.ReaderCapabilityCandidateSchemaIDV6, readers)
	fetch := func(credential string, want int) []byte {
		t.Helper()
		request := httptest.NewRequest(http.MethodGet, "/agent/v1/policy/effective", nil)
		request.Header.Set("Authorization", "Bearer "+credential)
		response := httptest.NewRecorder()
		f.router.ServeHTTP(response, request)
		if response.Code != want {
			t.Fatalf("effective policy status = %d, want %d: %s", response.Code, want, response.Body.String())
		}
		return response.Body.Bytes()
	}
	root := func() string {
		t.Helper()
		var key []byte
		if err := app.QueryRow(t.Context(), `SELECT roots.public_key FROM policy_signing_roots roots JOIN policy_state state ON state.active_signing_epoch=roots.epoch`).Scan(&key); err != nil {
			t.Fatal(err)
		}
		return base64.RawURLEncoding.EncodeToString(key)
	}
	reference := protocol.EffectivePolicyBundleV2PackageReference{Kind: protocol.EffectivePolicyBundleV2PackageReferenceKindFormula, Identity: "homebrew/core/hello"}
	ceiling := protocol.VersionCeilingV1{Package: reference, MaximumVersion: "2.12.3"}
	open := protocol.EffectivePolicySectionV2{Admission: protocol.EffectivePolicyAdmissionV2Open}
	safety := protocol.EffectivePolicyBundleV2UpgradeSafety{
		QuietHours: protocol.EffectivePolicyBundleV2UpgradeSafetyQuietHours{StartMinute: 0, EndMinute: 0, TimeZone: "Etc/UTC"},
		Packages: []protocol.EffectivePolicyBundleV2UpgradeSafetyPackage{{
			Package: reference, TargetVersion: ceiling.MaximumVersion, UpgradeRequirementID: uuid.NewString(),
			BlockingBehavior:  protocol.EffectivePolicyBundleV2UpgradeSafetyPackageBlockingBehaviorDefer,
			BlockingProcesses: []protocol.EffectivePolicyBundleV2UpgradeSafetyBlockingProcess{{Kind: "bundle-identifier", Value: "com.example.Hello"}},
		}},
	}
	publish := func(scope bool) uint64 {
		t.Helper()
		// A scoped package rule makes accidental substitution of the fleet baseline observable.
		formulae := open
		if scope {
			formulae.Required = []string{reference.Identity}
		}
		input, err := policy.NewAuthoringInputWithUpgradeSafety(formulae, open, &[]string{}, nil, nil, nil, &safety)
		if err != nil {
			t.Fatal(err)
		}
		input, err = input.WithVersionCeilings([]protocol.VersionCeilingV1{ceiling})
		if err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256(fmt.Appendf(nil, "local write HTTP fixture scoped=%t", scope))
		request, err := policy.NewActivationRequest(f.owner.UserID, f.owner.ID, 0, digest[:], digest[:], input)
		if err != nil {
			t.Fatal(err)
		}
		var receipt policy.ActivationReceipt
		if scope {
			scoped, buildErr := policy.NewScopedActivationRequest(request, policy.Selector{Kind: policy.SelectorDevice, DeviceID: f.deviceID})
			if buildErr != nil {
				t.Fatal(buildErr)
			}
			receipt, err = service.ActivateScoped(t.Context(), scoped)
		} else {
			receipt, err = service.Activate(t.Context(), request)
		}
		if err != nil {
			t.Fatal(err)
		}
		return receipt.Revision
	}
	checkV9 := func(raw []byte, baseline uint64, denied bool, required []string) protocol.EffectivePolicyBundleV9 {
		t.Helper()
		bundle, err := protocol.DecodeEffectivePolicyTransportV9(raw, readers)
		if err != nil || len(bundle.Signatures) != 1 || bundle.BaselineRevision != baseline || bundle.DeviceID != f.deviceID {
			t.Fatalf("policy was not v9 for the selected baseline and device: %v", err)
		}
		if valid, err := protocol.VerifyEffectivePolicySignatureV9(root(), bundle.Signatures[0].Signature, bundle, readers); err != nil || !valid {
			t.Fatalf("invalid v9 signature: %v", err)
		}
		if denied && (bundle.Payload.LocalHomebrewWrites == nil || *bundle.Payload.LocalHomebrewWrites != protocol.LocalHomebrewWritesDenyV1) ||
			!denied && bundle.Payload.LocalHomebrewWrites != nil {
			t.Fatalf("v9 term did not reflect the configured state (denied=%t)", denied)
		}
		gotSafety := bundle.Payload.UpgradeSafety
		if !slices.Equal(bundle.Payload.Formulae.Required, required) || !slices.Equal(bundle.Payload.VersionCeilings, []protocol.VersionCeilingV1{ceiling}) ||
			bundle.Payload.ForbiddenLicences == nil || len(bundle.Payload.ForbiddenLicences) != 0 ||
			gotSafety == nil || len(gotSafety.Packages) != 1 || gotSafety.Packages[0].UpgradeRequirementID != safety.Packages[0].UpgradeRequirementID {
			t.Fatal("v9 policy changed the selected package or independently negotiated terms")
		}
		if _, err := protocol.DecodeEffectivePolicyTransportV9(raw, oldReaders); err == nil {
			t.Fatal("v9 accepted without the authenticated local writes reader, even with the other capabilities")
		}
		return bundle
	}
	fleet := publish(false)
	initial := checkV9(fetch(capable, http.StatusOK), fleet, false, nil)
	oldBefore := fetch(legacy, http.StatusOK)
	path := "/" + localWritesSettingsKey
	operator := seedAPITokenBrowserSession(t.Context(), t, f.h, authz.Operator)
	deny := `{"value":false,"expectedRevision":0}`
	settings(browserCredentials(operator), http.MethodPut, path, deny, http.StatusForbidden)
	settings(owner, http.MethodPut, path, `{"value":"deny","expectedRevision":0}`, http.StatusBadRequest)
	settings(owner, http.MethodPut, path, deny, http.StatusOK)
	settings(owner, http.MethodPut, path, `{"reset":true,"expectedRevision":0}`, http.StatusConflict)
	readSetting("false", 1, false, false)
	oldAfter := fetch(legacy, http.StatusOK)
	if !bytes.Equal(oldBefore, oldAfter) {
		t.Fatal("the fleet setting changed the previous reader's signed head")
	}
	older, err := protocol.DecodeEffectivePolicyTransportV4(oldAfter, oldReaders)
	if err != nil || !slices.Equal(older.Payload.VersionCeilings, []protocol.VersionCeilingV1{ceiling}) || older.Payload.UpgradeSafety == nil {
		t.Fatalf("older policy lost its own negotiated terms: %v", err)
	}
	fleetDeny := checkV9(fetch(capable, http.StatusOK), fleet, true, nil)
	if fleetDeny.EffectiveRevision <= initial.EffectiveRevision {
		t.Fatal("fleet deny did not advance the signed revision")
	}

	scoped := publish(true)
	deniedBytes := fetch(capable, http.StatusOK)
	denied := checkV9(deniedBytes, scoped, true, []string{reference.Identity})
	if denied.EffectiveRevision <= fleetDeny.EffectiveRevision || !bytes.Equal(deniedBytes, fetch(capable, http.StatusOK)) {
		t.Fatal("scoped policy did not advance once and stay stable")
	}
	// A malformed saved value must not be read as the shipped allow, even
	// while a valid signed head exists. Restore the fixture before real reset.
	setStored := func(raw string) {
		t.Helper()
		tag, err := app.Exec(t.Context(), `UPDATE runtime_settings SET value=$1::jsonb WHERE key=$2`, raw, localWritesSettingsKey)
		if err != nil || tag.RowsAffected() != 1 {
			t.Fatalf("set fixture value: %v", err)
		}
	}
	setStored(`"invalid"`)
	readSetting("true", 1, false, true)
	fetch(capable, http.StatusServiceUnavailable)
	setStored(`false`)
	if !bytes.Equal(deniedBytes, fetch(capable, http.StatusOK)) {
		t.Fatal("an unreadable setting changed the signed head")
	}
	acknowledgeLocalWritesPolicy(t, f, capable, readers, denied, http.StatusOK)
	settings(owner, http.MethodPut, path, `{"reset":true,"expectedRevision":1}`, http.StatusOK)
	readSetting("true", 2, true, false)
	resetBytes := fetch(capable, http.StatusOK)
	reset := checkV9(resetBytes, scoped, false, []string{reference.Identity})
	if reset.EffectiveRevision <= denied.EffectiveRevision || !bytes.Equal(resetBytes, fetch(capable, http.StatusOK)) {
		t.Fatal("reset did not replace the denial with a newer, stable signed omission")
	}
	acknowledgeLocalWritesPolicy(t, f, capable, readers, reset, http.StatusOK)
	reset.EffectiveRevision++
	acknowledgeLocalWritesPolicy(t, f, capable, readers, reset, http.StatusConflict)

	var history runtimeSettingsHistoryResponse
	if err := json.Unmarshal(settings(owner, http.MethodGet, path+"/history", "", http.StatusOK), &history); err != nil {
		t.Fatal(err)
	}
	if history.Key != localWritesSettingsKey || len(history.Entries) != 2 {
		t.Fatalf("refused writes were audited as changes, or accepted changes are missing: %v", history)
	}
	for index, entry := range history.Entries {
		reset := index == 0
		if entry.ActorUserID != f.owner.UserID || entry.Revision != int64(2-index) || string(entry.Before) != fmt.Sprint(!reset) || string(entry.After) != fmt.Sprint(reset) || entry.AfterFollowsDefault != reset {
			t.Fatalf("incorrect revisioned settings history: %+v", entry)
		}
	}
}

func acknowledgeLocalWritesPolicy(t *testing.T, f versionLockReaderHTTPFixture, token string, readers []string, bundle protocol.EffectivePolicyBundleV9, want int) {
	t.Helper()
	id := uuid.NewString()
	body := fmt.Sprintf(`{"schemaId":"urn:brewmdm:protocol:policy-application-acknowledgement:v1","protocolVersion":1,"acknowledgementId":%q,"effectiveRevision":%d,"outcome":"applied","occurredAt":"2026-08-12T10:15:30Z"}`, id, bundle.EffectiveRevision)
	request := httptest.NewRequest(http.MethodPost, "/agent/v1/policy/application-acknowledgements", strings.NewReader(body))
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	f.router.ServeHTTP(response, request)
	if response.Code != want {
		t.Fatalf("acknowledgement response = %d, want %d: %s", response.Code, want, response.Body.String())
	}
	if want != http.StatusOK {
		return
	}
	// The existing acknowledgement wire names the delivered revision, not a
	// digest field. That immutable revision must resolve to the exact v9 identity.
	preimage, err := protocol.BuildEffectivePolicySignedBytesV9(bundle, readers)
	if err != nil {
		t.Fatal(err)
	}
	signatures, err := json.Marshal(bundle.Signatures)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(append(preimage, signatures...))
	var stored []byte
	if err := f.h.ApplicationPool().QueryRow(t.Context(), `SELECT bundle.authenticated_envelope_digest FROM policy_application_acknowledgements ack
JOIN policy_effective_bundles bundle ON bundle.device_id=ack.endpoint_id AND bundle.effective_revision=ack.effective_revision
WHERE ack.acknowledgement_id=$1 AND ack.endpoint_id=$2 AND ack.effective_revision=$3 AND ack.outcome='applied'`, id, f.deviceID, bundle.EffectiveRevision).Scan(&stored); err != nil || !bytes.Equal(stored, digest[:]) {
		t.Fatalf("applied acknowledgement did not resolve to the delivered v9 identity: %v", err)
	}
}
