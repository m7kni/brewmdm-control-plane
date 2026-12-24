package mdmreadsuite

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/checkin"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
	"github.com/micromdm/nanomdm/mdm"
	"github.com/micromdm/plist"
)

// The mounted GET must expose accepted current-generation package evidence,
// rather than infer installation from the delivery's requested version or ACK.
func TestMDMAgentPackageStatusAuthenticatedGET(t *testing.T) {
	t.Parallel()
	f := newAgentRouteFixture(t, "owner")
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := f.h.MigrationPool().Exec(f.ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	response := f.post(agentRoutePath, agentRouteBody(), nil)
	var delivery appinstall.AgentDelivery
	if response.Code != http.StatusAccepted || json.Unmarshal(response.Body.Bytes(), &delivery) != nil || delivery.DeclarationID == nil {
		t.Fatalf("delivery status=%d body=%s", response.Code, response.Body)
	}
	var identifier string
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT identifier FROM mdm_declarations WHERE id=$1`, *delivery.DeclarationID).Scan(&identifier); err != nil {
		t.Fatal(err)
	}
	device := uuid.NewString()
	exec(`INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix) VALUES($1,'Agent status fixture','test','active',clock_timestamp(),$2,'macos','/opt/homebrew')`, device, f.session.UserID)
	// Synthetic attributed correlation uses the same canonical evidence contract as the real writer.
	evidence := []byte(`{"basis":"complete-current-tuple","tuple":"complete"}`)
	evidenceDigest := sha256.Sum256(evidence)
	exec(`INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at) VALUES($1,'agent-route-device',$2,'high','high',$3::jsonb,$4,clock_timestamp())`, uuid.New(), device, string(evidence), evidenceDigest[:])
	service, err := deviceread.NewService(f.h.ApplicationPool(), deviceread.ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	if err := httpapi.MountMDMDeviceRoutes(router, httpapi.MDMDeviceRoutesConfig{Sessions: auth.NewStore(f.h.ApplicationPool()), Service: service, ExpectedOrigin: ownerEnrollmentTestOrigin, ResponseBytes: 1 << 20}); err != nil {
		t.Fatal(err)
	}
	get := func(authenticated bool) *httptest.ResponseRecorder {
		t.Helper()
		request := ownerLogRequestWithCredentials(http.MethodGet, "/api/v1/devices/"+device+"/mdm", nil, f.token, f.csrf)
		request.Header.Set("Sec-Fetch-Site", "same-origin")
		request.Header.Set("Sec-Fetch-Mode", "cors")
		if !authenticated {
			request.Header.Del("X-CSRF-Token")
		}
		recorder := httptest.NewRecorder()
		router.ServeHTTP(recorder, request)
		return recorder
	}
	if got := get(false); got.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status=%d", got.Code)
	}
	read := func() appinstall.AgentPackageStatus {
		t.Helper()
		got := get(true)
		if got.Code != http.StatusOK || got.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("GET status=%d body=%s", got.Code, got.Body)
		}
		var body deviceread.Device
		if err := json.Unmarshal(got.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		if body.MDM.Status != "observed" || body.MDM.FileVault == nil || len(body.MDM.Declarative.Channels) != 1 || len(body.MDM.Declarative.Channels[0].AgentPackages) != 1 {
			t.Fatalf("missing mounted package/FileVault response: %s", got.Body)
		}
		return body.MDM.Declarative.Channels[0].AgentPackages[0]
	}
	if got := read(); got.DeclaredVersion != "2.0" || got.Observation != "unknown" || got.InstalledVersion != nil {
		t.Fatalf("intent became installation: %+v", got)
	}
	deviceRequest := agentPackageDeviceRequest(t, f)
	reportAgentPackage(t, deviceRequest, identifier, "installed", "1.0")
	got := read()
	if got.DeclaredVersion != "2.0" || got.Observation != "observed" || !got.IntentCurrent || got.InstalledVersion == nil || *got.InstalledVersion != "1.0" || got.PackageIdentifier == nil || *got.PackageIdentifier != "com.example.actual-receipt" || got.ReportID == nil || got.ObservedAt == nil {
		t.Fatalf("accepted version mismatch lost: %+v", got)
	}
	if err := checkin.NewPostgresService(f.h.ApplicationPool(), nil).Authenticate(f.ctx, &mdm.Authenticate{Enrollment: mdm.Enrollment{UDID: "agent-route-device"}}); err != nil {
		t.Fatal(err)
	}
	if got := read(); got.DeclaredVersion != "2.0" || got.IntentCurrent || got.IntentState != "historical" || got.Observation != "unknown" || got.InstalledVersion != nil || got.ReportID != nil || got.ObservedAt != nil {
		t.Fatalf("reauthentication reused installation: %+v", got)
	}
}

func agentPackageDeviceRequest(t *testing.T, f agentRouteFixture) func(string, []byte) (declarative.Response, error) {
	t.Helper()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := f.h.MigrationPool().Exec(f.ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	// Synthetic issuance lets the real device path verify the signer.
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	signer, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(signer)
	challenge := sha256.Sum256(append([]byte("fixture issued profile:"), signer...))
	exec(`INSERT INTO mdm_scep_challenges(digest,expires_at,consumed_at) VALUES($1,clock_timestamp()+interval '1 hour',clock_timestamp())`, challenge[:])
	exec(`INSERT INTO mdm_issued_profile_rights(challenge_sha256,rights_mask) VALUES($1,8191)`, challenge[:])
	exec(`INSERT INTO mdm_scep_identities(certificate_sha256,certificate_der,device_channel_id,expires_at) VALUES($1,$2,'agent-route-device',clock_timestamp()+interval '1 hour')`, digest[:], signer)
	exec(`INSERT INTO mdm_issued_profile_identities(certificate_sha256,challenge_sha256) VALUES($1,$2)`, digest[:], challenge[:])
	exec(`INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256) VALUES('agent-route-device',$1)`, digest[:])
	engine := declarative.NewPostgresEngine(f.h.ApplicationPool(), false).WithStatusSubscriptionsEnabled(true)
	return func(endpoint string, data []byte) (declarative.Response, error) {
		return engine.Serve(f.ctx, declarative.Request{EnrolmentID: uuid.MustParse(agentRouteEnrolment), Channel: mdmboundary.EnrolmentChannel{NormalisedID: "agent-route-device", DeviceChannelID: "agent-route-device", Type: "device"}, SignerCertificateDER: signer, RequireIssuedIdentity: true, Endpoint: endpoint, Data: data})
	}
}

func reportAgentPackage(t *testing.T, device func(string, []byte) (declarative.Response, error), identifier, state, version string) {
	t.Helper()
	// A full report replaces the raw capability fact too. Keep the same
	// advertised capabilities in the signed report so replacement is eligible.
	payload, err := json.Marshal(map[string]any{"FullReport": true, "Errors": []any{}, "StatusItems": map[string]any{
		"management.client-capabilities": json.RawMessage(`{"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"configurations":["com.apple.configuration.package"]}}}`),
		"package.list":                   []any{map[string]any{"identifier": "com.example.actual-receipt", "declaration-identifier": identifier, "version": version, "state": state}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := device("status", payload); err != nil {
		t.Fatal(err)
	}
}

func TestMDMAgentPackageReplacementRequiresDDMWithPredecessor(t *testing.T) {
	t.Parallel()
	f := newAgentRouteFixture(t, "owner")
	body := agentRouteBody()
	withKey := func(r *http.Request) { r.Header.Set("Idempotency-Key", "fixture-prior-delivery-key") }
	first := f.post(agentRoutePath, body, withKey)
	if first.Code != http.StatusAccepted {
		t.Fatalf("first delivery = %d %s", first.Code, first.Body)
	}
	if _, err := f.h.MigrationPool().Exec(f.ctx, `DELETE FROM mdm_enrolment_declarative_state WHERE enrolment_id=$1`, agentRouteEnrolment); err != nil {
		t.Fatal(err)
	}
	response := f.post(agentRoutePath, body, nil)
	var refusal struct {
		Cause     string `json:"cause"`
		Retryable *bool  `json:"retryable"`
	}
	if response.Code != http.StatusConflict || json.Unmarshal(response.Body.Bytes(), &refusal) != nil || refusal.Retryable == nil || *refusal.Retryable || !strings.Contains(refusal.Cause, "Declarative management is not enabled") {
		t.Fatalf("predecessor-present DDM refusal = %d %s", response.Code, response.Body)
	}
	if replay := f.post(agentRoutePath, body, withKey); replay.Code != http.StatusAccepted || replay.Body.String() != first.Body.String() {
		t.Fatalf("exact replay did not precede DDM eligibility: %d %s", replay.Code, replay.Body)
	}
	if agent, enterprise, command := f.effects(t); agent != 1 || enterprise != 0 || command != 0 {
		t.Fatalf("DDM refusal and replay left effects: %d %d %d", agent, enterprise, command)
	}
}

func TestMDMAgentPackageReplacementAfterFailedInstall(t *testing.T) {
	t.Parallel()
	f := newAgentRouteFixture(t, "owner")
	post := func(body, key string) *httptest.ResponseRecorder {
		return f.post(agentRoutePath, body, func(r *http.Request) { r.Header.Set("Idempotency-Key", key) })
	}
	firstBody, firstKey := agentRouteBody(), "fixture-first-delivery-key"
	first := post(firstBody, firstKey)
	var prior appinstall.AgentDelivery
	if first.Code != http.StatusAccepted || json.Unmarshal(first.Body.Bytes(), &prior) != nil || prior.DeclarationID == nil {
		t.Fatalf("first delivery = %d %s", first.Code, first.Body)
	}
	oldIdentifier := "app.brewmdm.agent-package." + prior.ID
	other := readAgentReceipt(t, post(strings.Replace(firstBody, prior.BundleIdentifier, "com.example.unrelated", 1), "fixture-unrelated-delivery-key"))
	otherIdentifier := "app.brewmdm.agent-package." + other.ID
	device := agentPackageDeviceRequest(t, f)
	read := newAgentEnrolmentReader(t, f)
	reportAgentPackage(t, device, oldIdentifier, "failed", "2.0")
	if row := readAgentRow(t, read(), prior.ID); row.PackageState == nil || *row.PackageState != "failed" || row.ReportID == nil {
		t.Fatalf("initial signed failure missing: %+v", row)
	}
	oldDigest := sha256.Sum256([]byte("operator asserted bytes"))
	newDigest := sha256.Sum256([]byte("different fixture package bytes"))
	newBody := strings.NewReplacer("2.0", "3.0", "operator-chosen.pkg", "replacement.pkg", fmt.Sprintf("%x", oldDigest), fmt.Sprintf("%x", newDigest)).Replace(firstBody)
	secondKey := "fixture-second-delivery-key"
	initial := agentWireManifest(t, device)
	oldConfig := agentWireItem(t, initial.Declarations.Configurations, oldIdentifier)
	otherConfig := agentWireItem(t, initial.Declarations.Configurations, otherIdentifier)
	otherActivation := agentWireItem(t, initial.Declarations.Activations, otherIdentifier+".activation")
	oldManifest := readPackageManifest(t, f, prior, oldDigest, "operator-chosen.pkg")

	before := agentReplacementEffects(t, f)
	exec := func(sql string) {
		t.Helper()
		if _, err := f.h.MigrationPool().Exec(f.ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	exec(`CREATE FUNCTION test_replacement_insert_failure() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'fixture replacement insert failure'; END $$;
 CREATE TRIGGER test_replacement_insert_failure BEFORE INSERT ON mdm_agent_package_deliveries FOR EACH ROW EXECUTE FUNCTION test_replacement_insert_failure()`)
	if refused := post(newBody, secondKey); refused.Code != http.StatusServiceUnavailable {
		t.Fatalf("late insert rollback = %d %s", refused.Code, refused.Body)
	}
	if after := agentReplacementEffects(t, f); after != before {
		t.Fatal("late insert failure changed pair, token, queue, audit or receipts")
	}
	exec(`DROP TRIGGER test_replacement_insert_failure ON mdm_agent_package_deliveries`)

	second := post(newBody, secondKey)
	next := readAgentReceipt(t, second)
	newIdentifier := "app.brewmdm.agent-package." + next.ID
	if next.ID == prior.ID || next.ManifestURL == prior.ManifestURL || *next.DeclarationID == *prior.DeclarationID {
		t.Fatalf("replacement reused prior identity: %+v", next)
	}
	final := agentWireManifest(t, device)
	newConfig := agentWireItem(t, final.Declarations.Configurations, newIdentifier)
	if initial.DeclarationsToken == final.DeclarationsToken || oldConfig.ServerToken == newConfig.ServerToken ||
		agentWireItem(t, final.Declarations.Configurations, otherIdentifier) != otherConfig ||
		agentWireItem(t, final.Declarations.Activations, otherIdentifier+".activation") != otherActivation {
		t.Fatal("replacement did not publish a new token with the unrelated pair intact")
	}
	for _, route := range []string{"configuration/" + oldIdentifier, "activation/" + oldIdentifier + ".activation"} {
		if _, err := device("declaration/"+route, nil); !errors.Is(err, declarative.ErrDeclarationNotFound) {
			t.Fatalf("retired declaration still served: %v", err)
		}
	}
	if len(final.Declarations.Configurations) != len(initial.Declarations.Configurations) || len(final.Declarations.Activations) != len(initial.Declarations.Activations) ||
		slices.ContainsFunc(final.Declarations.Configurations, func(item declarative.Item) bool { return item.Identifier == oldIdentifier }) ||
		slices.ContainsFunc(final.Declarations.Activations, func(item declarative.Item) bool { return item.Identifier == oldIdentifier+".activation" }) {
		t.Fatal("final manifest listed the retired pair or changed membership beyond the replacement")
	}
	assertRequiredAgentPair(t, device, final, newIdentifier, next.ManifestURL)
	assertAgentFinalSync(t, f, final.DeclarationsToken)
	if !bytes.Equal(oldManifest, readPackageManifest(t, f, prior, oldDigest, "operator-chosen.pkg")) {
		t.Fatal("prior manifest bytes changed")
	}
	readPackageManifest(t, f, next, newDigest, "replacement.pkg")

	assertUnknown := func(id, intent string) {
		t.Helper()
		if row := readAgentRow(t, read(), id); row.IntentState != intent || row.Observation != "unknown" || row.ReportID != nil {
			t.Fatalf("unexpected attempt readback: %+v", row)
		}
	}
	assertUnknown(prior.ID, "replaced")
	assertUnknown(next.ID, "current")
	reportAgentPackage(t, device, oldIdentifier, "installed", "2.0")
	assertUnknown(prior.ID, "replaced")
	assertUnknown(next.ID, "current")

	before = agentReplacementEffects(t, f)
	for _, replay := range []struct{ body, key, receipt string }{{firstBody, firstKey, first.Body.String()}, {newBody, secondKey, second.Body.String()}} {
		if got := post(replay.body, replay.key); got.Code != http.StatusAccepted || got.Body.String() != replay.receipt {
			t.Fatalf("exact replay = %d %s", got.Code, got.Body)
		}
	}
	assertAgentConflict(t, post(firstBody, secondKey), "already used with different delivery details")
	assertAgentConflict(t, post(newBody, "fixture-unconfirmed-retry-key"), "no confirmed failed installation")
	assertAgentConflict(t, post(strings.Replace(newBody, "3.0", "4.0", 1), "fixture-relabelled-bytes-key"), "different version and different package bytes")
	if after := agentReplacementEffects(t, f); after != before {
		t.Fatal("refusal or replay changed pair, token, queue, audit or receipts")
	}
	reportAgentPackage(t, device, newIdentifier, "failed", "3.0")
	retry := readAgentReceipt(t, post(newBody, "fixture-confirmed-retry-key"))
	retryIdentifier := "app.brewmdm.agent-package." + retry.ID
	retryManifest := agentWireManifest(t, device)
	if retry.ID == next.ID || retryManifest.DeclarationsToken == final.DeclarationsToken {
		t.Fatal("confirmed retry did not issue a new attempt and token")
	}
	assertRequiredAgentPair(t, device, retryManifest, retryIdentifier, retry.ManifestURL)
	assertUnknown(next.ID, "replaced")
	assertUnknown(retry.ID, "current")
	reportAgentPackage(t, device, retryIdentifier, "installed", "3.0")
	if row := readAgentRow(t, read(), retry.ID); row.IntentState != "current" || row.InstalledVersion == nil || *row.InstalledVersion != "3.0" {
		t.Fatalf("new signed observation missing: %+v", row)
	}
	if agent, enterprise, command := f.effects(t); agent != 4 || enterprise != 0 || command != 0 {
		t.Fatalf("wrong route or lost receipt: %d %d %d", agent, enterprise, command)
	}
	assertWriteOnceAgentSupersession(t, f, prior.ID)
	tx, err := f.h.ApplicationPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	bounded, truncated, err := appinstall.ReadAgentPackages(f.ctx, tx, uuid.MustParse(agentRouteEnrolment), 2)
	if err != nil || !truncated || len(bounded) != 2 || bounded[0].DeliveryID != retry.ID || bounded[1].DeliveryID != other.ID {
		t.Fatalf("bounded history lost current rows or omitted truncation: %+v %v %v", bounded, truncated, err)
	}
}

func newAgentEnrolmentReader(t *testing.T, f agentRouteFixture) func() deviceread.EnrolmentDetail {
	t.Helper()
	service, err := deviceread.NewService(f.h.ApplicationPool(), deviceread.ProfileIdentity{Identifier: "app.brewmdm.enrollment", UUID: uuid.NewString()}, 100)
	if err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	if err := httpapi.MountMDMDeviceRoutes(router, httpapi.MDMDeviceRoutesConfig{Sessions: auth.NewStore(f.h.ApplicationPool()), Service: service, ExpectedOrigin: ownerEnrollmentTestOrigin, ResponseBytes: 1 << 20}); err != nil {
		t.Fatal(err)
	}
	return func() deviceread.EnrolmentDetail {
		t.Helper()
		request := ownerLogRequestWithCredentials(http.MethodGet, "/api/v1/mdm/enrolments/"+agentRouteEnrolment, nil, f.token, f.csrf)
		request.Header.Set("Sec-Fetch-Site", "same-origin")
		request.Header.Set("Sec-Fetch-Mode", "cors")
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		var detail deviceread.EnrolmentDetail
		if response.Code != http.StatusOK || response.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(response.Body.Bytes(), &detail) != nil || detail.Enrolment.Correlation != "pending" {
			t.Fatalf("uncorrelated enrolment readback = %d %s", response.Code, response.Body)
		}
		return detail
	}
}

func readAgentRow(t *testing.T, detail deviceread.EnrolmentDetail, id string) appinstall.AgentPackageStatus {
	t.Helper()
	for _, row := range detail.AgentPackages {
		if row.DeliveryID == id {
			return row
		}
	}
	t.Fatalf("delivery %s absent from enrolment readback", id)
	return appinstall.AgentPackageStatus{}
}

func readAgentReceipt(t *testing.T, response *httptest.ResponseRecorder) appinstall.AgentDelivery {
	t.Helper()
	var receipt appinstall.AgentDelivery
	if response.Code != http.StatusAccepted || json.Unmarshal(response.Body.Bytes(), &receipt) != nil || receipt.DeclarationID == nil || receipt.Route != "declaration" || receipt.CommandUUID != nil {
		t.Fatalf("declarative delivery = %d %s; want 202 and a declaration receipt", response.Code, response.Body)
	}
	return receipt
}

func agentWireManifest(t *testing.T, device func(string, []byte) (declarative.Response, error)) declarative.Manifest {
	t.Helper()
	items, err := device("declaration-items", nil)
	var manifest declarative.Manifest
	if err != nil || json.Unmarshal(items.Body, &manifest) != nil || manifest.DeclarationsToken == "" {
		t.Fatalf("declaration-items = %s; %v", items.Body, err)
	}
	tokens, err := device("tokens", nil)
	var reported struct {
		SyncTokens struct{ DeclarationsToken string }
	}
	if err != nil || json.Unmarshal(tokens.Body, &reported) != nil || reported.SyncTokens.DeclarationsToken != manifest.DeclarationsToken {
		t.Fatalf("token did not match declaration-items: %s; %v", tokens.Body, err)
	}
	return manifest
}

func agentWireItem(t *testing.T, items []declarative.Item, identifier string) declarative.Item {
	t.Helper()
	for _, item := range items {
		if item.Identifier == identifier {
			return item
		}
	}
	t.Fatalf("declaration-items missing %s", identifier)
	return declarative.Item{}
}

func assertRequiredAgentPair(t *testing.T, device func(string, []byte) (declarative.Response, error), manifest declarative.Manifest, identifier, manifestURL string) {
	t.Helper()
	read := func(class string, item declarative.Item) map[string]json.RawMessage {
		t.Helper()
		response, err := device("declaration/"+class+"/"+item.Identifier, nil)
		var reply struct {
			Identifier, ServerToken string
			Payload                 map[string]json.RawMessage
		}
		if err != nil || json.Unmarshal(response.Body, &reply) != nil || reply.Identifier != item.Identifier || reply.ServerToken != item.ServerToken {
			t.Fatalf("%s payload did not match declaration-items: %s; %v", class, response.Body, err)
		}
		return reply.Payload
	}
	configuration := read("configuration", agentWireItem(t, manifest.Declarations.Configurations, identifier))
	var install struct{ Install string }
	var locator string
	if _, removes := configuration["UninstallBehavior"]; removes || json.Unmarshal(configuration["InstallBehavior"], &install) != nil || install.Install != "Required" || json.Unmarshal(configuration["ManifestURL"], &locator) != nil || locator != manifestURL {
		t.Fatalf("new package not Required, bound or non-uninstalling: %v", configuration)
	}
	activation := read("activation", agentWireItem(t, manifest.Declarations.Activations, identifier+".activation"))
	var identifiers []string
	if json.Unmarshal(activation["StandardConfigurations"], &identifiers) != nil || !slices.Equal(identifiers, []string{identifier}) {
		t.Fatalf("activation did not own the exact package: %v", activation)
	}
}

func readPackageManifest(t *testing.T, f agentRouteFixture, receipt appinstall.AgentDelivery, digest [32]byte, filename string) []byte {
	t.Helper()
	locator, err := url.Parse(receipt.ManifestURL)
	if err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	f.router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, locator.RequestURI(), nil))
	var manifest struct {
		Items []struct {
			Assets   []map[string]string `plist:"assets"`
			Metadata map[string]string   `plist:"metadata"`
		} `plist:"items"`
	}
	if err := plist.Unmarshal(response.Body.Bytes(), &manifest); response.Code != http.StatusOK || err != nil || len(manifest.Items) != 1 || len(manifest.Items[0].Assets) != 1 {
		t.Fatalf("opaque package manifest = %d; %v", response.Code, err)
	}
	item := manifest.Items[0]
	if item.Assets[0]["url"] != "https://packages.example.test/"+filename || item.Assets[0]["sha256"] != fmt.Sprintf("%x", digest) || item.Metadata["bundle-version"] != receipt.ExpectedVersion || item.Metadata["bundle-identifier"] != receipt.BundleIdentifier {
		t.Fatalf("opaque manifest lost immutable material: %+v", item)
	}
	return response.Body.Bytes()
}

func assertAgentFinalSync(t *testing.T, f agentRouteFixture, token string) {
	t.Helper()
	var queued []string
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT COALESCE(array_agg(c.declarations_token),ARRAY[]::text[])
 FROM mdm_automatic_declarative_sync_coverage c JOIN mdm_enrolment_queue q ON q.id=c.queue_id
 WHERE c.enrolment_id=$1 AND q.state='queued'`, agentRouteEnrolment).Scan(&queued); err != nil || !slices.Equal(queued, []string{token}) {
		t.Fatalf("unsent automatic sync coverage = %v; want final token; %v", queued, err)
	}
}

func assertAgentConflict(t *testing.T, response *httptest.ResponseRecorder, cause string) {
	t.Helper()
	var refusal struct {
		Code      string `json:"error"`
		Cause     string `json:"cause"`
		Retryable *bool  `json:"retryable"`
	}
	if response.Code != http.StatusConflict || json.Unmarshal(response.Body.Bytes(), &refusal) != nil || refusal.Code != "invalid-state" || refusal.Retryable == nil || *refusal.Retryable || !strings.Contains(refusal.Cause, cause) {
		t.Fatalf("expected safe refusal containing %q, got %d %s", cause, response.Code, response.Body)
	}
}

func agentReplacementEffects(t *testing.T, f agentRouteFixture) string {
	t.Helper()
	var effects string
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT jsonb_build_array(
 (SELECT jsonb_agg(to_jsonb(d) ORDER BY id) FROM mdm_agent_package_deliveries d WHERE enrolment_id=$1),
 (SELECT jsonb_agg(to_jsonb(d) ORDER BY declaration_id) FROM mdm_declaration_assignments d WHERE enrolment_id=$1),
 (SELECT to_jsonb(d) FROM mdm_enrolment_declaration_manifests d WHERE enrolment_id=$1),
 (SELECT to_jsonb(d) FROM mdm_automatic_declarative_syncs d WHERE enrolment_id=$1),
 (SELECT jsonb_agg(to_jsonb(d) ORDER BY id) FROM mdm_enrolment_queue d WHERE enrolment_id=$1),
 (SELECT count(*) FROM mdm_declarations WHERE origin='agent_package'),
 (SELECT count(*) FROM mdm_remote_operation_receipts),
 (SELECT count(*) FROM audit_events WHERE event_type='mdm.application.delivery-requested'))::text`, agentRouteEnrolment).Scan(&effects); err != nil {
		t.Fatal(err)
	}
	return effects
}

func assertWriteOnceAgentSupersession(t *testing.T, f agentRouteFixture, id string) {
	t.Helper()
	for _, sql := range []string{
		`UPDATE mdm_agent_package_deliveries SET superseded_at=clock_timestamp() WHERE id=$1`,
		`UPDATE mdm_agent_package_deliveries SET superseded_at=NULL WHERE id=$1`,
		`UPDATE mdm_agent_package_deliveries SET expected_version='tampered' WHERE id=$1`,
		`DELETE FROM mdm_agent_package_deliveries WHERE id=$1`,
	} {
		if _, err := f.h.ApplicationPool().Exec(f.ctx, sql, id); err == nil {
			t.Fatalf("runtime changed or deleted a replaced receipt: %s", sql)
		}
	}
}
