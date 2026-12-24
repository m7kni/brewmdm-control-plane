package cohort

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/checkin"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/softwareupdate"
	"github.com/micromdm/plist"
	"github.com/smallstep/pkcs7"
)

// Bootstrap presence is a readiness signal, not a delivery gate or evidence
// of an installed OS. Replay only synthetic Mac check-ins, not token exchange
// or an OS update. Fetching both declarations does not prove device activation.
func TestPublishedMacUpdatePolicyDeliveryAndReadback(t *testing.T) {
	t.Parallel()
	s, h, owner, _, ready := publicationFixture(t)
	ctx := t.Context()
	pool := h.ApplicationPool()
	missing := additionalRegressionTarget(t, h, owner)
	latestRecordFixture(ctx, t, h, ready)
	if _, err := pool.Exec(ctx, `UPDATE mdm_update_latest_group_resolutions SET device_ids=array_append(device_ids,$1::text) WHERE role='server'`, missing.String()); err != nil {
		t.Fatal(err)
	}
	for _, id := range []uuid.UUID{ready, missing} {
		seedBootstrapFact(t, s, id, "true")
	}
	seedBootstrapEscrow(t, s, ready)

	engine := declarative.NewPostgresEngine(pool, true).WithStatusSubscriptionsEnabled(true)
	s.WithMaterializer(Materializer{Declarations: engine})
	service := checkin.NewPostgresService(pool, nil)
	service.RequireIssuedIdentity()
	service.WithDeclarativeEngine(engine)
	verifier, err := mdm.NewSignatureVerifier(0)
	if err != nil {
		t.Fatal(err)
	}
	handler := checkin.NewHandler(checkin.HandlerConfig{Verifier: verifier, Service: service})
	const (
		version = "27.1"
		build   = "27B100"
	)
	type manifestPair [2]declarative.Manifest
	devices := []uuid.UUID{ready, missing}
	checkIns := make([]func(string, string) *httptest.ResponseRecorder, len(devices))
	for i, id := range devices {
		if err := engine.Enable(ctx, id, owner.UserID); err != nil {
			t.Fatal(err)
		}
		checkIns[i] = publishedUpdateCheckIn(t, pool, id, handler)
		report := checkIns[i]("status", `{"StatusItems":{"management.client-capabilities":{"supported-versions":["1.0.0"],"supported-features":{},"supported-payloads":{"declarations":{"activations":["com.apple.activation.simple"],"configurations":["com.apple.configuration.softwareupdate.enforcement.specific","com.apple.configuration.management.status-subscriptions"]},"status-items":["device.operating-system.version","device.operating-system.build-version"]}}},"Errors":[]}`)
		if report.Code != http.StatusOK || report.Body.Len() != 0 {
			t.Fatalf("signed capability report for Mac %d: HTTP %d, want empty 200", i, report.Code)
		}
	}
	manifests := func() (result manifestPair) {
		t.Helper()
		for i, checkIn := range checkIns {
			out := checkIn("declaration-items", "")
			if out.Code != http.StatusOK || json.Unmarshal(out.Body.Bytes(), &result[i]) != nil || result[i].DeclarationsToken == "" {
				t.Fatalf("signed manifest for Mac %d: HTTP %d, want a versioned manifest", i, out.Code)
			}
		}
		return result
	}
	read := func() softwareupdate.Preview {
		t.Helper()
		view, err := s.UpdatePreview(ctx, owner)
		if err != nil || !view.Complete || len(view.Devices) != len(devices) {
			t.Fatalf("update preview: %d devices, complete=%v, err=%v", len(view.Devices), view.Complete, err)
		}
		return view
	}
	publish := func(previous manifestPair, replacing bool, deadline string) (manifestPair, string) {
		t.Helper()
		prepared, err := s.PrepareLatestPublication(ctx, owner, "server", version)
		counts := prepared.Preview.Counts
		if err != nil || !prepared.Preview.Publishable || counts.Included != len(devices) ||
			(!replacing && counts.Add != len(devices)) || (replacing && counts.Change != len(devices)) {
			t.Fatalf("prepare (replacement=%v): publishable=%v counts=%+v err=%v", replacing, prepared.Preview.Publishable, counts, err)
		}
		for i, before := range manifests() {
			if before.DeclarationsToken != previous[i].DeclarationsToken {
				t.Fatalf("prepare alone changed Mac %d's manifest", i)
			}
		}
		if _, err := s.Publish(ctx, owner, prepared.Preview.ID, ""); err != nil {
			t.Fatal(err)
		}
		if err := s.MaterialisePending(ctx); err != nil {
			t.Fatal(err)
		}
		view := read()
		policy := slices.IndexFunc(view.Policies, func(p softwareupdate.PolicyView) bool {
			return p.Head && p.DeclarationID == prepared.DeclarationID && p.WorkloadID == prepared.WorkloadID
		})
		if policy < 0 || view.Policies[policy].Identifier == "" {
			t.Fatal("the update preview did not name the published configuration")
		}
		identifier := view.Policies[policy].Identifier
		delivered := manifests()
		for i, manifest := range delivered {
			out := checkIns[i]("declaration/configuration/"+identifier, "")
			var served struct {
				Type, Identifier, ServerToken string
				Payload                       struct{ TargetOSVersion, TargetLocalDateTime string }
			}
			if manifest.DeclarationsToken == previous[i].DeclarationsToken || out.Code != http.StatusOK ||
				json.Unmarshal(out.Body.Bytes(), &served) != nil || served.Type != softwareupdate.EnforcementDeclarationType ||
				served.Identifier != identifier || served.ServerToken == "" ||
				!slices.Contains(manifest.Declarations.Configurations, declarative.Item{Identifier: identifier, ServerToken: served.ServerToken}) ||
				served.Payload.TargetOSVersion != version || served.Payload.TargetLocalDateTime != deadline {
				t.Fatalf("Mac %d signed fetch = HTTP %d, want the published manifest revision for %s at %s", i, out.Code, version, deadline)
			}
			activation := identifier + ".activation"
			if !slices.ContainsFunc(manifest.Declarations.Activations, func(item declarative.Item) bool { return item.Identifier == activation }) {
				t.Fatal("published Mac update configuration has no activation in manifest")
			}
			out = checkIns[i]("declaration/activation/"+activation, "")
			var pair struct {
				Type, Identifier, ServerToken string
				Payload                       struct{ StandardConfigurations []string }
			}
			if out.Code != http.StatusOK || json.Unmarshal(out.Body.Bytes(), &pair) != nil || pair.Type != "com.apple.activation.simple" ||
				pair.Identifier != activation || pair.ServerToken == "" || !slices.Contains(manifest.Declarations.Activations, declarative.Item{Identifier: activation, ServerToken: pair.ServerToken}) ||
				!slices.Equal(pair.Payload.StandardConfigurations, []string{served.Identifier}) {
				t.Fatalf("Mac %d signed activation fetch = HTTP %d, want the listed activation of the exact published configuration", i, out.Code)
			}
		}
		return delivered, identifier
	}

	initial, firstID := publish(manifests(), false, latestDeadlineA)
	for _, device := range read().Devices {
		wantState, wantBlock := "missing", true
		if device.ID == ready.String() {
			wantState, wantBlock = "escrowed", false
		}
		bootstrap := device.BootstrapToken
		if device.Role != "server" || bootstrap.Required == nil || !*bootstrap.Required || bootstrap.State != wantState ||
			bootstrap.BlocksEnforcement != wantBlock || bootstrap.EscrowValidity != "unverified" ||
			device.Enforcement.State != "single" || device.OS.State != "unknown" || device.Applicability.State != "unknown" {
			t.Fatalf("fetch must leave readiness (%s) separate from installed OS evidence: %+v", wantState, device)
		}
	}

	latestAccept(ctx, t, h, latestDeadlineB)
	revised, secondID := publish(initial, true, latestDeadlineB)
	if secondID == firstID {
		t.Fatal("cohort replacement reused the earlier immutable configuration")
	}
	for i, manifest := range revised {
		if slices.ContainsFunc(manifest.Declarations.Configurations, func(item declarative.Item) bool { return item.Identifier == firstID }) {
			t.Fatalf("Mac %d still lists the superseded configuration", i)
		}
		if out := checkIns[i]("declaration/configuration/"+firstID, ""); out.Code != http.StatusNotFound {
			t.Fatalf("Mac %d superseded configuration fetch = HTTP %d, want 404", i, out.Code)
		}
		if slices.ContainsFunc(manifest.Declarations.Activations, func(item declarative.Item) bool { return item.Identifier == firstID+".activation" }) {
			t.Fatalf("Mac %d still lists the superseded activation", i)
		}
		if out := checkIns[i]("declaration/activation/"+firstID+".activation", ""); out.Code != http.StatusNotFound {
			t.Fatalf("Mac %d superseded activation fetch = HTTP %d, want 404", i, out.Code)
		}
	}
	for _, device := range read().Devices {
		if device.OS.State != "unknown" {
			t.Fatal("the replacement produced installed OS evidence before a report")
		}
	}

	out := checkIns[0]("status", `{"StatusItems":{"device.operating-system.version":"`+version+`","device.operating-system.build-version":"`+build+`"},"Errors":[]}`)
	if out.Code != http.StatusOK || out.Body.Len() != 0 {
		t.Fatalf("signed OS report: HTTP %d, want empty 200", out.Code)
	}
	for _, device := range read().Devices {
		switch device.ID {
		case ready.String():
			if os := device.OS; os.State != "reported" || os.Version == nil || *os.Version != version || os.Build == nil || *os.Build != build {
				t.Fatalf("reported OS = %+v, want the synthetic version and build", os)
			}
		case missing.String():
			if device.OS.State != "unknown" {
				t.Fatal("one Mac's OS report became evidence for the other Mac")
			}
		default:
			t.Fatal("update preview returned an unrelated Mac")
		}
	}

	// Keep the assignment but remove support for the activation on one Mac.
	out = checkIns[0]("status", `{"StatusItems":{"management.client-capabilities":{"supported-versions":["1.0.0"],"supported-features":{},"supported-payloads":{"declarations":{"activations":[],"configurations":["com.apple.configuration.softwareupdate.enforcement.specific","com.apple.configuration.management.status-subscriptions"]},"status-items":["device.operating-system.version","device.operating-system.build-version"]}}},"Errors":[]}`)
	if out.Code != http.StatusOK || out.Body.Len() != 0 {
		t.Fatalf("signed capability change: HTTP %d, want empty 200", out.Code)
	}
	current := manifests()
	if slices.ContainsFunc(current[0].Declarations.Configurations, func(item declarative.Item) bool { return item.Identifier == secondID }) ||
		slices.ContainsFunc(current[0].Declarations.Activations, func(item declarative.Item) bool { return item.Identifier == secondID+".activation" }) ||
		current[1].DeclarationsToken != revised[1].DeclarationsToken {
		t.Fatal("loss of activation support must withhold the pair on the reporting Mac only")
	}
	for _, path := range []string{"configuration/" + secondID, "activation/" + secondID + ".activation"} {
		if out := checkIns[0]("declaration/"+path, ""); out.Code != http.StatusNotFound {
			t.Fatalf("ineligible %s fetch = HTTP %d, want 404", path, out.Code)
		}
	}
}

// Attach an ephemeral signer to the fixture's existing classified issuance.
// Only the signed DDM message is exercised, not enrolment or key custody.
func publishedUpdateCheckIn(t *testing.T, pool *pgxpool.Pool, id uuid.UUID, handler http.Handler) func(string, string) *httptest.ResponseRecorder {
	t.Helper()
	ctx := t.Context()
	var channel string
	var challenge []byte
	if err := pool.QueryRow(ctx, `SELECT e.device_channel_id,i.challenge_sha256 FROM mdm_enrolments e JOIN mdm_certificate_auth_associations a USING(device_channel_id) JOIN mdm_issued_profile_identities i USING(certificate_sha256) WHERE e.id=$1`, id).Scan(&channel, &challenge); err != nil {
		t.Fatal(err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(der)
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_scep_identities(certificate_sha256,certificate_der,expires_at,device_channel_id) VALUES($1,$2,$3,$4)`, digest[:], der, certificate.NotAfter, channel); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_issued_profile_identities(certificate_sha256,challenge_sha256) VALUES($1,$2)`, digest[:], challenge); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256) VALUES($1,$2)`, channel, digest[:]); err != nil {
		t.Fatal(err)
	}
	return func(endpoint, report string) *httptest.ResponseRecorder {
		t.Helper()
		message := map[string]any{"MessageType": "DeclarativeManagement", "UDID": channel, "Endpoint": endpoint}
		if report != "" {
			message["Data"] = []byte(report)
		}
		body, err := plist.Marshal(message)
		if err != nil {
			t.Fatal(err)
		}
		signed, err := pkcs7.NewSignedData(body)
		if err != nil {
			t.Fatal(err)
		}
		if err := signed.AddSigner(certificate, key, pkcs7.SignerInfoConfig{}); err != nil {
			t.Fatal(err)
		}
		signed.Detach()
		encoded, err := signed.Finish()
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequestWithContext(ctx, http.MethodPut, mdm.CheckInPath, bytes.NewReader(body))
		req.Header.Set("Mdm-Signature", base64.StdEncoding.EncodeToString(encoded))
		out := httptest.NewRecorder()
		handler.ServeHTTP(out, req)
		return out
	}
}
