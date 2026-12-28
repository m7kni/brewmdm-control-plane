package appinstall_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/checkin"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
	"github.com/micromdm/plist"
)

// The official Homebrew installer, the BrewMDM preparation package and the
// agent are told apart by their package identifiers (#3418).
const (
	fixtureHomebrewVersion     = "7.0.21"
	fixturePreparationIdentity = "app.brewmdm.agent.production.homebrew-preparation"
)

var fixtureHomebrewBytes = sha256.Sum256([]byte("synthetic official installer bytes"))

func fixtureHomebrewPin() string {
	return fixtureHomebrewVersion + " " + hex.EncodeToString(fixtureHomebrewBytes[:]) + " 17"
}

// homebrewInput is the delivery the recorded pin describes: the official
// release URL for the version, the pinned digest and size, and one whole-file
// chunk so the Mac checks the bytes against the pin before installing.
func (f agentFixture) homebrewInput() appinstall.Input {
	return appinstall.Input{EnrolmentID: f.input.EnrolmentID, BundleIdentifier: "sh.brew.homebrew", ExpectedVersion: fixtureHomebrewVersion, Package: appinstall.Package{
		URL:    "https://github.com/Homebrew/brew/releases/download/" + fixtureHomebrewVersion + "/Homebrew.pkg",
		SHA256: fixtureHomebrewBytes, Size: 17, ChunkSize: 17, Chunks: [][32]byte{fixtureHomebrewBytes},
	}}
}

func (f agentFixture) preparationInput() appinstall.Input {
	return appinstall.Input{EnrolmentID: f.input.EnrolmentID, BundleIdentifier: fixturePreparationIdentity, ExpectedVersion: "1.2.3", Package: appinstall.Package{
		URL: "https://packages.example.test/preparation-1.2.3.pkg", SHA256: sha256.Sum256([]byte("synthetic preparation bytes")), Size: 9,
	}}
}

func (f agentFixture) recordHomebrewPin(t *testing.T, value string) {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.MigrationPool().Exec(f.ctx, `INSERT INTO runtime_settings(key,value,revision,updated_by_user_id,updated_by_session_id,updated_at)
 VALUES('mdm.homebrewInstaller.pin',$1,1,$2,$3,clock_timestamp())
 ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value, revision=runtime_settings.revision+1, updated_at=EXCLUDED.updated_at`, encoded, f.session.UserID, f.session.ID); err != nil {
		t.Fatal(err)
	}
}

func (f agentFixture) declaredDeliveries(t *testing.T, bundle string) int {
	t.Helper()
	var count int
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT count(*) FROM mdm_agent_package_deliveries WHERE enrolment_id=$1 AND bundle_identifier=$2`, uuid.MustParse(f.input.EnrolmentID), bundle).Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

func (f agentFixture) packageIdentity(t *testing.T) (string, []byte) {
	t.Helper()
	e := uuid.MustParse(f.input.EnrolmentID)
	var channel string
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, e).Scan(&channel); err != nil {
		t.Fatal(err)
	}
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
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO mdm_scep_identities(certificate_sha256,certificate_der,device_channel_id,expires_at) VALUES($1,$2,$3,clock_timestamp()+interval '1 hour')`, []any{digest[:], signer, channel}},
		{`UPDATE mdm_certificate_auth_associations SET certificate_sha256=$2 WHERE device_channel_id=$1`, []any{channel, digest[:]}},
		{`INSERT INTO mdm_issued_profile_identities(certificate_sha256,challenge_sha256) SELECT $1,challenge_sha256 FROM mdm_issued_profile_identities LIMIT 1`, []any{digest[:]}},
	} {
		if _, err := f.h.MigrationPool().Exec(f.ctx, statement.sql, statement.args...); err != nil {
			t.Fatal(err)
		}
	}
	return channel, signer
}

// packageReporter sends accepted declarative status reports for the fixture
// Mac, as the status channel does after a signed check-in.
func (f agentFixture) packageReporter(t *testing.T) func(packages ...map[string]any) {
	t.Helper()
	e := uuid.MustParse(f.input.EnrolmentID)
	channel, signer := f.packageIdentity(t)
	engine := declarative.NewPostgresEngine(f.h.ApplicationPool(), false).WithStatusSubscriptionsEnabled(true)
	return func(packages ...map[string]any) {
		t.Helper()
		items := make([]any, 0, len(packages))
		for _, item := range packages {
			items = append(items, item)
		}
		// Keep the capability report the fixture seeded: a full report replaces it.
		capabilities := map[string]any{"supported-payloads": map[string]any{"declarations": map[string]any{"activations": []any{"com.apple.activation.simple"}, "configurations": []any{"com.apple.configuration.package"}}}}
		payload, err := json.Marshal(map[string]any{"StatusItems": map[string]any{"package.list": items, "management.client-capabilities": capabilities}, "Errors": []any{}, "FullReport": true})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := engine.Serve(f.ctx, declarative.Request{EnrolmentID: e, Channel: mdmboundary.EnrolmentChannel{NormalisedID: channel, DeviceChannelID: channel, Type: "device"}, SignerCertificateDER: signer, RequireIssuedIdentity: true, Endpoint: "status", Data: payload}); err != nil {
			t.Fatal(err)
		}
	}
}

func installedPackage(delivery appinstall.AgentDelivery, receipt, version string) map[string]any {
	return map[string]any{"identifier": receipt, "declaration-identifier": "app.brewmdm.agent-package." + delivery.ID, "version": version, "state": "installed"}
}

func TestHomebrewDeliveryMustMatchTheRecordedPin(t *testing.T) {
	t.Parallel()
	f := newAgentFixture(t)
	report := f.packageReporter(t)
	preparation, err := f.service.CreateAgent(f.ctx, f.session, f.preparationInput())
	if err != nil || preparation.State != "declared" {
		t.Fatalf("preparation package = %+v, %v; want it declared at once", preparation, err)
	}
	report(installedPackage(preparation, fixturePreparationIdentity, "1.2.3"))

	refused := func(name string, input appinstall.Input) {
		t.Helper()
		if delivery, err := f.service.CreateAgent(f.ctx, f.session, input); err == nil {
			t.Fatalf("%s: Homebrew delivery accepted without matching the recorded pin: %+v", name, delivery)
		}
		if got := f.declaredDeliveries(t, "sh.brew.homebrew"); got != 0 {
			t.Fatalf("%s: a refused Homebrew delivery left %d delivery records", name, got)
		}
	}
	refused("no pin recorded", f.homebrewInput())

	f.recordHomebrewPin(t, fixtureHomebrewPin())
	operatorURL := f.homebrewInput()
	operatorURL.Package.URL = "https://packages.example.test/Homebrew.pkg"
	refused("an installer that is not the official release", operatorURL)
	otherBytes := f.homebrewInput()
	otherBytes.Package.SHA256 = sha256.Sum256([]byte("repackaged installer"))
	otherBytes.Package.Chunks = [][32]byte{otherBytes.Package.SHA256}
	refused("a digest other than the pin", otherBytes)
	otherVersion := f.homebrewInput()
	otherVersion.ExpectedVersion = "7.0.20"
	refused("a version other than the pin", otherVersion)
	unchecked := f.homebrewInput()
	unchecked.Package.ChunkSize, unchecked.Package.Chunks = 0, nil
	refused("no whole-file digest for the Mac to check", unchecked)

	homebrew, err := f.service.CreateAgent(f.ctx, f.session, f.homebrewInput())
	if err != nil || homebrew.State != "declared" || homebrew.DeclarationID == nil {
		t.Fatalf("pinned Homebrew after an installed preparation package = %+v, %v; want it declared", homebrew, err)
	}
}

func TestHomebrewNeedsThePreparationPackageFirst(t *testing.T) {
	t.Parallel()
	f := newAgentFixture(t)
	f.recordHomebrewPin(t, fixtureHomebrewPin())
	if delivery, err := f.service.CreateAgent(f.ctx, f.session, f.homebrewInput()); err == nil {
		t.Fatalf("Homebrew accepted with no preparation package requested in this generation: %+v", delivery)
	}
	if got := f.declaredDeliveries(t, "sh.brew.homebrew"); got != 0 {
		t.Fatalf("refused Homebrew delivery left %d delivery records", got)
	}
}

func TestLaterStepsWaitForTheirPrerequisite(t *testing.T) {
	t.Parallel()
	f := newAgentFixture(t)
	f.recordHomebrewPin(t, fixtureHomebrewPin())
	preparation, err := f.service.CreateAgent(f.ctx, f.session, f.preparationInput())
	if err != nil || preparation.State != "declared" {
		t.Fatalf("preparation package = %+v, %v", preparation, err)
	}
	homebrew, err := f.service.CreateAgent(f.ctx, f.session, f.homebrewInput())
	if err != nil || homebrew.State != "held" || homebrew.DeclarationID != nil || homebrew.Route != "declaration" {
		t.Fatalf("Homebrew before the preparation package is installed = %+v, %v; want it held, not declared", homebrew, err)
	}
	agent, err := f.service.CreateAgent(f.ctx, f.session, f.input)
	if err != nil || agent.State != "held" || agent.DeclarationID != nil {
		t.Fatalf("agent before Homebrew is installed = %+v, %v; want it held, not declared", agent, err)
	}
	for _, bundle := range []string{"sh.brew.homebrew", f.input.BundleIdentifier} {
		if got := f.declaredDeliveries(t, bundle); got != 0 {
			t.Fatalf("held %s was published: %d delivery records", bundle, got)
		}
	}
}

func (f agentFixture) sequence(t *testing.T) map[string]appinstall.SequenceStepStatus {
	t.Helper()
	tx, err := f.h.ApplicationPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	var generation uuid.UUID
	if err := tx.QueryRow(f.ctx, `SELECT d.authentication_generation FROM mdm_enrolments e JOIN mdm_devices d USING(device_channel_id) WHERE e.id=$1`, uuid.MustParse(f.input.EnrolmentID)).Scan(&generation); err != nil {
		t.Fatal(err)
	}
	steps, err := appinstall.ReadAgentPackageSequenceTx(f.ctx, tx, uuid.MustParse(f.input.EnrolmentID), generation)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]appinstall.SequenceStepStatus{}
	for _, step := range steps {
		out[step.Step] = step
	}
	return out
}

func wantStep(t *testing.T, steps map[string]appinstall.SequenceStepStatus, step, state, reason string) {
	t.Helper()
	got, ok := steps[step]
	gotReason := ""
	if ok && got.Reason != nil {
		gotReason = *got.Reason
	}
	if !ok || got.State != state || gotReason != reason {
		t.Fatalf("%s step = %+v (reason %q); want %s, reason %q", step, got, gotReason, state, reason)
	}
}

func (f agentFixture) release(t *testing.T, want int) {
	t.Helper()
	released, err := f.service.ReleaseHeldAgentPackages(f.ctx)
	if err != nil || released != want {
		t.Fatalf("release = %d, %v; want %d", released, err, want)
	}
}

// Supply the verified signer at the transport boundary. Check-in still has to
// authorise its certificate and bind the report to the current enrolment.
type packageSigner struct{ certificate *x509.Certificate }

func (v packageSigner) VerifyRequest(*http.Request, []byte) (*x509.Certificate, error) {
	return v.certificate, nil
}

func startHeldSequence(t *testing.T) (agentFixture, func(...map[string]any), map[string]any) {
	t.Helper()
	f := newAgentFixture(t)
	f.joinRollout(t)
	f.recordHomebrewPin(t, fixtureHomebrewPin())
	f.releaseChannelFixture(t, false)
	channel, der := f.packageIdentity(t)
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	service := checkin.NewPostgresService(f.h.ApplicationPool(), nil)
	service.RequireIssuedIdentity()
	service.WithDeclarativeEngine(declarative.NewPostgresEngine(f.h.ApplicationPool(), false).WithStatusSubscriptionsEnabled(true))
	handler := checkin.NewHandler(checkin.HandlerConfig{Verifier: packageSigner{cert}, Service: service})
	send := func(items ...map[string]any) {
		t.Helper()
		payload, err := json.Marshal(map[string]any{"StatusItems": map[string]any{"package": map[string]any{"list": items}}, "Errors": []any{}})
		if err != nil {
			t.Fatal(err)
		}
		body, err := plist.Marshal(map[string]any{"MessageType": "DeclarativeManagement", "UDID": channel, "Endpoint": "status", "Data": payload})
		if err != nil {
			t.Fatal(err)
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequestWithContext(f.ctx, http.MethodPut, mdmboundary.CheckInPath, bytes.NewReader(body)))
		if response.Code != http.StatusOK {
			t.Fatalf("package check-in returned %d", response.Code)
		}
	}
	send([]map[string]any{}...)
	if started, err := f.service.StartFreshMacSequences(f.ctx); err != nil || started != 1 {
		t.Fatalf("started %d sequences, want one: %v", started, err)
	}
	var prepID string
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT id::text FROM mdm_agent_package_deliveries WHERE enrolment_id=$1 AND bundle_identifier=$2`, uuid.MustParse(f.input.EnrolmentID), fixturePreparationIdentity).Scan(&prepID); err != nil {
		t.Fatal(err)
	}
	f.release(t, 0)
	installed := installedPackage(appinstall.AgentDelivery{ID: prepID}, fixturePreparationIdentity, "2.4.0-wave.10.abcdef1-production")
	installed["name"] = fixturePreparationIdentity
	return f, send, installed
}

func TestIncrementalPreparationCheckinReleasesHomebrew(t *testing.T) {
	t.Parallel()
	f, send, installed := startHeldSequence(t)
	send(installed, map[string]any{"identifier": "", "_removed": true})
	f.release(t, 1)
	steps := f.sequence(t)
	wantStep(t, steps, appinstall.StepPreparation, appinstall.SequenceInstalled, "")
	wantStep(t, steps, appinstall.StepHomebrew, appinstall.SequenceSent, "")
	wantStep(t, steps, appinstall.StepAgent, appinstall.SequenceHeld, appinstall.SequenceWaitingForHomebrew)
}

// The old reader kept the installed row and all its provenance, but marked
// the list invalid. Change only that verdict after an authenticated check-in.
func (f agentFixture) markPackageListInvalid(t *testing.T) {
	t.Helper()
	tag, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_enrolment_device_facts p SET device_facts=jsonb_set(device_facts,'{items}',
 (SELECT jsonb_agg(CASE WHEN item->>'statusItem'='package.list' THEN jsonb_set(item,'{state}','"invalid"') ELSE item END ORDER BY n)
 FROM jsonb_array_elements(p.device_facts->'items') WITH ORDINALITY AS items(item,n))) WHERE enrolment_id=$1`, uuid.MustParse(f.input.EnrolmentID))
	if err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("restore earlier package verdict: %v, %v", tag, err)
	}
}

func TestHeldPreparationOriginalReport(t *testing.T) {
	t.Parallel()
	f, send, installed := startHeldSequence(t)
	marker := map[string]any{"identifier": "", "_removed": true}
	send(installed, marker)
	f.markPackageListInvalid(t)
	e := uuid.MustParse(f.input.EnrolmentID)
	var original time.Time
	var report uuid.UUID
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT (item->>'observedAt')::timestamptz,(item->>'reportId')::uuid FROM mdm_enrolment_device_facts p, jsonb_array_elements(p.device_facts->'items') item WHERE enrolment_id=$1 AND item->>'statusItem'='package.list' AND item->>'state'='invalid'`, e).Scan(&original, &report); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]string{
		"ambiguous original": `UPDATE mdm_declaration_status_reports SET report=report || '{"fullreport":true}'::jsonb
 WHERE enrolment_id=$1 AND report #>> '{StatusItems,package,list,0,state}'='installed'`,
		"two package lists": `UPDATE mdm_declaration_status_reports SET report=jsonb_set(report,'{StatusItems,package.list}','[]')
 WHERE enrolment_id=$1 AND report #>> '{StatusItems,package,list,0,state}'='installed'`,
		"ambiguous history": `UPDATE mdm_declaration_status_reports SET report=report || '{"statusitems":{}}'::jsonb
 WHERE enrolment_id=$1 AND report #> '{StatusItems,package,list}'='[]'::jsonb`,
		"ambiguous error item": `UPDATE mdm_declaration_status_reports SET report=jsonb_set(report,'{Errors}',
 '[{"StatusItem":"device.model.identifier","statusitem":"package.list"}]')
 WHERE enrolment_id=$1 AND report #> '{StatusItems,package,list}'='[]'::jsonb`,
		"missing errors": `UPDATE mdm_declaration_status_reports SET report=report-'Errors'
 WHERE enrolment_id=$1 AND report #> '{StatusItems,package,list}'='[]'::jsonb`,
		"stale first receipt": `UPDATE mdm_declaration_status_reports SET received_at=received_at-interval '1 day' WHERE enrolment_id=$1`,
		"earlier generation":  `UPDATE mdm_enrolment_device_facts SET authentication_generation=gen_random_uuid() WHERE enrolment_id=$1`,
		"superseded delivery": `UPDATE mdm_agent_package_deliveries SET superseded_at=clock_timestamp() WHERE enrolment_id=$1`,
	} {
		t.Run(name, func(t *testing.T) {
			tx, err := f.h.MigrationPool().Begin(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(f.ctx) }()
			if tag, err := tx.Exec(f.ctx, change, e); err != nil || tag.RowsAffected() == 0 {
				t.Fatalf("change evidence: %v, %v", tag, err)
			}
			rows, _, err := appinstall.ReadAgentPackages(f.ctx, tx, e, 10)
			if err != nil || len(rows) != 1 {
				t.Fatalf("read preparation delivery: %d rows, %v", len(rows), err)
			}
			if rows[0].InstalledVersion != nil {
				t.Fatal("accepted unproven preparation installation")
			}
		})
	}
	t.Run("cannot borrow the original observation", func(t *testing.T) {
		tx, err := f.h.ApplicationPool().Begin(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(f.ctx) }()
		document, err := statusfacts.ReadEnrolment(f.ctx, tx, e)
		if err != nil {
			t.Fatal(err)
		}
		var item statusfacts.Item
		for _, candidate := range document.Items {
			if candidate.StatusItem == "package.list" {
				item = candidate
			}
		}
		var declaration, version string
		var requested time.Time
		if err := tx.QueryRow(f.ctx, `SELECT d.identifier,p.expected_version,p.requested_at FROM mdm_agent_package_deliveries p JOIN mdm_declarations d ON d.id=p.declaration_id WHERE p.enrolment_id=$1`, e).Scan(&declaration, &version, &requested); err != nil {
			t.Fatal(err)
		}
		other, channel := uuid.New(), "other-"+uuid.NewString()
		if _, err := tx.Exec(f.ctx, `INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,authentication_generation) VALUES($1,'macos','Mac','macOS','26.0',gen_random_uuid())`, channel); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(f.ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally,supervised) VALUES($1,$2,$2,'device','com.example.test','magic','aa',true,1,true)`, other, channel); err != nil {
			t.Fatal(err)
		}
		for _, id := range []uuid.UUID{e, other} {
			entry, err := item.InstalledWithEmptyRemoval(f.ctx, tx, id, declaration, fixturePreparationIdentity, version, requested)
			if err != nil || (entry != nil) != (id == e) {
				t.Fatalf("same enrolment %t: entry %+v, %v", id == e, entry, err)
			}
		}
	})
	// A replay does not reproject or give the evidence a new timestamp.
	send(installed, marker)
	f.release(t, 1)
	f.release(t, 0)
	steps := f.sequence(t)
	wantStep(t, steps, appinstall.StepPreparation, appinstall.SequenceInstalled, "")
	wantStep(t, steps, appinstall.StepHomebrew, appinstall.SequenceSent, "")
	wantStep(t, steps, appinstall.StepAgent, appinstall.SequenceHeld, appinstall.SequenceWaitingForHomebrew)
	if got := steps[appinstall.StepPreparation].ObservedAt; got == nil || !got.Equal(original) {
		t.Fatalf("preparation observation = %v, want original %v", got, original)
	}
	if f.declaredDeliveries(t, fixturePreparationIdentity) != 1 || f.declaredDeliveries(t, "sh.brew.homebrew") != 1 {
		t.Fatal("repeated preparation or Homebrew")
	}
	var unchanged bool
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT device_facts->'items' @> jsonb_build_array(jsonb_build_object('statusItem','package.list','state','invalid','reportId',$2::uuid)) FROM mdm_enrolment_device_facts WHERE enrolment_id=$1`, e, report).Scan(&unchanged); err != nil || !unchanged {
		t.Fatalf("original invalid report changed: %v", err)
	}
}

func TestHeldPreparationRejectsReappliedReports(t *testing.T) {
	t.Parallel()
	f, send, installed := startHeldSequence(t)
	marker := map[string]any{"identifier": "", "_removed": true}
	failed := map[string]any{"identifier": fixturePreparationIdentity, "declaration-identifier": installed["declaration-identifier"], "state": "failed"}
	// Only the first two arrivals get new report IDs. The two reapplications
	// replace the same fact, hiding the intervening failure from the list.
	for range 2 {
		send(failed, marker)
		send(installed, marker)
		f.markPackageListInvalid(t)
	}
	f.release(t, 0)
	steps := f.sequence(t)
	wantStep(t, steps, appinstall.StepHomebrew, appinstall.SequenceHeld, appinstall.SequenceWaitingForPreparation)
	wantStep(t, steps, appinstall.StepAgent, appinstall.SequenceHeld, appinstall.SequenceWaitingForHomebrew)

	// Even a failure first seen before publication could have been reapplied.
	if tag, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_declaration_status_reports
 SET received_at=received_at-interval '1 day' WHERE enrolment_id=$1
 AND report #>> '{StatusItems,package,list,0,state}'='failed'`, uuid.MustParse(f.input.EnrolmentID)); err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("backdate first failure: %v, %v", tag, err)
	}
	f.release(t, 0)
	if f.declaredDeliveries(t, "sh.brew.homebrew") != 0 {
		t.Fatal("published Homebrew after ambiguous preparation reports")
	}
}

func TestHeldPreparationRejectsUnprovenReports(t *testing.T) {
	t.Parallel()
	f, send, installed := startHeldSequence(t)
	marker := map[string]any{"identifier": "", "_removed": true}
	check := func() {
		t.Helper()
		f.release(t, 0)
		steps := f.sequence(t)
		wantStep(t, steps, appinstall.StepHomebrew, appinstall.SequenceHeld, appinstall.SequenceWaitingForPreparation)
		wantStep(t, steps, appinstall.StepAgent, appinstall.SequenceHeld, appinstall.SequenceWaitingForHomebrew)
	}
	for key, value := range map[string]string{"state": "failed", "version": "wrong", "declaration-identifier": "replaced"} {
		before := installed[key]
		installed[key] = value
		send(installed, marker)
		f.markPackageListInvalid(t)
		check()
		installed[key] = before
	}
	send(installed, map[string]any{"identifier": "", "_removed": true, "state": "failed"})
	check()
	send(installed, marker, map[string]any{"identifier": "other", "declaration-identifier": installed["declaration-identifier"], "state": "failed"})
	f.markPackageListInvalid(t)
	check()
	send(installed, marker)
	f.markPackageListInvalid(t)
	check() // The conflicting receipt is still in the incremental list.
	send(map[string]any{"identifier": "other", "_removed": true}, map[string]any{"identifier": ""})
	check() // The retained installed row is not from this latest invalid report.
	failed := map[string]any{"identifier": fixturePreparationIdentity, "declaration-identifier": installed["declaration-identifier"], "state": "failed"}
	send(failed, marker)
	send(installed, marker) // Content deduplication points back before the failure.
	f.markPackageListInvalid(t)
	check()
}

func TestHeldStepsAreReleasedInOrderOnceTheMacReportsTheStepBefore(t *testing.T) {
	t.Parallel()
	f := newAgentFixture(t)
	report := f.packageReporter(t)
	f.recordHomebrewPin(t, fixtureHomebrewPin())
	if got := f.sequence(t); len(got) != 0 {
		t.Fatalf("a Mac with no preparation or Homebrew request reports a sequence: %+v", got)
	}
	preparation, err := f.service.CreateAgent(f.ctx, f.session, f.preparationInput())
	if err != nil {
		t.Fatal(err)
	}
	homebrew, err := f.service.CreateAgent(f.ctx, f.session, f.homebrewInput())
	if err != nil || homebrew.State != "held" {
		t.Fatalf("Homebrew = %+v, %v; want held", homebrew, err)
	}
	agent, err := f.service.CreateAgent(f.ctx, f.session, f.input)
	if err != nil || agent.State != "held" {
		t.Fatalf("agent = %+v, %v; want held", agent, err)
	}
	steps := f.sequence(t)
	wantStep(t, steps, appinstall.StepPreparation, appinstall.SequenceSent, "")
	wantStep(t, steps, appinstall.StepHomebrew, appinstall.SequenceHeld, appinstall.SequenceWaitingForPreparation)
	wantStep(t, steps, appinstall.StepAgent, appinstall.SequenceHeld, appinstall.SequenceWaitingForHomebrew)

	f.release(t, 0)
	if got := f.declaredDeliveries(t, "sh.brew.homebrew"); got != 0 {
		t.Fatalf("Homebrew published before the preparation package was installed: %d", got)
	}

	report(installedPackage(preparation, fixturePreparationIdentity, "1.2.3"))
	f.release(t, 1)
	var declaration *uuid.UUID
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT declaration_id FROM mdm_agent_package_deliveries WHERE id=$1 AND bundle_identifier='sh.brew.homebrew' AND route='declaration'`, homebrew.ID).Scan(&declaration); err != nil || declaration == nil {
		t.Fatalf("released Homebrew is not the audited delivery %s with a declaration: %v", homebrew.ID, err)
	}
	if got := f.declaredDeliveries(t, f.input.BundleIdentifier); got != 0 {
		t.Fatalf("agent published before Homebrew was installed: %d", got)
	}
	steps = f.sequence(t)
	wantStep(t, steps, appinstall.StepPreparation, appinstall.SequenceInstalled, "")
	wantStep(t, steps, appinstall.StepHomebrew, appinstall.SequenceSent, "")
	wantStep(t, steps, appinstall.StepAgent, appinstall.SequenceHeld, appinstall.SequenceWaitingForHomebrew)

	report(installedPackage(preparation, fixturePreparationIdentity, "1.2.3"), map[string]any{"identifier": "sh.brew.homebrew", "declaration-identifier": "app.brewmdm.agent-package." + homebrew.ID, "state": "failed"})
	f.release(t, 0)
	wantStep(t, f.sequence(t), appinstall.StepAgent, appinstall.SequenceHeld, appinstall.SequenceHomebrewFailed)

	report(installedPackage(preparation, fixturePreparationIdentity, "1.2.3"), installedPackage(homebrew, "sh.brew.homebrew", fixtureHomebrewVersion))
	f.release(t, 1)
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT declaration_id FROM mdm_agent_package_deliveries WHERE id=$1 AND route='declaration'`, agent.ID).Scan(&declaration); err != nil || declaration == nil {
		t.Fatalf("released agent is not the audited delivery %s with a declaration: %v", agent.ID, err)
	}
	wantStep(t, f.sequence(t), appinstall.StepAgent, appinstall.SequenceSent, "")
	f.release(t, 0)
}

func TestFreshMacSequenceDoesNotDowngradeReportedAgent(t *testing.T) {
	t.Parallel()
	f := newAgentFixture(t)
	report := f.packageReporter(t)
	f.recordHomebrewPin(t, fixtureHomebrewPin())
	preparation, err := f.service.CreateAgent(f.ctx, f.session, f.preparationInput())
	if err != nil {
		t.Fatal(err)
	}
	prepInstalled := installedPackage(preparation, fixturePreparationIdentity, "1.2.3")
	report(prepInstalled)
	homebrew, err := f.service.CreateAgent(f.ctx, f.session, f.homebrewInput())
	if err != nil || homebrew.State != "declared" {
		t.Fatalf("Homebrew = %+v, %v; want declared", homebrew, err)
	}
	input := f.input
	input.BundleIdentifier = "app.brewmdm.agent.production"
	input.ExpectedVersion = "2.3.0-wave.9.abcdef0-production"
	agent, err := f.service.CreateAgent(f.ctx, f.session, input)
	if err != nil || agent.State != "held" {
		t.Fatalf("agent = %+v, %v; want held", agent, err)
	}

	report(prepInstalled, installedPackage(homebrew, "sh.brew.homebrew", fixtureHomebrewVersion),
		map[string]any{"identifier": input.BundleIdentifier, "declaration-identifier": "example.test.existing-agent", "version": "2.3.0-wave.10.abcdef1-production", "state": "installed"})
	if _, err := f.service.ReleaseHeldAgentPackages(f.ctx); err != nil {
		t.Fatal(err)
	}
	if f.declaredDeliveries(t, input.BundleIdentifier) != 0 {
		t.Fatal("fresh-Mac sequence published an older agent over the reported installed agent")
	}
	wantStep(t, f.sequence(t), appinstall.StepAgent, appinstall.SequenceInstalled, "")
}

func TestAHeldHomebrewEndsWhenTheApprovedInstallerChanges(t *testing.T) {
	t.Parallel()
	f := newAgentFixture(t)
	report := f.packageReporter(t)
	f.recordHomebrewPin(t, fixtureHomebrewPin())
	preparation, err := f.service.CreateAgent(f.ctx, f.session, f.preparationInput())
	if err != nil {
		t.Fatal(err)
	}
	if homebrew, err := f.service.CreateAgent(f.ctx, f.session, f.homebrewInput()); err != nil || homebrew.State != "held" {
		t.Fatalf("Homebrew = %+v, %v; want held", homebrew, err)
	}
	other := sha256.Sum256([]byte("a later release"))
	f.recordHomebrewPin(t, "7.0.22 "+hex.EncodeToString(other[:])+" 17")
	report(installedPackage(preparation, fixturePreparationIdentity, "1.2.3"))
	f.release(t, 0)
	if got := f.declaredDeliveries(t, "sh.brew.homebrew"); got != 0 {
		t.Fatalf("a Homebrew release no longer approved was published: %d", got)
	}
	wantStep(t, f.sequence(t), appinstall.StepHomebrew, appinstall.SequenceNotRequested, "")
}

func (f agentFixture) recordRuntimeSetting(t *testing.T, key, value string) {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.MigrationPool().Exec(f.ctx, `INSERT INTO runtime_settings(key,value,revision,updated_by_user_id,updated_by_session_id,updated_at)
 VALUES($1,$2,1,$3,$4,clock_timestamp())
 ON CONFLICT (key) DO UPDATE SET value=EXCLUDED.value, revision=runtime_settings.revision+1, updated_at=EXCLUDED.updated_at`, key, encoded, f.session.UserID, f.session.ID); err != nil {
		t.Fatal(err)
	}
}

// joinRollout puts the fixture Mac in a group with automatic agent rollout on:
// the automatic sequence installs only there.
func (f agentFixture) joinRollout(t *testing.T) {
	t.Helper()
	group, target := uuid.New(), uuid.New()
	tx, err := f.h.MigrationPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	for _, id := range []uuid.UUID{group, target} {
		digest := sha256.Sum256(id[:])
		if _, err := tx.Exec(f.ctx, `INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,$2,1,$3,clock_timestamp(),clock_timestamp())`, id, "Group "+id.String(), f.session.UserID); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(f.ctx, `INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,1,$2,$3,$4,clock_timestamp())`, id, "Group "+id.String(), digest[:], f.session.UserID); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := tx.Exec(f.ctx, `INSERT INTO device_group_enrolment_membership_spans(group_id,added_revision,enrolment_id) VALUES($1,1,$2)`, group, f.input.EnrolmentID); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(f.ctx, `INSERT INTO runtime_settings(key,value,revision,updated_by_user_id,updated_by_session_id,updated_at) VALUES($1,$2::jsonb,1,$3,$4,clock_timestamp())`,
		runtimesettings.AgentRolloutKey(group), `[true,"`+target.String()+`"]`, f.session.UserID, f.session.ID); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
}

type freshMacReleaseTransport func(*http.Request) (*http.Response, error)

func (transport freshMacReleaseTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return transport(req)
}

func (f agentFixture) releaseChannelFixture(t *testing.T, omitSelectedDigest bool) {
	t.Helper()
	const repo = "m7kni/brewmdm-macos-agent"
	makeRelease := func(version string, prerelease bool, omitDigest bool) map[string]any {
		tag := "v" + version
		pkgVersion := version + "-production"
		assets := []map[string]any{}
		for i, prefix := range []string{"BrewMDM-Homebrew-Preparation-", "BrewMDM-"} {
			name := prefix + pkgVersion + ".pkg"
			digest := sha256.Sum256([]byte(name))
			digestText := "sha256:" + hex.EncodeToString(digest[:])
			if i == 1 && omitDigest {
				digestText = ""
			}
			assets = append(assets, map[string]any{"name": name, "state": "uploaded", "size": 11 + i, "digest": digestText,
				"browser_download_url": "https://github.com/" + repo + "/releases/download/" + tag + "/" + name})
		}
		return map[string]any{"tag_name": tag, "draft": false, "prerelease": prerelease, "assets": assets}
	}
	body, err := json.Marshal([]any{makeRelease("2.4.0-wave.9.abcdef0", false, omitSelectedDigest),
		makeRelease("3.0.0", true, false), makeRelease("2.4.0-wave.10.abcdef1", false, false), makeRelease("2.3.0", false, false)})
	if err != nil {
		t.Fatal(err)
	}
	f.service.WithFreshMacReleaseTransport(freshMacReleaseTransport(func(req *http.Request) (*http.Response, error) {
		if req.Method != http.MethodGet || req.URL.String() != "https://api.github.com/repos/"+repo+"/releases?per_page=100" || req.Header.Get("Authorization") != "" || req.Header.Get("Cookie") != "" {
			t.Errorf("release request did not use the unauthenticated public list: %s", req.URL)
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(string(body)))}, nil
	}))
}

func TestMissingReleaseDigestStartsNothingAndRecoversWhenPublished(t *testing.T) {
	t.Parallel()
	f := newAgentFixture(t)
	f.joinRollout(t)
	f.recordHomebrewPin(t, fixtureHomebrewPin())
	f.recordRuntimeSetting(t, "mdm.freshMac.releaseChannel", "latest -1")
	f.releaseChannelFixture(t, true)
	if started, err := f.service.StartFreshMacSequences(f.ctx); err == nil || started != 0 || f.declaredDeliveries(t, fixturePreparationIdentity) != 0 {
		t.Fatalf("missing digest: started %d, err %v; want refusal and no preparation", started, err)
	}
	f.releaseChannelFixture(t, false)
	if started, err := f.service.StartFreshMacSequences(f.ctx); err != nil || started != 1 {
		t.Fatalf("after publication: started %d, err %v; want one sequence", started, err)
	}
	const selectedVersion = "2.4.0-wave.9.abcdef0-production"
	steps := f.sequence(t)
	for _, step := range []string{appinstall.StepPreparation, appinstall.StepAgent} {
		got := steps[step].RequestedVersion
		if got == nil || *got != selectedVersion {
			t.Fatalf("%s did not select the requested stable release: %v", step, got)
		}
	}
	var manifestURL string
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT manifest_url FROM mdm_agent_package_deliveries
 WHERE enrolment_id=$1 AND bundle_identifier=$2`, uuid.MustParse(f.input.EnrolmentID), fixturePreparationIdentity).Scan(&manifestURL); err != nil {
		t.Fatal(err)
	}
	_, manifestPath, _ := strings.Cut(manifestURL, "/mdm/v1/applications/")
	body, err := f.service.Manifest(f.ctx, strings.TrimSuffix(manifestPath, "/manifest"))
	if err != nil {
		t.Fatal(err)
	}
	var manifest struct {
		Items []struct {
			Assets []struct {
				URL       string   `plist:"url"`
				ChunkSize int      `plist:"sha256-size"`
				Chunks    []string `plist:"sha256s"`
			} `plist:"assets"`
		} `plist:"items"`
	}
	if err := plist.Unmarshal(body, &manifest); err != nil || len(manifest.Items) != 1 || len(manifest.Items[0].Assets) != 1 {
		t.Fatalf("delivered manifest = %+v, %v; want a single package asset", manifest, err)
	}
	asset := manifest.Items[0].Assets[0]
	name := "BrewMDM-Homebrew-Preparation-" + selectedVersion + ".pkg"
	digest := sha256.Sum256([]byte(name))
	if asset.URL != "https://github.com/m7kni/brewmdm-macos-agent/releases/download/v2.4.0-wave.9.abcdef0/"+name || asset.ChunkSize != 11 || len(asset.Chunks) != 1 || asset.Chunks[0] != hex.EncodeToString(digest[:]) {
		t.Fatalf("delivered preparation was not pinned to the selected release: %+v", asset)
	}
}

func TestStartFreshMacSequencesDoesNotLoopAfterHomebrewPinChanges(t *testing.T) {
	t.Parallel()
	f := newAgentFixture(t)
	f.joinRollout(t)
	report := f.packageReporter(t)
	f.releaseChannelFixture(t, false)
	f.recordHomebrewPin(t, fixtureHomebrewPin())

	started, err := f.service.StartFreshMacSequences(f.ctx)
	if err != nil || started != 1 {
		t.Fatalf("StartFreshMacSequences = %d, %v; want 1", started, err)
	}
	var events, matched int
	if err := f.h.MigrationPool().QueryRow(f.ctx, `WITH requests AS (
 SELECT id, bundle_identifier, expected_version, package_sha256, requested_at FROM mdm_agent_package_deliveries WHERE enrolment_id=$1
 UNION ALL
 SELECT id, bundle_identifier, expected_version, package_sha256, requested_at FROM mdm_agent_package_holds WHERE enrolment_id=$1
)
SELECT count(*), count(DISTINCT r.id)
 FROM audit_events a LEFT JOIN requests r ON a.data->>'deliveryId'=r.id::text
 AND a.actor_user_id IS NULL AND a.data->>'actorKind'='fresh-mac-sequence'
 AND a.data->>'purpose'='agent' AND a.data->>'route'='declaration'
 AND a.data->>'bundleIdentifier'=r.bundle_identifier AND a.data->>'expectedVersion'=r.expected_version
 AND a.data->>'packageSha256'=encode(r.package_sha256,'hex') AND a.occurred_at=r.requested_at
 WHERE a.event_type='mdm.application.delivery-requested' AND a.subject_id=$1`, uuid.MustParse(f.input.EnrolmentID)).Scan(&events, &matched); err != nil {
		t.Fatal(err)
	}
	if events != 3 || matched != 3 {
		t.Fatalf("automatic delivery audit events=%d matched requests=%d, want one for preparation and each hold", events, matched)
	}
	var prepID uuid.UUID
	var chunkSize int
	if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT id, chunk_size FROM mdm_agent_package_deliveries WHERE enrolment_id=$1 AND bundle_identifier=$2`, uuid.MustParse(f.input.EnrolmentID), fixturePreparationIdentity).Scan(&prepID, &chunkSize); err != nil || chunkSize != 11 {
		t.Fatalf("preparation delivery = %s chunk %d (%v); want chunk_size=11", prepID, chunkSize, err)
	}

	other := sha256.Sum256([]byte("a later release"))
	f.recordHomebrewPin(t, "7.0.22 "+hex.EncodeToString(other[:])+" 17")
	report(map[string]any{"identifier": fixturePreparationIdentity, "declaration-identifier": "app.brewmdm.agent-package." + prepID.String(), "version": "2.4.0-wave.10.abcdef1-production", "state": "installed"})
	f.release(t, 0)
	if got := f.declaredDeliveries(t, "sh.brew.homebrew"); got != 0 {
		t.Fatalf("a Homebrew release no longer approved was published: %d", got)
	}
	if got := f.declaredDeliveries(t, "app.brewmdm.agent.production"); got != 0 {
		t.Fatalf("held agent was published after its Homebrew hold expired: %d", got)
	}
	steps := f.sequence(t)
	wantStep(t, steps, appinstall.StepHomebrew, appinstall.SequenceNotRequested, "")
	wantStep(t, steps, appinstall.StepAgent, appinstall.SequenceNotRequested, "")

	// A hold expiring in the current generation must not re-trigger the automatic sequence in a loop.
	if started, err := f.service.StartFreshMacSequences(f.ctx); err != nil || started != 0 {
		t.Fatalf("second StartFreshMacSequences = %d, %v; want 0", started, err)
	}
}
