package appinstall_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"math/big"
	"testing"
	"time"

	"github.com/google/uuid"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/checkin"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/micromdm/nanomdm/mdm"
)

func TestAgentPackageStatusFromAcceptedReport(t *testing.T) {
	t.Parallel()
	f := newAgentFixture(t)
	delivery, err := f.service.CreateAgent(f.ctx, f.session, f.input)
	if err != nil {
		t.Fatal(err)
	}
	e := uuid.MustParse(f.input.EnrolmentID)
	var identifier, channel string
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, e).Scan(&channel); err != nil {
		t.Fatal(err)
	}
	if err := f.h.ApplicationPool().QueryRow(f.ctx, `SELECT identifier FROM mdm_declarations WHERE id=$1`, *delivery.DeclarationID).Scan(&identifier); err != nil {
		t.Fatal(err)
	}
	// A generated fixture certificate exercises the accepted-report signer boundary.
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
	if _, err := f.h.MigrationPool().Exec(f.ctx, `INSERT INTO mdm_scep_identities(certificate_sha256,certificate_der,device_channel_id,expires_at) VALUES($1,$2,$3,clock_timestamp()+interval '1 hour')`, digest[:], signer, channel); err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_certificate_auth_associations SET certificate_sha256=$2 WHERE device_channel_id=$1`, channel, digest[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := f.h.MigrationPool().Exec(f.ctx, `INSERT INTO mdm_issued_profile_identities(certificate_sha256,challenge_sha256) SELECT $1,challenge_sha256 FROM mdm_issued_profile_identities LIMIT 1`, digest[:]); err != nil {
		t.Fatal(err)
	}
	engine := declarative.NewPostgresEngine(f.h.ApplicationPool(), false).WithStatusSubscriptionsEnabled(true)
	serve := func(endpoint string, data []byte) (declarative.Response, error) {
		return engine.Serve(f.ctx, declarative.Request{EnrolmentID: e, Channel: mdmboundary.EnrolmentChannel{NormalisedID: channel, DeviceChannelID: channel, Type: "device"}, SignerCertificateDER: signer, RequireIssuedIdentity: true, Endpoint: endpoint, Data: data})
	}
	served, err := serve("declaration/configuration/"+identifier, nil)
	if err != nil {
		t.Fatal(err)
	}
	var configuration struct {
		Type, Identifier string
		Payload          struct {
			ManifestURL       string
			InstallBehavior   struct{ Install string }
			UninstallBehavior json.RawMessage
		}
	}
	if err := json.Unmarshal(served.Body, &configuration); err != nil || configuration.Type != "com.apple.configuration.package" || configuration.Identifier != identifier || configuration.Payload.ManifestURL != delivery.ManifestURL || configuration.Payload.InstallBehavior.Install != "Required" || configuration.Payload.UninstallBehavior != nil {
		t.Fatalf("delivery did not serve a required package with default removal: %s (%v)", served.Body, err)
	}
	activation, err := serve("declaration/activation/"+identifier+".activation", nil)
	if err != nil {
		t.Fatal(err)
	}
	var linked struct {
		Type    string
		Payload struct{ StandardConfigurations []string }
	}
	if err := json.Unmarshal(activation.Body, &linked); err != nil || linked.Type != "com.apple.activation.simple" || len(linked.Payload.StandardConfigurations) != 1 || linked.Payload.StandardConfigurations[0] != identifier {
		t.Fatalf("delivery did not serve its linked activation: %s (%v)", activation.Body, err)
	}
	report := func(items any, full bool, unavailable bool) {
		t.Helper()
		errors := []any{}
		if unavailable {
			errors = append(errors, map[string]any{"StatusItem": "package.list", "Reasons": []any{map[string]any{"Code": "unavailable"}}})
		}
		payload, err := json.Marshal(map[string]any{"StatusItems": items, "Errors": errors, "FullReport": full})
		if err != nil {
			t.Fatal(err)
		}
		_, err = serve("status", payload)
		if err != nil {
			t.Fatal(err)
		}
	}
	read := func() appinstall.AgentPackageStatus {
		t.Helper()
		tx, err := f.h.ApplicationPool().Begin(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(f.ctx) }()
		rows, truncated, err := appinstall.ReadAgentPackages(f.ctx, tx, e, 100)
		if err != nil || truncated || len(rows) != 1 {
			t.Fatalf("agent declaration missing from read: rows=%+v err=%v", rows, err)
		}
		return rows[0]
	}
	if got := read(); got.Observation != "unknown" || got.InstalledVersion != nil || got.DeclaredVersion != "2.0" {
		t.Fatalf("intent claimed installation: %+v", got)
	}
	packageItem := func(version, state string) map[string]any {
		return map[string]any{"identifier": "com.example.actual-package-receipt", "declaration-identifier": identifier, "version": version, "state": state}
	}
	report(map[string]any{"package.list": []any{packageItem("1.0", "installed")}}, true, false)
	got := read()
	if got.Observation != "observed" || got.InstalledVersion == nil || *got.InstalledVersion != "1.0" || got.ReportID == nil || got.ObservedAt == nil {
		t.Fatalf("installed version mismatch lost: %+v", got)
	}
	firstReport := *got.ReportID
	t.Run("observation follows a backwards clock correction", func(t *testing.T) {
		// Keep the accepted receipt and declaration intact. Model a server
		// clock that was a day ahead when it stamped the package list.
		tx, err := f.h.MigrationPool().Begin(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(f.ctx) }()
		before := got.ObservedAt.UTC().Format(time.RFC3339Nano)
		ahead := got.ObservedAt.UTC().Add(24 * time.Hour).Format(time.RFC3339Nano)
		tag, err := tx.Exec(f.ctx, `UPDATE mdm_enrolment_device_facts
 SET device_facts=replace(device_facts::text,$2,$3)::jsonb
 WHERE enrolment_id=$1 AND strpos(device_facts::text,$2)>0`, e, before, ahead)
		if err != nil || tag.RowsAffected() != 1 {
			t.Fatalf("move report time: %v, %v", tag, err)
		}
		rows, truncated, err := appinstall.ReadAgentPackages(f.ctx, tx, e, 100)
		if err != nil || truncated || len(rows) != 1 || !rows[0].IntentCurrent {
			t.Fatalf("missing delivery intent: %+v, %v", rows, err)
		}
		if rows[0].Observation != "unknown" || rows[0].InstalledVersion != nil || rows[0].ReportID != nil {
			t.Fatalf("future package report supplied installation evidence: %+v", rows[0])
		}
	})
	t.Run("observation predates the delivery", func(t *testing.T) {
		// Use the accepted report above, but move the request time after it in
		// this rolled-back fixture. The identifier and generation still match.
		tx, err := f.h.MigrationPool().Begin(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(f.ctx) }()
		if _, err := tx.Exec(f.ctx, `UPDATE mdm_agent_package_deliveries SET requested_at=$2 WHERE id=$1`, delivery.ID, got.ObservedAt.Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		status, err := appinstall.ReadSelectedAgentPackage(f.ctx, tx, uuid.MustParse(delivery.ID), e)
		if err != nil || status == nil || !status.IntentCurrent {
			t.Fatalf("expected current delivery intent, got %+v (%v)", status, err)
		}
		if status.Observation != "unknown" || status.InstalledVersion != nil || status.ReportID != nil {
			t.Fatalf("pre-delivery package status became current evidence: %+v", status)
		}
	})
	report(map[string]any{"package.list": []any{packageItem("2.0", "queued")}}, false, false)
	if got := read(); got.InstalledVersion != nil || got.PackageState == nil || *got.PackageState != "queued" || *got.ReportID == firstReport {
		t.Fatalf("queued desired version became installed: %+v", got)
	}
	// An offer, an install in flight and a failure each read as their own
	// package.list state, and only "installed" with a version is an install.
	for _, state := range []string{"optional", "prompting-for-consent", "downloading", "installing", "failed"} {
		report(map[string]any{"package.list": []any{packageItem("2.0", state)}}, false, false)
		if got := read(); got.Observation != "observed" || got.PackageState == nil || *got.PackageState != state || got.InstalledVersion != nil {
			t.Fatalf("state %s: %+v", state, got)
		}
	}
	report(map[string]any{}, false, true)
	if got := read(); got.Observation != "unavailable" || got.InstalledVersion != nil {
		t.Fatalf("unavailable retained installed evidence: %+v", got)
	}
	report(map[string]any{"package.list": []any{packageItem("2.0", "bogus")}}, false, false)
	if got := read(); got.Observation != "unavailable" || got.InstalledVersion != nil {
		t.Fatalf("malformed retained installed evidence: %+v", got)
	}
	report(map[string]any{"package.list": []any{packageItem("2.0", "installed")}}, true, false)
	if got := read(); got.InstalledVersion == nil || *got.InstalledVersion != "2.0" {
		t.Fatalf("full replacement did not repair: %+v", got)
	}
	report(map[string]any{"package.list": []any{}}, true, false)
	if got := read(); got.Observation != "unknown" || got.InstalledVersion != nil {
		t.Fatalf("absence became installed: %+v", got)
	}
	report(map[string]any{"package.list": []any{map[string]any{"identifier": f.input.BundleIdentifier, "version": "2.0", "state": "installed"}}}, true, false)
	if got := read(); got.Observation != "unknown" || got.InstalledVersion != nil {
		t.Fatalf("bundle-name heuristic associated package: %+v", got)
	}
	report(map[string]any{"package.list": []any{packageItem("2.0", "installed"), map[string]any{"identifier": "second-receipt", "declaration-identifier": identifier, "version": "3.0", "state": "installed"}}}, true, false)
	if got := read(); got.Observation != "unknown" || got.InstalledVersion != nil {
		t.Fatalf("ambiguous declaration association selected a package: %+v", got)
	}
	report(map[string]any{"package.list": []any{packageItem("2.0", "installed")}}, true, false)
	report(map[string]any{"package.list": []any{map[string]any{"identifier": "com.example.actual-package-receipt", "_removed": true}}}, false, false)
	if got := read(); got.InstalledVersion != nil || got.Observation != "unknown" {
		t.Fatalf("removed package retained installed version: %+v", got)
	}
	report(map[string]any{"package.list": []any{packageItem("2.0", "installed")}}, true, false)
	if _, err := f.h.MigrationPool().Exec(f.ctx, `UPDATE mdm_enrolment_device_facts SET authentication_generation=NULL WHERE enrolment_id=$1`, e); err != nil {
		t.Fatal(err)
	}
	if got := read(); got.Observation != "unknown" || got.InstalledVersion != nil {
		t.Fatalf("legacy unattributed projection became installed: %+v", got)
	}
	report(map[string]any{"package.list": []any{packageItem("2.1", "installed")}}, true, false)
	if err := checkin.NewPostgresService(f.h.ApplicationPool(), nil).Authenticate(f.ctx, &mdm.Authenticate{Enrollment: mdm.Enrollment{UDID: channel}}); err != nil {
		t.Fatal(err)
	}
	if got := read(); got.Observation != "unknown" || got.IntentCurrent || got.InstalledVersion != nil {
		t.Fatalf("same enrolment UUID reused stale package evidence: %+v", got)
	}
}
