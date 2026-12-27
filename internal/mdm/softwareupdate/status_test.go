package softwareupdate

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"math/big"
	"testing"
	"time"

	"github.com/google/uuid"
	mdmboundary "github.com/m7kni/brewmdm-control-plane/internal/mdm"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/statusfacts"
)

func pointer[T any](value T) *T { return &value }
func ordinaryFacts(t *testing.T, version, build string) DeviceUpdateFacts {
	t.Helper()
	facts := reportedFacts(map[string]any{"softwareupdate.device-id": "D", "device.operating-system.version": version, "device.operating-system.build-version": build})
	catalogue, err := ParseCatalogue([]byte(`{"PublicAssetSets":{"macOS":[{"ProductVersion":"27.0.1","Build":"BASE","PostingDate":"2026-09-01","ExpirationDate":"2026-12-01","SupportedDevices":["D"]}]}}`))
	if err != nil {
		t.Fatal(err)
	}
	facts.Catalogue = catalogue
	return facts
}
func TestSoftwareUpdateClassificationUsesNumericVersionsAndValidEvidence(t *testing.T) {
	target := TargetChoice{ProductVersion: "27.0.1", BuildSelection: "version-only"}
	for _, test := range []struct {
		version, build string
		want           MemberDisposition
		wantError      bool
	}{
		{"27.1", "OTHER", DispositionAlreadyNewer, false},
		{"27.0.10", "OTHER", DispositionAlreadyNewer, false},
		{"27.0.1", "BASE", DispositionCompliant, false},
		{"27.0.1", "LEXICALLY-HIGHER", "", true},
		{"26.9", "OLD", DispositionEnforced, false},
		{"027.1", "OTHER", "", true},
	} {
		facts := ordinaryFacts(t, test.version, test.build)
		got, err := ClassifyMember(facts, target)
		if (err != nil) != test.wantError || got != test.want {
			t.Fatalf("version=%s build=%s: got %q %v", test.version, test.build, got, err)
		}
	}
	for _, test := range []struct {
		a, b string
		want int
	}{{"27.0", "27.0.0", 0}, {"27.0.10", "27.0.2", 1}, {"999999999999999999999999999999", "27", 1}} {
		cmp, err := compareVersions(test.a, test.b)
		if err != nil || cmp != test.want {
			t.Fatalf("numeric comparison %s/%s: %d %v", test.a, test.b, cmp, err)
		}
	}
	facts := ordinaryFacts(t, "27.1", "OTHER")
	for i := range facts.DeviceFacts.Items {
		if facts.DeviceFacts.Items[i].StatusItem == "device.operating-system.version" {
			facts.DeviceFacts.Items[i].State = "invalid"
			facts.DeviceFacts.Items[i].Value = []byte("null")
		}
	}
	if _, err := ClassifyMember(facts, target); err == nil {
		t.Fatal("invalid evidence manufactured skip")
	}
	facts = ordinaryFacts(t, "27.1", "OTHER")
	facts.ReportReceivedAt = nil
	if _, err := ClassifyMember(facts, target); err == nil {
		t.Fatal("missing original receipt manufactured skip")
	}
	supplemental := TargetChoice{ProductVersion: "27.0.1", BuildSelection: "supplemental-build", Build: pointer("SUPPLEMENT"), ProductVersionExtra: pointer("(a)"), PrerequisiteBuild: pointer("BASE")}
	facts = reportedFacts(map[string]any{"device.operating-system.version": "27.0.1", "device.operating-system.build-version": "BASE", "device.operating-system.supplemental.build-version": "SUPPLEMENT", "device.operating-system.supplemental.extra-version": "(a)"})
	if got, err := ClassifyMember(facts, supplemental); err != nil || got != DispositionCompliant {
		t.Fatalf("exact supplemental compliance lost: %s %v", got, err)
	}
}

// Constructed from the accepted softwareupdate.* status contract, not recorded
// from a device. Exercise actual ingestion, PostgreSQL reader and public JSON.
func TestSoftwareUpdateInstallStateProgressFromTransactionBoundary(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	h := updateHarness(ctx, t)
	engine := declarative.NewPostgresEngine(h.ApplicationPool(), false).WithStatusSubscriptionsEnabled(true)
	id, channel := uuid.New(), "update-status-"+uuid.NewString()
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,authentication_generation) VALUES($1,'macos','Mac','macOS','27.0',gen_random_uuid())`, channel); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally,supervised) VALUES($1,$2,$2,'device','com.example.test','magic','aa',true,1,true)`, id, channel); err != nil {
		t.Fatal(err)
	}
	if err := engine.Enable(ctx, id, "update-status-test"); err != nil {
		t.Fatal(err)
	}
	signerDER := seedCanonicalStatusSigner(ctx, t, h, channel)
	ingest := func(raw string) {
		t.Helper()
		if _, err := engine.Serve(ctx, declarative.Request{EnrolmentID: id, Channel: mdmboundary.EnrolmentChannel{NormalisedID: channel, DeviceChannelID: channel, Type: "device"}, SignerCertificateDER: signerDER, Endpoint: "status", Data: []byte(raw)}); err != nil {
			t.Fatal(err)
		}
	}
	type observedProgress struct {
		facts         DeviceUpdateFacts
		factsJSON     []byte
		installState  Evidence[string]
		installReason Evidence[statusfacts.InstallReason]
		pending       Evidence[statusfacts.PendingVersion]
		failureReason Evidence[statusfacts.FailureReason]
		stateJSON     []byte
	}
	read := func() observedProgress {
		t.Helper()
		tx, err := h.ApplicationPool().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer rollbackPollTransaction(tx)
		facts, err := ReadDeviceUpdateFactsTx(ctx, tx, id)
		if err != nil {
			t.Fatal(err)
		}
		batch, err := ReadDeviceUpdateFactsManyTx(ctx, tx, []uuid.UUID{id})
		if err != nil {
			t.Fatal(err)
		}
		singleJSON, err := json.Marshal(facts)
		if err != nil {
			t.Fatal(err)
		}
		batchJSON, err := json.Marshal(batch[id])
		if err != nil || !bytes.Equal(batchJSON, singleJSON) {
			t.Fatalf("batch facts differ from single-device facts: %v", err)
		}
		document, err := validatedDocument(facts)
		if err != nil {
			t.Fatal(err)
		}
		installState, err := itemEvidence[string](document, "softwareupdate.install-state")
		if err != nil {
			t.Fatal(err)
		}
		installReason, err := itemEvidence[statusfacts.InstallReason](document, "softwareupdate.install-reason")
		if err != nil {
			t.Fatal(err)
		}
		pending, err := itemEvidence[statusfacts.PendingVersion](document, "softwareupdate.pending-version")
		if err != nil {
			t.Fatal(err)
		}
		failureReason, err := itemEvidence[statusfacts.FailureReason](document, "softwareupdate.failure-reason")
		if err != nil {
			t.Fatal(err)
		}
		stateJSON, err := json.Marshal(installState)
		if err != nil {
			t.Fatal(err)
		}
		return observedProgress{
			facts:         facts,
			factsJSON:     singleJSON,
			installState:  installState,
			installReason: installReason,
			pending:       pending,
			failureReason: failureReason,
			stateJSON:     stateJSON,
		}
	}
	body := `{"StatusItems":{"softwareupdate.install-state":"downloading","softwareupdate.install-reason":{"reason":["declaration"],"declaration-id":"owned.base"},"softwareupdate.pending-version":{"os-version":"27.0.1","build-version":"BASE","target-local-date-time":"2026-10-01T09:00:00"}},"Errors":[]}`
	ingest(body)
	first := read()
	if first.installState.State != "reported" || first.installState.Value == nil || *first.installState.Value != "downloading" {
		t.Fatalf("downloading evidence not preserved: %+v", first.installState)
	}
	if first.installReason.State != "reported" || first.installReason.Value == nil || first.installReason.Value.DeclarationID == nil || *first.installReason.Value.DeclarationID != "owned.base" {
		t.Fatalf("install-reason not preserved: %+v", first.installReason)
	}
	if first.pending.State != "reported" || first.pending.Value == nil || first.pending.Value.OSVersion != "27.0.1" || first.pending.Value.BuildVersion != "BASE" {
		t.Fatalf("pending-version not preserved: %+v", first.pending)
	}
	if !bytes.Contains(first.stateJSON, []byte(`"state":"reported","value":"downloading"`)) {
		t.Fatalf("evidence JSON lost current install-state: %s", first.stateJSON)
	}
	receipt := first.facts.ReportReceivedAt[*first.installState.ReportID]
	if receipt.IsZero() {
		t.Fatal("real reader lost immutable original receipt")
	}
	ingest(body)
	replay := read()
	if !bytes.Equal(first.factsJSON, replay.factsJSON) || !bytes.Equal(first.stateJSON, replay.stateJSON) || !replay.facts.ReportReceivedAt[*replay.installState.ReportID].Equal(receipt) {
		t.Fatal("immediate replay refreshed progress or receipt")
	}
	// The accepted typed projector invalidates contradictory reason/identifier
	// dictionaries. Invalid current evidence must remain invalid with nil value.
	ingest(`{"StatusItems":{"softwareupdate.install-state":"installing","softwareupdate.install-reason":{"reason":["mdm"],"declaration-id":"owned.base"}},"Errors":[]}`)
	installing := read()
	if installing.installState.Value == nil || *installing.installState.Value != "installing" || installing.installReason.State != "invalid" || installing.installReason.Value != nil {
		t.Fatalf("invalid reason created attributed install-state: state=%+v reason=%+v", installing.installState, installing.installReason)
	}
	if !bytes.Contains(installing.stateJSON, []byte(`"value":"installing"`)) {
		t.Fatalf("evidence JSON lost installing progress: %s", installing.stateJSON)
	}
	ingest(`{"StatusItems":{"softwareupdate.install-state":"failed","softwareupdate.failure-reason":{"count":1,"reason":"Constructed failure"}},"Errors":[]}`)
	failed := read()
	if failed.installState.Value == nil || *failed.installState.Value != "failed" || failed.failureReason.Value == nil || failed.failureReason.Value.Count != 1 {
		t.Fatalf("failed progress lost: state=%+v reason=%+v", failed.installState, failed.failureReason)
	}
	ingest(`{"StatusItems":{"softwareupdate.install-state":"prepared"},"Errors":[{"StatusItem":"softwareupdate.install-state"}]}`)
	invalid := read()
	if invalid.installState.State != "invalid" || invalid.installState.Value != nil || !bytes.Contains(invalid.stateJSON, []byte(`"state":"invalid","value":null`)) {
		t.Fatal("explicit error retained usable stale progress")
	}
	ingest(`{"StatusItems":{},"Errors":[],"FullReport":true}`)
	omitted := read()
	if omitted.installState.State != "unreported" || omitted.installState.Value != nil || omitted.installState.ReportID != nil || !bytes.Contains(omitted.stateJSON, []byte(`"state":"unreported","value":null`)) {
		t.Fatal("full omission retained progress or provenance")
	}
}

func TestDeviceLocalDeadlineLiteral(t *testing.T) {
	literal := "2026-11-01T01:30:00"
	if got, err := ParseLocalDateTime(literal); err != nil || string(got) != literal {
		t.Fatalf("local literal changed: %s %v", got, err)
	}
	for _, value := range []string{"2026-02-30T09:00:00", "2026-11-01T01:30:00Z", "2026-11-01T01:30:00-07:00", "2026-11-01T01:30:00.1", " 2026-11-01T01:30:00"} {
		if _, err := ParseLocalDateTime(value); err == nil {
			t.Fatalf("invalid literal accepted: %s", value)
		}
	}
}

// Construct a parseable channel-associated signer, not device-recorded evidence.
func seedCanonicalStatusSigner(ctx context.Context, t *testing.T, h *testdb.Harness, channel string) []byte {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	certificate := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, certificate, certificate, public, private)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(der)
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256) VALUES($1,$2)`, channel, digest[:]); err != nil {
		t.Fatal(err)
	}
	return der
}
