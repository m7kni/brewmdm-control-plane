package declarative

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/schema"
)

const (
	packageType   = "com.apple.configuration.package"
	bookmarksType = "com.apple.configuration.safari.bookmarks"
	validPackage  = `{"ManifestURL":"https://example.test/package.plist","InstallBehavior":{"Install":"Required"}}`
	validTree     = `{"ManagedBookmarks":[{"GroupIdentifier":"com.example.links","Title":"Links","Bookmarks":[{"Title":"Top","URL":"https://example.test"},{"Title":"One","Folder":[{"Title":"A","URL":"https://a.example.test"},{"Title":"Two","Folder":[{"Title":"B","URL":"https://b.example.test"}]}]}]}]}`
	invalidTree   = `{"ManagedBookmarks":[{"GroupIdentifier":"com.example.links","Title":"Links","Bookmarks":[{"Title":"One","Folder":[{"Title":4821,"URL":true}]}]}]}`
	invalidNode   = "ManagedBookmarks.0.Bookmarks.0.Folder.0.Title"
)

// payloadFixture is a supervised Mac on enrolment A and a supervised iPhone on
// enrolment B, both on 27.2.
func payloadFixture(t *testing.T) (operatorFixture, *OperatorService) {
	t.Helper()
	fixture := newOperatorFixture(t, true)
	if _, err := fixture.harness.AdminPool().Exec(context.Background(), `UPDATE mdm_devices SET os_version='27.2'`); err != nil {
		t.Fatal(err)
	}
	if _, err := fixture.harness.AdminPool().Exec(context.Background(), `UPDATE mdm_devices SET operating_system='iOS',platform='ios',model_family='iPhone' WHERE device_channel_id='operator-device-b'`); err != nil {
		t.Fatal(err)
	}
	return fixture, newOperatorFixtureService(fixture)
}

func savedID(t *testing.T, result OperatorResult, err error) string {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	var receipt struct {
		DeclarationID string `json:"declarationId"`
	}
	if err := json.Unmarshal(result.Body, &receipt); err != nil || receipt.DeclarationID == "" {
		t.Fatalf("receipt %s: %v", result.Body, err)
	}
	return receipt.DeclarationID
}

func requirePayloadRefusal(t *testing.T, err error, want PayloadRefusal) {
	t.Helper()
	got, ok := OperatorPayloadRefusal(err)
	if !ok || got != want || !errors.Is(err, ErrOperatorInvalidRequest) {
		t.Fatalf("refusal = %+v (error %v), want %+v", got, err, want)
	}
	if strings.Contains(err.Error(), "4821") {
		t.Fatalf("refusal carries a payload value: %v", err)
	}
}

func TestOperatorSaveRefusesInvalidPayloadsOnEveryRoute(t *testing.T) {
	t.Parallel()
	f, s := payloadFixture(t)
	ctx := context.Background()
	mac, phone := []string{f.enrolmentA.String()}, []string{f.enrolmentB.String()}
	save := func(id, kind, identifier, payload string, enrolments []string, key string) (OperatorResult, error) {
		return s.Save(ctx, f.session, OperatorSaveRequest{DeclarationID: id, DeclarationClass: "configuration", DeclarationType: kind, Identifier: identifier, Payload: []byte(payload), EnrolmentIDs: enrolments}, key)
	}

	before := operatorEffects(t, f)
	_, err := save("", packageType, "com.example.package", `{}`, mac, "payload-empty-package")
	requirePayloadRefusal(t, err, PayloadRefusal{Cause: schema.PayloadKeyRequired, KeyPath: "ManifestURL"})
	_, err = save("", bookmarksType, "com.example.bookmarks", invalidTree, phone, "payload-bad-bookmarks")
	requirePayloadRefusal(t, err, PayloadRefusal{Cause: schema.PayloadValueType, KeyPath: invalidNode})
	requireOperatorEffectsUnchanged(t, f, before)

	result, err := save("", packageType, "com.example.package", validPackage, mac, "payload-valid-package")
	packageID := savedID(t, result, err)
	result, err = save("", bookmarksType, "com.example.bookmarks", validTree, phone, "payload-valid-bookmarks")
	bookmarksID := savedID(t, result, err)

	// A device's own report about a delivered declaration is a separate record:
	// a refused revision neither reads nor changes it.
	const report = `{"StatusItems":{"management":{"declarations":{"configurations":[{"identifier":"com.example.package","active":false,"valid":"invalid","reasons":[{"code":"Error.ConfigurationIsInvalid"}]}]}}},"Errors":[]}`
	if _, err := f.harness.AdminPool().Exec(ctx, `INSERT INTO mdm_declaration_status_reports(id,enrolment_id,report,report_digest) VALUES($1,$2,$3::jsonb,decode(repeat('11',32),'hex'))`, uuid.New(), f.enrolmentA, report); err != nil {
		t.Fatal(err)
	}
	reports := func() string {
		var rows string
		if err := f.harness.AdminPool().QueryRow(ctx, `SELECT jsonb_agg(to_jsonb(r) ORDER BY r.id)::text FROM mdm_declaration_status_reports r`).Scan(&rows); err != nil {
			t.Fatal(err)
		}
		return rows
	}
	reported := reports()
	before = operatorEffects(t, f)
	_, err = save(packageID, packageType, "com.example.package", `{"InstallBehavior":{"Install":"Required"}}`, nil, "payload-empty-revision")
	requirePayloadRefusal(t, err, PayloadRefusal{Cause: schema.PayloadKeyRequired, KeyPath: "ManifestURL"})
	_, err = save(bookmarksID, bookmarksType, "com.example.bookmarks", invalidTree, nil, "payload-bad-revision")
	requirePayloadRefusal(t, err, PayloadRefusal{Cause: schema.PayloadValueType, KeyPath: invalidNode})
	requireOperatorEffectsUnchanged(t, f, before)
	if reports() != reported {
		t.Fatal("a refused save changed what the device reported")
	}
	if _, ok := OperatorPayloadRefusal(errors.Join(ErrOperatorConflict, &schema.PayloadError{Reason: schema.PayloadValueType})); ok {
		t.Fatal("an error that is not a save validation refusal was presented as one")
	}
}

func TestStoredInvalidPayloadHasARepairPath(t *testing.T) {
	t.Parallel()
	f, s := payloadFixture(t)
	ctx := context.Background()
	engine := NewPostgresEngine(f.harness.ApplicationPool(), false)
	if _, err := f.harness.AdminPool().Exec(ctx, `UPDATE mdm_devices SET operating_system='iOS',platform='ios',model_family='iPhone'`); err != nil {
		t.Fatal(err)
	}
	stored := func(identifier string) uuid.UUID {
		t.Helper()
		id := insertUnvalidatedDeclaration(ctx, t, f.harness, "configuration", bookmarksType, identifier, []byte(invalidTree))
		if _, err := f.harness.MigrationPool().Exec(ctx, `INSERT INTO mdm_declaration_assignments(id,declaration_id,enrolment_id) VALUES($1,$2,$3)`, uuid.New(), id, f.enrolmentA); err != nil {
			t.Fatal(err)
		}
		return id
	}
	repaired, withdrawn := stored("com.example.repaired"), stored("com.example.withdrawn")
	refusal := func(identifier string) PayloadRefusal {
		return PayloadRefusal{Cause: schema.PayloadValueType, KeyPath: invalidNode, Identifier: identifier}
	}
	requireReport := func(want ...string) {
		t.Helper()
		findings, err := engine.ReportPayloadRefusals(ctx)
		if err != nil {
			t.Fatal(err)
		}
		got := []string{}
		for _, finding := range findings {
			if finding.EnrolmentID != f.enrolmentA || finding.KeyPath != invalidNode || finding.Reason != schema.PayloadValueType {
				t.Fatalf("finding = %+v", finding)
			}
			got = append(got, finding.Identifier)
		}
		if strings.Join(got, " ") != strings.Join(want, " ") {
			t.Fatalf("report = %v, want %v", got, want)
		}
	}

	// The report only reads, and both refused operations name the declaration.
	before := operatorEffects(t, f)
	requireReport("com.example.repaired", "com.example.withdrawn")
	_, err := s.Assign(ctx, f.session, repaired.String(), f.enrolmentB.String(), "repair-assign-refused")
	requirePayloadRefusal(t, err, refusal("com.example.repaired"))
	_, err = s.Enable(ctx, f.session, f.enrolmentA.String(), "repair-enable-refused")
	requirePayloadRefusal(t, err, refusal("com.example.repaired"))
	requireOperatorEffectsUnchanged(t, f, before)

	// Saving a corrected revision repairs one; unassigning repairs the other.
	result, err := s.Save(ctx, f.session, OperatorSaveRequest{DeclarationID: repaired.String(), DeclarationClass: "configuration", DeclarationType: bookmarksType, Identifier: "com.example.repaired", Payload: []byte(validTree)}, "repair-save-revision")
	if id := savedID(t, result, err); id != repaired.String() {
		t.Fatalf("repair saved %s, want a revision of %s", id, repaired)
	}
	requireReport("com.example.withdrawn")
	if _, err := s.Unassign(ctx, f.session, withdrawn.String(), f.enrolmentA.String(), "repair-unassign-now"); err != nil {
		t.Fatal(err)
	}
	requireReport()
	if _, err := s.Assign(ctx, f.session, repaired.String(), f.enrolmentB.String(), "repair-assign-now"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Enable(ctx, f.session, f.enrolmentA.String(), "repair-enable-now"); err != nil {
		t.Fatal(err)
	}
}
