package devicemeta

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

const fixtureAppleServer = "server-1"

// seedDetailsDevice adds an active device under its own name.
func seedDetailsDevice(ctx context.Context, t *testing.T, harness *testdb.Harness, approverID string) string {
	t.Helper()
	id := uuid.NewString()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,authority_version,created_at,platform,homebrew_prefix) VALUES($1,$2,'test','active',$3,1,clock_timestamp(),'macos','/opt/homebrew')`, id, "Details Mac "+id, approverID); err != nil {
		t.Fatalf("seed endpoint: %v", err)
	}
	return id
}

func newDetailsService(t *testing.T, harness *testdb.Harness) *Service {
	t.Helper()
	service, err := NewService(harness.ApplicationPool(), Limits{PageItems: 2, CursorUTF8Bytes: 1024, ResponseBytes: 1 << 20, CustodianLabelUTF8Bytes: 32, NoteBodyUTF8Bytes: 400, DetailImportRows: 20})
	if err != nil {
		t.Fatal(err)
	}
	return service
}

// seedSerial reports a serial number in the device's current agent facts.
func seedSerial(ctx context.Context, t *testing.T, harness *testdb.Harness, deviceID, serial string) {
	t.Helper()
	observation, digest := uuid.New(), sha256.Sum256([]byte(deviceID+serial))
	facts, err := json.Marshal(map[string]any{"hardware": map[string]any{"serialNumber": serial}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_fact_observations(id,device_id,collected_at,accepted_at,content_digest,facts) VALUES($1,$2,clock_timestamp(),clock_timestamp(),$3,$4)`, observation, deviceID, digest[:], facts); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_fact_heads(device_id,observation_id,collected_at,accepted_at) VALUES($1,$2,clock_timestamp(),clock_timestamp())`, deviceID, observation); err != nil {
		t.Fatal(err)
	}
}

// seedEnrolment enrols a device channel with the serial and, with a device id,
// correlates it to that agent device.
func seedEnrolment(ctx context.Context, t *testing.T, harness *testdb.Harness, serial, deviceID string) (uuid.UUID, string) {
	t.Helper()
	id := uuid.New()
	channel := "DETAILS-" + strings.ToUpper(id.String())
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,authentication_generation,serial_number) VALUES($1,'macos','Mac','macOS','27.0',$2,$3)`, channel, uuid.New(), serial); err != nil {
		t.Fatal(err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,supervised,enabled,topic,push_magic,token_hex,token_update_tally) VALUES($1,$2,$2,'device',true,true,'com.example.test','magic','aa',1)`, id, channel); err != nil {
		t.Fatal(err)
	}
	if deviceID != "" {
		if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at) VALUES($1,$2,$3,'verified','verified','{}'::jsonb,decode(repeat('ab',32),'hex'),clock_timestamp())`, uuid.New(), channel, deviceID); err != nil {
			t.Fatal(err)
		}
	}
	return id, channel
}

func mustPreview(t *testing.T, service *Service, session auth.Session, document string) ImportPreview {
	t.Helper()
	preview, err := service.PreviewImport(context.Background(), session, document)
	if err != nil {
		t.Fatalf("PreviewImport() error = %v", err)
	}
	return preview
}

func readText(t *testing.T, service *Service, session auth.Session, deviceID string) map[string]string {
	t.Helper()
	view, err := service.ReadDetails(context.Background(), session, deviceID)
	if err != nil {
		t.Fatalf("ReadDetails() error = %v", err)
	}
	return map[string]string{"custodian": textOrEmpty(view.Details.Custodian), "assetTag": textOrEmpty(view.Details.AssetTag), "department": textOrEmpty(view.Details.Department), "location": textOrEmpty(view.Details.Location), "notes": textOrEmpty(view.Details.Notes)}
}

func TestImportSetsEveryDetailFieldAndAuditsEachChangedDevice(t *testing.T) {
	t.Parallel()
	harness := startDeviceMetadataSchema(t)
	ctx := context.Background()
	session := seedDeviceMetadataSession(ctx, t, harness, "admin")
	first := seedDetailsDevice(ctx, t, harness, session.UserID)
	second := seedDetailsDevice(ctx, t, harness, session.UserID)
	untouched := seedDetailsDevice(ctx, t, harness, session.UserID)
	seedSerial(ctx, t, harness, first, "SERIALONE")
	seedSerial(ctx, t, harness, second, "SERIALTWO")
	seedSerial(ctx, t, harness, untouched, "SERIALTHREE")
	service := newDetailsService(t, harness)
	seedDirectoryUser(ctx, t, harness, "verified-holder", "verified@example.test")
	if _, err := service.SetDirectoryAssignment(ctx, session, first, "before-csv-import", DirectoryInput{Action: DirectoryActionAssign, UserName: "verified@example.test"}); err != nil {
		t.Fatal(err)
	}
	if _, err := service.AssignCustodian(ctx, session, second, "seed", CustodianInput{Label: "Old holder"}); err != nil {
		t.Fatal(err)
	}

	document := "\xef\xbb\xbfSerial Number,Custodian,asset_tag,Department,Location,Notes\r\n" +
		" serialone ,Alex Example,A-100,Finance,\"London, 2nd floor\",\"Screen replaced\nby the desk\"\r\n" +
		"SERIALTWO,New holder,,Design,,\r\n"
	preview := mustPreview(t, service, session, document)
	if preview.Problem != nil || preview.Counts != (ImportCounts{Changed: 2}) || len(preview.Rows) != 2 {
		t.Fatalf("preview = %+v", preview)
	}
	if row := preview.Rows[1]; row.Line != 4 || row.SerialNumber != "SERIALTWO" || row.DeviceID == nil || *row.DeviceID != second || len(row.Changes) != 2 ||
		row.Changes[0].Field != FieldCustodian || textOrEmpty(row.Changes[0].From) != "Old holder" || textOrEmpty(row.Changes[0].To) != "New holder" || row.Changes[1].Field != FieldDepartment || row.Changes[1].From != nil {
		t.Fatalf("second row = %+v", row)
	}
	if got := readText(t, service, session, first); got["assetTag"] != "" || got["custodian"] != "" {
		t.Fatalf("preview wrote %v", got)
	}

	input := ImportInput{CSV: document, PlanDigest: preview.PlanDigest}
	receipt, err := service.ApplyImport(ctx, session, "import-key", input)
	if err != nil || receipt.Replayed || receipt.Counts != preview.Counts {
		t.Fatalf("ApplyImport() = %+v, %v", receipt, err)
	}
	want := map[string]string{"custodian": "Alex Example", "assetTag": "A-100", "department": "Finance", "location": "London, 2nd floor", "notes": "Screen replaced\nby the desk"}
	if got := readText(t, service, session, first); !reflect.DeepEqual(got, want) {
		t.Fatalf("first device = %v, want %v", got, want)
	}
	page, err := service.ListCustodians(ctx, session, first, PageInput{})
	if err != nil || page.Directory.Current == nil || !page.Directory.Current.Verified || textOrEmpty(page.Directory.Current.SubjectID) != "verified-holder" || len(page.Directory.History) != 0 {
		t.Fatalf("CSV label changed the verified holder: %+v, %v", page.Directory, err)
	}
	// An empty cell leaves a field alone, and a replaced custodian stays in history.
	if got := readText(t, service, session, second); !reflect.DeepEqual(got, map[string]string{"custodian": "New holder", "assetTag": "", "department": "Design", "location": "", "notes": ""}) {
		t.Fatalf("second device = %v", got)
	}
	if page, err := service.ListCustodians(ctx, session, second, PageInput{}); err != nil || len(page.Items) != 2 || page.Items[0].Label != "New holder" || page.Items[1].Label != "Old holder" || page.Items[1].EffectiveUntil == nil {
		t.Fatalf("custodian history = %+v, %v", page, err)
	}

	rows, err := harness.ApplicationPool().Query(ctx, `SELECT subject_id::text,actor_user_id::text,data::text FROM audit_events WHERE event_type=$1 ORDER BY subject_id`, string(audit.DeviceDetailsChanged))
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	facts := map[string]map[string]any{}
	for rows.Next() {
		var subject, actor, data string
		if err := rows.Scan(&subject, &actor, &data); err != nil || actor != session.UserID {
			t.Fatalf("audit row %s %v", actor, err)
		}
		for _, secret := range []string{"Alex", "A-100", "Finance", "Screen"} {
			if strings.Contains(data, secret) {
				t.Fatalf("audit fact carries a value: %s", data)
			}
		}
		var decoded map[string]any
		if err := json.Unmarshal([]byte(data), &decoded); err != nil {
			t.Fatal(err)
		}
		facts[subject] = decoded
	}
	wantFacts := map[string]map[string]any{
		first:  {"schemaVersion": 1.0, "source": "import", "importId": receipt.ImportID, "fields": []any{"assetTag", "custodian", "department", "location", "notes"}},
		second: {"schemaVersion": 1.0, "source": "import", "importId": receipt.ImportID, "fields": []any{"custodian", "department"}},
	}
	if !reflect.DeepEqual(facts, wantFacts) {
		t.Fatalf("audit facts = %v, want %v", facts, wantFacts)
	}

	// The same key replays; another file under it, or the spent plan, is refused.
	if replay, err := service.ApplyImport(ctx, session, "import-key", input); err != nil || !replay.Replayed || replay.ImportID != receipt.ImportID {
		t.Fatalf("replay = %+v, %v", replay, err)
	}
	if _, err := service.ApplyImport(ctx, session, "import-key", ImportInput{CSV: document + "\n", PlanDigest: preview.PlanDigest}); !errors.Is(err, ErrConflict) {
		t.Fatalf("changed request under one key = %v, want conflict", err)
	}
	if _, err := service.ApplyImport(ctx, session, "second-key", input); !errors.Is(err, ErrConflict) {
		t.Fatalf("apply of a spent plan = %v, want conflict", err)
	}
	if again := mustPreview(t, service, session, document); again.Counts != (ImportCounts{Unchanged: 2}) {
		t.Fatalf("second preview = %+v", again.Counts)
	}
}

func TestImportPreviewReportsUnmatchedConflictingAndInvalidRowsAndApplySkipsThem(t *testing.T) {
	t.Parallel()
	harness := startDeviceMetadataSchema(t)
	ctx := context.Background()
	session := seedDeviceMetadataSession(ctx, t, harness, "admin")
	device := func(serials ...string) string {
		id := seedDetailsDevice(ctx, t, harness, session.UserID)
		seedSerial(ctx, t, harness, id, serials[0])
		return id
	}
	good, notes, long := device("GOOD"), device("NOTES"), device("LONG")
	device("TWICE")
	device("SHARED")
	device("SHARED")
	split := device("AGENTSAYS")
	seedEnrolment(ctx, t, harness, "MDMSAYS", split)
	seedEnrolment(ctx, t, harness, "PHONE", "")
	retired := device("RETIRED")
	if _, err := harness.AdminPool().Exec(ctx, `UPDATE managed_endpoints SET status='revoked',revoked_at=clock_timestamp() WHERE id=$1`, retired); err != nil {
		t.Fatal(err)
	}
	service := newDetailsService(t, harness)
	document := "serialNumber,department,notes\n" +
		"GOOD,Finance,\n" +
		"NOBODY,Finance,\n" +
		"PHONE,Finance,\n" +
		"RETIRED,Finance,\n" +
		"TWICE,Finance,\n" +
		"twice,Design,\n" +
		"SHARED,Finance,\n" +
		"AGENTSAYS,Finance,\n" +
		",Finance,\n" +
		"NOTES,Finance,(clear)\n" +
		"LONG," + strings.Repeat("x", 33) + ",\n" +
		"GOOD2,Finance\n"
	preview := mustPreview(t, service, session, document)
	got := map[int]string{}
	for _, row := range preview.Rows {
		got[row.Line] = row.Outcome + ":" + textOrEmpty(row.Reason)
	}
	want := map[int]string{2: "change:", 3: "unmatched:unknown_serial", 4: "unmatched:no_agent_record", 5: "unmatched:unknown_serial", 6: "conflict:duplicate_serial", 7: "conflict:duplicate_serial",
		8: "conflict:ambiguous_serial", 9: "conflict:serial_disagreement", 10: "invalid:serial_missing", 11: "invalid:notes_cannot_be_cleared", 12: "invalid:department_invalid", 13: "invalid:wrong_column_count"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("preview rows = %v, want %v", got, want)
	}
	if preview.Counts != (ImportCounts{Changed: 1, Unmatched: 3, Conflict: 4, Invalid: 4}) {
		t.Fatalf("counts = %+v", preview.Counts)
	}
	if _, err := service.ApplyImport(ctx, session, "key", ImportInput{CSV: document, PlanDigest: preview.PlanDigest}); err != nil {
		t.Fatal(err)
	}
	if value := readText(t, service, session, good)["department"]; value != "Finance" {
		t.Fatalf("good department = %q", value)
	}
	for _, skipped := range []string{notes, long, split} {
		if value := readText(t, service, session, skipped)["department"]; value != "" {
			t.Fatalf("skipped row wrote %q", value)
		}
	}
	var audited, details int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM audit_events WHERE event_type='device.details.changed'),(SELECT count(*) FROM device_details)`).Scan(&audited, &details); err != nil || audited != 1 || details != 1 {
		t.Fatalf("audited=%d details=%d %v, want one of each", audited, details, err)
	}

	for name, test := range map[string]struct{ document, code string }{
		"empty":            {" \n", "empty"},
		"header only":      {"serialNumber,notes\n", "empty"},
		"unknown column":   {"serialNumber,colour\nGOOD,red\n", "unknown_column"},
		"duplicate column": {"serialNumber,notes,Note\nGOOD,a,b\n", "duplicate_column"},
		"no serial":        {"department\nFinance\n", "missing_serial_column"},
		"nothing to set":   {"serialNumber,deviceName\nGOOD,x\n", "no_detail_columns"},
		"bad quoting":      {"serialNumber,notes\nGOOD,\"open\n", "malformed"},
		"too many rows":    {"serialNumber,notes\n" + strings.Repeat("GOOD,a\n", 21), "too_many_rows"},
	} {
		preview := mustPreview(t, service, session, test.document)
		if preview.Problem == nil || preview.Problem.Code != test.code || len(preview.Rows) != 0 {
			t.Errorf("%s: preview = %+v, want problem %s", name, preview, test.code)
		}
		if _, err := service.ApplyImport(ctx, session, "problem-"+name, ImportInput{CSV: test.document, PlanDigest: preview.PlanDigest}); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("%s: apply = %v, want invalid", name, err)
		}
	}
}

func TestImportApplyRefusesAPlanTheFleetNoLongerGives(t *testing.T) {
	t.Parallel()
	harness := startDeviceMetadataSchema(t)
	ctx := context.Background()
	session := seedDeviceMetadataSession(ctx, t, harness, "admin")
	deviceID := seedDetailsDevice(ctx, t, harness, session.UserID)
	seedSerial(ctx, t, harness, deviceID, "SERIAL")
	service := newDetailsService(t, harness)
	document := "serialNumber,department\nSERIAL,Finance\n"
	preview := mustPreview(t, service, session, document)
	design := "Design"
	if _, err := service.SetDetails(ctx, session, deviceID, "edit", DetailsInput{Department: &design}); err != nil {
		t.Fatal(err)
	}
	if _, err := service.ApplyImport(ctx, session, "key", ImportInput{CSV: document, PlanDigest: preview.PlanDigest}); !errors.Is(err, ErrConflict) {
		t.Fatalf("apply after a concurrent edit = %v, want conflict", err)
	}
	if value := readText(t, service, session, deviceID)["department"]; value != "Design" {
		t.Fatalf("department = %q, want the edit kept", value)
	}
	reader := seedDeviceMetadataSession(ctx, t, harness, "auditor")
	if _, err := service.PreviewImport(ctx, reader, document); !errors.Is(err, ErrForbidden) {
		t.Fatalf("preview without manage = %v, want forbidden", err)
	}
	if _, err := service.ApplyImport(ctx, reader, "reader", ImportInput{CSV: document, PlanDigest: preview.PlanDigest}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("apply without manage = %v, want forbidden", err)
	}
	agent := auth.Session{UserID: session.UserID, AgentGrant: &auth.AgentGrant{TokenID: uuid.New(), UseID: uuid.New()}}
	if _, err := service.ApplyImport(ctx, agent, "agent", ImportInput{CSV: document, PlanDigest: preview.PlanDigest}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("agent apply = %v, want forbidden", err)
	}
	if _, err := service.SetDetails(ctx, agent, deviceID, "agent", DetailsInput{Department: &design}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("agent edit = %v, want forbidden", err)
	}
}

func TestSetDetailsReplacesAndClearsAndAuditsOnlyAChange(t *testing.T) {
	t.Parallel()
	harness := startDeviceMetadataSchema(t)
	ctx := context.Background()
	session := seedDeviceMetadataSession(ctx, t, harness, "admin")
	deviceID := seedDetailsDevice(ctx, t, harness, session.UserID)
	service := newDetailsService(t, harness)
	text := func(value string) *string { return &value }
	set := func(key string, input DetailsInput) {
		t.Helper()
		if _, err := service.SetDetails(ctx, session, deviceID, key, input); err != nil {
			t.Fatal(err)
		}
	}
	set("one", DetailsInput{AssetTag: text(" A-1 "), Department: text("Finance")})
	set("two", DetailsInput{AssetTag: text("A-1"), Department: text("Finance")})
	set("three", DetailsInput{AssetTag: text("A-1"), Location: text("Leeds")})
	if got := readText(t, service, session, deviceID); !reflect.DeepEqual(got, map[string]string{"custodian": "", "assetTag": "A-1", "department": "", "location": "Leeds", "notes": ""}) {
		t.Fatalf("details = %v", got)
	}
	var fields []string
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT array_agg(data->>'fields' ORDER BY occurred_at) FROM audit_events WHERE event_type='device.details.changed' AND data->>'source'='console'`).Scan(&fields); err != nil ||
		!reflect.DeepEqual(fields, []string{`["assetTag", "department"]`, `["department", "location"]`}) {
		t.Fatalf("audited fields = %v %v", fields, err)
	}
	for _, bad := range []string{"", "two\nlines", strings.Repeat("x", 33)} {
		if _, err := service.SetDetails(ctx, session, deviceID, "bad", DetailsInput{AssetTag: text(bad)}); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("SetDetails(%q) = %v, want invalid", bad, err)
		}
	}
}

func TestExportRoundTripsThroughAnImportUnchanged(t *testing.T) {
	t.Parallel()
	harness := startDeviceMetadataSchema(t)
	ctx := context.Background()
	session := seedDeviceMetadataSession(ctx, t, harness, "admin")
	first := seedDetailsDevice(ctx, t, harness, session.UserID)
	second := seedDetailsDevice(ctx, t, harness, session.UserID)
	seedDetailsDevice(ctx, t, harness, session.UserID)
	seedSerial(ctx, t, harness, first, "SERIALONE")
	seedEnrolment(ctx, t, harness, "SERIALTWO", second)
	service := newDetailsService(t, harness)
	if _, err := service.CreateNote(ctx, session, first, "older", NoteCreateInput{Body: "older note"}); err != nil {
		t.Fatal(err)
	}
	if _, err := service.CreateNote(ctx, session, first, "note", NoteCreateInput{Body: "line one\r\nline, two"}); err != nil {
		t.Fatal(err)
	}
	formula, quoted := "=SUM(A1)", "'-already"
	if _, err := service.SetDetails(ctx, session, first, "set", DetailsInput{AssetTag: &formula, Location: &quoted}); err != nil {
		t.Fatal(err)
	}
	if _, err := service.AssignCustodian(ctx, session, second, "holder", CustodianInput{Label: "Sam Example"}); err != nil {
		t.Fatal(err)
	}
	document, err := service.ExportDetails(ctx, session)
	if err != nil {
		t.Fatal(err)
	}
	lines := string(document)
	if !strings.HasPrefix(lines, "serialNumber,deviceName,custodian,assetTag,department,location,notes,purchaseDate,supplier,orderNumber,warrantyEnd,leaseEnd,price\n") || strings.Contains(lines, ",=SUM") || !strings.Contains(lines, "'=SUM(A1)") || !strings.Contains(lines, "Sam Example") || strings.Contains(lines, "older note") {
		t.Fatalf("export = %q", lines)
	}
	preview := mustPreview(t, service, session, lines)
	if preview.Problem != nil || preview.Counts != (ImportCounts{Unchanged: 2, Invalid: 1}) {
		t.Fatalf("round trip = %+v", preview)
	}
	operator := seedDeviceMetadataSession(ctx, t, harness, "operator")
	if _, err := service.ExportDetails(ctx, operator); err != nil {
		t.Fatalf("operator export = %v", err)
	}
	// Redacting the latest note leaves the one before it.
	page, err := service.ListNotes(ctx, session, first, PageInput{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.RedactNote(ctx, session, first, page.Items[0].ID, "redact"); err != nil {
		t.Fatal(err)
	}
	if document, err = service.ExportDetails(ctx, session); err != nil || strings.Contains(string(document), "line, two") || !strings.Contains(string(document), "older note") {
		t.Fatalf("export after redaction = %q %v", document, err)
	}
}

func TestDetailsShowBesideAppleBusinessFactsWhichAnImportNeverChanges(t *testing.T) {
	t.Parallel()
	harness := startDeviceMetadataSchema(t)
	ctx := context.Background()
	session := seedDeviceMetadataSession(ctx, t, harness, "admin")
	deviceID := seedDetailsDevice(ctx, t, harness, session.UserID)
	const serial, adeServer = "APPLESERIAL", "ADE-SERVER-1"
	enrolment, channel := seedEnrolment(ctx, t, harness, serial, deviceID)
	seedReplica(ctx, t, harness, `INSERT INTO mdm_instance_credentials(credential_kind,secret_reference,secret_version_locator,expires_at,account_hint,server_uuid,server_name)
VALUES('ade-token','postgres:mdm-ade-token',$1,clock_timestamp()+interval '200 days','synthetic hint',$2,'Synthetic ADE server')`, uuid.NewString(), adeServer)
	digest := sha256.Sum256([]byte(serial))
	seedReplica(ctx, t, harness, `INSERT INTO mdm_ade_enrolment_bridges(challenge_sha256,server_id,serial_number,claimed_udid,revision,state,initial_certificate_sha256,current_certificate_sha256,device_channel_id,actual_enrolment_id,updated_at)
VALUES($1,$2,$3,$4,1,'active',$1,$1,$4,$5,clock_timestamp())`, digest[:], adeServer, serial, channel, enrolment)
	seedReplica(ctx, t, harness, `INSERT INTO apple_business_sync_state(pass_generation,listing_complete_generation,listing_completed_at,linkage_server_id,linkage_complete_generation,linkage_completed_at) VALUES(1,1,now(),$1,1,now())`, fixtureAppleServer)
	seedReplica(ctx, t, harness, `INSERT INTO apple_business_org_devices(org_device_id,serial_number,product_family,first_observed_at,listed_generation,listed_at,linked_server_id,linked_generation,linked_at,migration_capable,migration_status,activation_lock_locked,activation_lock_type,detail_observed_at,detail_attempted_at)
VALUES('ORG-1',$1,'Mac',now(),1,now(),$2,1,now(),true,'STARTED',true,'USER',now(),now())`, serial, fixtureAppleServer)
	appleRow := func() string {
		t.Helper()
		var row string
		if err := harness.AdminPool().QueryRow(ctx, `SELECT to_jsonb(d)::text FROM apple_business_org_devices d`).Scan(&row); err != nil {
			t.Fatal(err)
		}
		return row
	}
	before := appleRow()

	service := newDetailsService(t, harness)
	if view, err := service.ReadDetails(ctx, session, deviceID); err != nil || view.AppleBusiness.State != AppleBusinessNotConfigured {
		t.Fatalf("unconfigured read = %+v, %v", view, err)
	}
	service.WithAppleBusiness(fixtureAppleServer)
	document := "serialNumber,custodian,assetTag,department,location,notes\n" + serial + ",Alex,A-1,Finance,Leeds,Imported\n"
	preview := mustPreview(t, service, session, document)
	if _, err := service.ApplyImport(ctx, session, "key", ImportInput{CSV: document, PlanDigest: preview.PlanDigest}); err != nil {
		t.Fatal(err)
	}
	view, err := service.ReadDetails(ctx, session, deviceID)
	if err != nil {
		t.Fatal(err)
	}
	apple := view.AppleBusiness
	if apple.State != "correlated" || textOrEmpty(apple.OrgDeviceID) != "ORG-1" || textOrEmpty(apple.ProductFamily) != "Mac" || apple.ActivationLockLocked == nil || !*apple.ActivationLockLocked || textOrEmpty(apple.ActivationLockType) != "USER" || textOrEmpty(apple.MigrationStatus) != "STARTED" {
		t.Fatalf("apple business facts = %+v", apple)
	}
	if textOrEmpty(view.SerialNumber) != serial || textOrEmpty(view.Details.AssetTag) != "A-1" || textOrEmpty(view.Details.Department) != "Finance" || textOrEmpty(view.Details.Notes) != "Imported" {
		t.Fatalf("details beside them = %+v", view)
	}
	if after := appleRow(); after != before {
		t.Fatalf("import changed the Apple Business row:\nbefore %s\nafter  %s", before, after)
	}
	// A linkage to another server never correlates.
	if other, err := newDetailsService(t, harness).WithAppleBusiness("server-2").ReadDetails(ctx, session, deviceID); err != nil || other.AppleBusiness.State != "unknown" || other.AppleBusiness.OrgDeviceID != nil {
		t.Fatalf("other server = %+v, %v", other.AppleBusiness, err)
	}

	t.Run("agent and MDM disagree", func(t *testing.T) {
		// The agent reports a different serial while the verified correlation,
		// active ADE bridge and Apple Business observations are still present.
		seedSerial(ctx, t, harness, deviceID, "DIFFERENTSERIAL")
		view, err := service.ReadDetails(ctx, session, deviceID)
		if err != nil {
			t.Fatal(err)
		}
		if view.SerialNumber != nil || view.AppleBusiness != (AppleBusinessFacts{State: "unknown"}) {
			t.Fatalf("conflicting serials: serial = %v, Apple Business = %+v; want unknown without observations", view.SerialNumber, view.AppleBusiness)
		}
		if textOrEmpty(view.Details.AssetTag) != "A-1" {
			t.Fatal("the conflict hid the operator's asset tag")
		}
	})
}

// seedReplica inserts rows whose foreign-key provenance is outside this
// package's contract. CHECK constraints and unique indexes still apply.
func seedReplica(ctx context.Context, t *testing.T, harness *testdb.Harness, sql string, args ...any) {
	t.Helper()
	tx, err := harness.AdminPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SET LOCAL session_replication_role = replica`); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, sql, args...); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}
