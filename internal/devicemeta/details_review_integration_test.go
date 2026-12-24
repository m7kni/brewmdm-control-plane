package devicemeta

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// targetGroupReading makes an undeleted endpoint secret target a dynamic group
// whose rule reads fact, replacing any earlier target.
func targetGroupReading(ctx context.Context, t *testing.T, harness *testdb.Harness, userID, fact string) {
	t.Helper()
	group, secret := uuid.New(), uuid.New()
	digest := sha256.Sum256([]byte(group.String()))
	tx, err := harness.AdminPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`DELETE FROM endpoint_secret_group_targets`, nil},
		{`UPDATE endpoint_secrets SET deleted_at=clock_timestamp() WHERE deleted_at IS NULL`, nil},
		{`INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,$2,0,$3,clock_timestamp(),clock_timestamp())`, []any{group, "Reads " + fact + group.String(), userID}},
		{`INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,1,$2,$3,$4,clock_timestamp())`, []any{group, "Reads " + fact, digest[:], userID}},
		{`UPDATE device_groups SET current_revision=1 WHERE id=$1`, []any{group}},
		{`INSERT INTO device_group_rules(group_id,rule,created_by_user_id,created_at,updated_at) VALUES($1,jsonb_build_object('predicate',jsonb_build_object('fact',$2::text,'op','contains','value','x')),$3,clock_timestamp(),clock_timestamp())`, []any{group, fact, userID}},
		{`INSERT INTO endpoint_secrets(id,display_name,environment_variable_name,created_by_user_id,created_at) VALUES($1,'Details',$3,$2,clock_timestamp())`, []any{secret, userID, "DETAILS_SECRET_" + strings.ReplaceAll(strings.ToUpper(secret.String()), "-", "_")}},
		{`INSERT INTO endpoint_secret_group_targets(secret_id,group_id) VALUES($1,$2)`, []any{secret, group}},
	} {
		if _, err := tx.Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatalf("%s: %v", statement.sql, err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

// A detail is a fact a group rule reads (#1576). An agent credential stores one
// while an endpoint secret's group reads it, as its Owner may.
func TestAgentStoresADetailASecretTargetedRuleReads(t *testing.T) {
	harness := startDeviceMetadataSchema(t)
	ctx := context.Background()
	session := seedDeviceMetadataSession(ctx, t, harness, "owner")
	device := seedDetailsDevice(ctx, t, harness, session.UserID)
	seedSerial(ctx, t, harness, device, "AGENTSERIAL")
	service := newDetailsService(t, harness)
	// The request authenticator binds the delegated principal to the context; the
	// service call still carries the Owner's browser-shaped session.
	delegated := session
	delegated.AgentGrant = &auth.AgentGrant{TokenID: uuid.New(), UseID: uuid.New()}
	agent := auth.WithAdmittedAgent(ctx, delegated)
	key := func() string { return "agent-" + uuid.NewString() }
	if _, err := service.CreateNote(ctx, session, device, key(), NoteCreateInput{Body: "first"}); err != nil {
		t.Fatal(err)
	}
	page, err := service.ListNotes(ctx, session, device, PageInput{})
	if err != nil || len(page.Items) != 1 {
		t.Fatalf("notes = %+v, %v", page, err)
	}
	note := page.Items[0].ID
	text := func(value string) *string { return &value }
	apply := func(ctx context.Context, column, value string) error {
		document := "serialNumber," + column + "\nAGENTSERIAL," + value + "\n"
		preview := mustPreview(t, service, session, document)
		if preview.Counts.Changed != 1 {
			t.Fatalf("preview of %s = %+v", column, preview)
		}
		_, err := service.ApplyImport(ctx, session, key(), ImportInput{CSV: document, PlanDigest: preview.PlanDigest})
		return err
	}
	stored := func(what string, err error, column, want string) {
		t.Helper()
		if err != nil {
			t.Fatalf("%s = %v, want accepted", what, err)
		}
		if got := readText(t, service, session, device)[column]; got != want {
			t.Fatalf("%s stored %q, want %q", what, got, want)
		}
	}
	targetGroupReading(ctx, t, harness, session.UserID, "notes")
	_, err = service.SupersedeNote(agent, session, device, note, key(), NoteSupersedeInput{Body: "rewritten"})
	stored("note supersede", err, "notes", "rewritten")
	_, err = service.CreateNote(agent, session, device, key(), NoteCreateInput{Body: "second"})
	stored("note create", err, "notes", "second")
	page, err = service.ListNotes(ctx, session, device, PageInput{})
	if err != nil || len(page.Items) == 0 {
		t.Fatalf("notes = %+v, %v", page, err)
	}
	_, err = service.RedactNote(agent, session, device, page.Items[0].ID, key())
	stored("note redact", err, "notes", "rewritten")
	stored("import notes", apply(agent, "notes", "imported"), "notes", "imported")

	for _, field := range []struct{ fact, column, value string }{{"asset_tag", "assetTag", "B-1"}, {"department", "department", "Finance"}, {"location", "location", "Leeds"}} {
		targetGroupReading(ctx, t, harness, session.UserID, field.fact)
		input := DetailsInput{}
		switch field.column {
		case "assetTag":
			input.AssetTag = text(field.value)
		case "department":
			input.Department = text(field.value)
		default:
			input.Location = text(field.value)
		}
		_, err := service.SetDetails(agent, session, device, key(), input)
		stored("set "+field.column, err, field.column, field.value)
		stored("import "+field.column, apply(agent, field.column, "imported"), field.column, "imported")
	}

	// A custodian arrives through an import as well as through its own route.
	targetGroupReading(ctx, t, harness, session.UserID, "custodian")
	stored("import custodian", apply(agent, "custodian", "Sam Example"), "custodian", "Sam Example")
	_, err = service.AssignCustodian(agent, session, device, key(), CustodianInput{Label: "Alex Example"})
	stored("assign custodian", err, "custodian", "Alex Example")
}

// An agent-claimed serial is untrusted: an MDM enrolment with that serial that
// no verified correlation ties to the device is the authority on whose serial it
// is, so the row is a conflict rather than a match.
func TestImportConflictsWhenAnAgentClaimedSerialMatchesAnUncorrelatedEnrolment(t *testing.T) {
	t.Parallel()
	harness := startDeviceMetadataSchema(t)
	ctx := context.Background()
	session := seedDeviceMetadataSession(ctx, t, harness, "admin")
	claimant := seedDetailsDevice(ctx, t, harness, session.UserID)
	seedSerial(ctx, t, harness, claimant, "SHARED")
	seedEnrolment(ctx, t, harness, "SHARED", "")
	own := seedDetailsDevice(ctx, t, harness, session.UserID)
	seedSerial(ctx, t, harness, own, "OWNED")
	seedEnrolment(ctx, t, harness, "OWNED", own)
	service := newDetailsService(t, harness)
	preview := mustPreview(t, service, session, "serialNumber,department\nSHARED,Finance\nOWNED,Finance\n")
	if preview.Counts != (ImportCounts{Changed: 1, Conflict: 1}) || preview.Rows[0].Outcome != OutcomeConflict || preview.Rows[1].Outcome != OutcomeChange {
		t.Fatalf("preview = %+v", preview)
	}
	if document, err := service.ExportDetails(ctx, session); err != nil || strings.Contains(string(document), "SHARED") {
		t.Fatalf("export offers a serial an import refuses: %q %v", document, err)
	}
}

func TestCSVDoesNotMatchAnEndpointByItsCheckedOutMDMSerial(t *testing.T) {
	t.Parallel()
	harness := startDeviceMetadataSchema(t)
	ctx := t.Context()
	session := seedDeviceMetadataSession(ctx, t, harness, "admin")
	device := seedDetailsDevice(ctx, t, harness, session.UserID)
	enrolment, _ := seedEnrolment(ctx, t, harness, "MDMONLY", device)
	other := seedDetailsDevice(ctx, t, harness, session.UserID)
	seedSerial(ctx, t, harness, other, "AGENTONLY")
	service := newDetailsService(t, harness)
	const document = "serialNumber,custodian\nMDMONLY,Former holder\nAGENTONLY,Current holder\n"

	before := mustPreview(t, service, session, document)
	if len(before.Rows) != 2 || before.Counts != (ImportCounts{Changed: 2}) || textOrEmpty(before.Rows[0].DeviceID) != device {
		t.Fatalf("preview of the enabled enrolment = %+v, want the linked device to match", before)
	}
	if _, err := harness.AdminPool().Exec(ctx, `UPDATE mdm_enrolments SET enabled=false,checked_out=true,token_update_tally=0,
		topic=NULL,push_magic=NULL,token_hex=NULL,updated_at=clock_timestamp() WHERE id=$1`, enrolment); err != nil {
		t.Fatal(err)
	}

	after := mustPreview(t, service, session, document)
	if len(after.Rows) != 2 || after.Counts != (ImportCounts{Changed: 1, Unmatched: 1}) || after.Rows[0].Outcome != OutcomeUnmatched || after.Rows[0].DeviceID != nil {
		t.Fatalf("preview after checkout = %+v, want no device matched by the checked-out serial", after)
	}
	if _, err := service.ApplyImport(ctx, session, "before-checkout", ImportInput{CSV: document, PlanDigest: before.PlanDigest}); !errors.Is(err, ErrConflict) {
		t.Fatalf("apply of the plan from before checkout = %v, want conflict", err)
	}
	if _, err := service.ApplyImport(ctx, session, "after-checkout", ImportInput{CSV: document, PlanDigest: after.PlanDigest}); err != nil {
		t.Fatalf("apply of the refreshed plan: %v", err)
	}
	if got := readText(t, service, session, device)["custodian"]; got != "" {
		t.Errorf("checked-out serial wrote custodian %q, want no label", got)
	}
	if got := readText(t, service, session, other)["custodian"]; got != "Current holder" {
		t.Errorf("agent-only device custodian = %q, want Current holder", got)
	}
	if exported, err := service.ExportDetails(ctx, session); err != nil || strings.Contains(string(exported), `"MDMONLY"`) || !strings.Contains(string(exported), `"AGENTONLY"`) {
		t.Fatalf("export after checkout = %q, %v; want only the current serial", exported, err)
	}
}

// Every exported cell is quoted, so a spreadsheet in a locale that splits on
// semicolons keeps a value whole, and a cell that starts with a line feed or a
// semicolon is guarded like one that starts with an equals sign.
func TestExportQuotesEveryCellAndGuardsLineFeedAndSemicolonFormulas(t *testing.T) {
	t.Parallel()
	for _, value := range []string{"=1+1", "+1", "-1", "@x", "\tx", "\rx", "\nx", ";x", "'=x", "'\nx", "(clear)", "'(clear)"} {
		guarded := guardFormula(value)
		if !strings.HasPrefix(guarded, "'") {
			t.Errorf("guardFormula(%q) = %q, want an apostrophe in front", value, guarded)
		}
		if back := unguardFormula(guarded); back != value {
			t.Errorf("unguardFormula(guardFormula(%q)) = %q", value, back)
		}
	}
	harness := startDeviceMetadataSchema(t)
	ctx := context.Background()
	session := seedDeviceMetadataSession(ctx, t, harness, "admin")
	device := seedDetailsDevice(ctx, t, harness, session.UserID)
	seedSerial(ctx, t, harness, device, "QUOTED")
	service := newDetailsService(t, harness)
	semicolons := "Finance;Legal"
	if _, err := service.SetDetails(ctx, session, device, "set", DetailsInput{Department: &semicolons}); err != nil {
		t.Fatal(err)
	}
	document, err := service.ExportDetails(ctx, session)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(document)), "\n")
	if len(lines) != 2 || !strings.HasPrefix(lines[1], `"QUOTED","Details Mac `) || !strings.Contains(lines[1], `,"Finance;Legal",`) || !strings.HasSuffix(lines[1], `,"",""`) {
		t.Fatalf("export rows = %q", lines)
	}
	if preview := mustPreview(t, service, session, string(document)); preview.Problem != nil || preview.Counts != (ImportCounts{Unchanged: 1}) {
		t.Fatalf("round trip = %+v", preview)
	}
}

// A value that is literally the clear marker is stored text. An untouched export
// must not turn it into a clear, while the marker typed into a file still clears.
func TestExportedClearMarkerTextIsNotAClear(t *testing.T) {
	t.Parallel()
	harness := startDeviceMetadataSchema(t)
	ctx := context.Background()
	session := seedDeviceMetadataSession(ctx, t, harness, "admin")
	device := seedDetailsDevice(ctx, t, harness, session.UserID)
	seedSerial(ctx, t, harness, device, "CLEARME")
	service := newDetailsService(t, harness)
	literal := "(clear)"
	if _, err := service.SetDetails(ctx, session, device, "set", DetailsInput{Department: &literal, Location: &literal}); err != nil {
		t.Fatal(err)
	}
	document, err := service.ExportDetails(ctx, session)
	if err != nil {
		t.Fatal(err)
	}
	if preview := mustPreview(t, service, session, string(document)); preview.Counts != (ImportCounts{Unchanged: 1}) {
		t.Fatalf("an untouched export = %+v, want unchanged", preview)
	}
	typed := "serialNumber,department,location\nCLEARME,(clear),\n"
	preview := mustPreview(t, service, session, typed)
	if preview.Counts != (ImportCounts{Changed: 1}) || len(preview.Rows[0].Changes) != 1 || preview.Rows[0].Changes[0].Field != FieldDepartment || preview.Rows[0].Changes[0].To != nil {
		t.Fatalf("a typed marker = %+v, want one clear of the department", preview)
	}
	if _, err := service.ApplyImport(ctx, session, "typed", ImportInput{CSV: typed, PlanDigest: preview.PlanDigest}); err != nil {
		t.Fatal(err)
	}
	if got := readText(t, service, session, device); got["department"] != "" || got["location"] != "(clear)" {
		t.Fatalf("details = %v", got)
	}
}

// The export and the import share one row limit: a fleet the import would
// refuse is refused by the export too, with a conflict, rather than written as a
// file that cannot come back.
func TestExportRefusesAFleetTheImportLimitCannotTake(t *testing.T) {
	t.Parallel()
	harness := startDeviceMetadataSchema(t)
	ctx := context.Background()
	session := seedDeviceMetadataSession(ctx, t, harness, "admin")
	service := newDetailsService(t, harness)
	limit := int(service.limits.DetailImportRows) // #nosec G115 -- the test's own limit.
	for i := 0; i < limit; i++ {
		seedDetailsDevice(ctx, t, harness, session.UserID)
	}
	if _, err := service.ExportDetails(ctx, session); err != nil {
		t.Fatalf("export of exactly the limit = %v", err)
	}
	seedDetailsDevice(ctx, t, harness, session.UserID)
	if _, err := service.ExportDetails(ctx, session); !errors.Is(err, ErrConflict) || !errors.Is(err, ErrExportTooLarge) {
		t.Fatalf("export over the limit = %v, want a conflict naming the limit", err)
	}
}

// Apply writes under a lock on every device the plan matches, not only on the
// devices the first plan found changed: the second plan, read under the locks,
// is what is written, and a matched device can change between the two.
func TestApplyLocksEveryDeviceThePlanMatches(t *testing.T) {
	t.Parallel()
	harness := startDeviceMetadataSchema(t)
	ctx := context.Background()
	session := seedDeviceMetadataSession(ctx, t, harness, "admin")
	changing := seedDetailsDevice(ctx, t, harness, session.UserID)
	settled := seedDetailsDevice(ctx, t, harness, session.UserID)
	seedSerial(ctx, t, harness, changing, "CHANGING")
	seedSerial(ctx, t, harness, settled, "SETTLED")
	service := newDetailsService(t, harness)
	finance := "Finance"
	if _, err := service.SetDetails(ctx, session, settled, "seed", DetailsInput{Department: &finance}); err != nil {
		t.Fatal(err)
	}
	document := "serialNumber,department\nCHANGING,Finance\nSETTLED,Finance\n"
	preview := mustPreview(t, service, session, document)
	if preview.Counts != (ImportCounts{Changed: 1, Unchanged: 1}) {
		t.Fatalf("preview = %+v", preview)
	}
	holder, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Rollback(ctx) }()
	if _, err := holder.Exec(ctx, `SELECT 1 FROM managed_endpoints WHERE id=$1::uuid FOR UPDATE`, settled); err != nil {
		t.Fatal(err)
	}
	var group sync.WaitGroup
	done := make(chan error, 1)
	group.Add(1)
	go func() {
		defer group.Done()
		_, err := service.ApplyImport(ctx, session, "locks", ImportInput{CSV: document, PlanDigest: preview.PlanDigest})
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("apply finished (%v) while another transaction held a device the plan matches", err)
	case <-time.After(800 * time.Millisecond):
	}
	if err := holder.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("apply after the lock was released = %v", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("apply did not finish after the lock was released")
	}
	group.Wait()
	if got := readText(t, service, session, changing); got["department"] != "Finance" {
		t.Fatalf("details = %v", got)
	}
}

// exportParts follows every part of an export.
func exportParts(t *testing.T, service *Service, session auth.Session) []string {
	t.Helper()
	parts, after := []string{}, ""
	for {
		part, err := service.ExportDetailsPart(context.Background(), session, after)
		if err != nil {
			t.Fatalf("ExportDetailsPart(%q) = %v", after, err)
		}
		parts = append(parts, string(part.Document))
		if part.Next == "" {
			return parts
		}
		if part.Next <= after {
			t.Fatalf("part after %q continues at %q", after, part.Next)
		}
		after = part.Next
	}
}

// requireWholeParts fails unless every part fits the import's row and request
// limits, previews as unchanged and, with the others, lists each serial once.
func requireWholeParts(t *testing.T, service *Service, session auth.Session, parts []string, serials int) {
	t.Helper()
	seen := map[string]int{}
	for i, document := range parts {
		if size := pageEncodedBytes(ImportInput{CSV: document, PlanDigest: strings.Repeat("a", 64)}); size > service.limits.ResponseBytes {
			t.Errorf("part %d is a request of %d bytes, more than %d", i+1, size, service.limits.ResponseBytes)
		}
		preview := mustPreview(t, service, session, document)
		if preview.Problem != nil || len(preview.Rows) == 0 || uint64(len(preview.Rows)) > service.limits.DetailImportRows || preview.Counts != (ImportCounts{Unchanged: int64(len(preview.Rows))}) {
			t.Errorf("part %d of %d does not come back whole: problem %+v counts %+v", i+1, len(parts), preview.Problem, preview.Counts)
		}
		for _, row := range preview.Rows {
			seen[row.SerialNumber]++
		}
	}
	if len(seen) != serials {
		t.Errorf("the parts list %d serials, want %d", len(seen), serials)
	}
	for serial, count := range seen {
		if count != 1 {
			t.Errorf("serial %s is in the parts %d times", serial, count)
		}
	}
}

// A fleet above the import's row limit exports as several files, each of which
// an import takes whole.
func TestExportSplitsAFleetAboveTheImportRowLimit(t *testing.T) {
	t.Parallel()
	harness := startDeviceMetadataSchema(t)
	ctx := context.Background()
	session := seedDeviceMetadataSession(ctx, t, harness, "admin")
	service := newDetailsService(t, harness)
	limit := int(service.limits.DetailImportRows) // #nosec G115 -- the test's own limit.
	department := "Finance"
	for i := 0; i < 2*limit+1; i++ {
		device := seedDetailsDevice(ctx, t, harness, session.UserID)
		seedSerial(ctx, t, harness, device, fmt.Sprintf("SPLIT%d", i))
		if _, err := service.SetDetails(ctx, session, device, "set"+device, DetailsInput{Department: &department}); err != nil {
			t.Fatal(err)
		}
	}
	parts := exportParts(t, service, session)
	if len(parts) != 3 {
		t.Fatalf("export has %d parts, want 3", len(parts))
	}
	requireWholeParts(t, service, session, parts, 2*limit+1)

	if _, err := service.ExportDetailsPart(ctx, session, "not-a-device"); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("a part after nothing known = %v, want invalid", err)
	}
	if _, err := service.ExportDetailsPart(ctx, auth.Session{UserID: uuid.NewString()}, ""); !errors.Is(err, ErrForbidden) {
		t.Fatalf("a part without authority = %v, want forbidden", err)
	}
}

// A part also ends where one more row would not fit the request that brings it
// back, or the preview that answers it. Nothing can be produced for a device
// whose row alone does not fit, so that is still refused.
func TestExportSplitsWhereOneMoreRowWouldNotFitAnImport(t *testing.T) {
	t.Parallel()
	const devices = 12
	for _, test := range []struct{ name, deviceName, note string }{
		{name: "request", note: strings.Repeat("\"\t", 150)},
		{name: "preview", deviceName: strings.Repeat("n", 290)},
	} {
		t.Run(test.name, func(t *testing.T) {
			harness := startDeviceMetadataSchema(t)
			ctx := context.Background()
			session := seedDeviceMetadataSession(ctx, t, harness, "admin")
			sized := func(bytes uint64) *Service {
				service, err := NewService(harness.ApplicationPool(), Limits{PageItems: 2, CursorUTF8Bytes: 1024, ResponseBytes: bytes, CustodianLabelUTF8Bytes: 32, NoteBodyUTF8Bytes: 400, DetailImportRows: 20})
				if err != nil {
					t.Fatal(err)
				}
				return service
			}
			service := sized(4096)
			for i := 0; i < devices; i++ {
				device := seedDetailsDevice(ctx, t, harness, session.UserID)
				seedSerial(ctx, t, harness, device, fmt.Sprintf("SIZED%d", i))
				if test.deviceName != "" {
					if _, err := harness.AdminPool().Exec(ctx, `UPDATE managed_endpoints SET name=$2 WHERE id=$1::uuid`, device, fmt.Sprintf("%s%d", test.deviceName, i)); err != nil {
						t.Fatal(err)
					}
				}
				if test.note != "" {
					if _, err := service.CreateNote(ctx, session, device, "note"+device, NoteCreateInput{Body: "x" + test.note + "x"}); err != nil {
						t.Fatal(err)
					}
				}
			}
			parts := exportParts(t, service, session)
			if len(parts) < 2 || len(parts) == devices {
				t.Fatalf("export has %d parts of %d devices, want a split between them", len(parts), devices)
			}
			requireWholeParts(t, service, session, parts, devices)
			if _, err := service.ExportDetails(ctx, session); !errors.Is(err, ErrExportTooLarge) {
				t.Fatalf("one file of a fleet no import takes whole = %v, want a conflict", err)
			}
			if _, err := sized(400).ExportDetailsPart(ctx, session, ""); !errors.Is(err, ErrExportTooLarge) {
				t.Fatalf("a part that cannot hold one device = %v, want a conflict", err)
			}
		})
	}
}

// Whatever a spreadsheet skips before it reads a formula (spaces, tabs,
// non-breaking spaces) and the full-width forms of the signs are guarded too,
// and a guarded value comes back as a file can carry it.
func TestExportGuardsFormulasBehindLeadingSpaceAndInFullWidth(t *testing.T) {
	t.Parallel()
	for _, value := range []string{" =1+1", "\t=1", " \t +1", "\u00a0=1", "\u00a0 -1", "\u3000@x", "\v=1", "\u200b=1", "\ufeff=1", "\uff1d1", "\uff0b1", "\uff0d1", "\uff20x", " \uff1d1", "\u00a0\uff20x", "' =x", " '=x", "\u00a0'\uff1dx", " (clear)", "\u00a0'(clear)"} {
		if guarded := guardFormula(value); guarded != "'"+value {
			t.Errorf("guardFormula(%q) = %q, want one apostrophe in front", value, guarded)
		}
	}
	for _, value := range []string{"", " ", "'", "plain", " plain", "'plain", "' plain", "a=b", "\u00a0a-b", "\uff21"} {
		if guarded := guardFormula(value); guarded != value {
			t.Errorf("guardFormula(%q) = %q, want it as it was", value, guarded)
		}
	}
	// Every short run of these round trips the way an import reads it.
	alphabet := []string{"'", " ", "\t", "\r\n", "\u00a0", "\u200b", "=", "\uff1d", ";", "x", "(clear)"}
	var check func(string, int)
	check = func(value string, depth int) {
		typed := strings.TrimSpace(strings.ReplaceAll(guardFormula(value), "\r\n", "\n"))
		if back := strings.TrimSpace(unguardFormula(typed)); back != fileValue(value) {
			t.Fatalf("%q comes back as %q, want %q", value, back, fileValue(value))
		}
		if strings.EqualFold(typed, ImportClear) {
			t.Fatalf("%q is exported as the clear marker", value)
		}
		if depth > 0 {
			for _, next := range alphabet {
				check(value+next, depth-1)
			}
		}
	}
	check("", 4)

	harness := startDeviceMetadataSchema(t)
	ctx := context.Background()
	session := seedDeviceMetadataSession(ctx, t, harness, "admin")
	device := seedDetailsDevice(ctx, t, harness, session.UserID)
	seedSerial(ctx, t, harness, device, "GUARDED")
	service := newDetailsService(t, harness)
	tag := "\uff1d1+1"
	if _, err := service.SetDetails(ctx, session, device, "set", DetailsInput{AssetTag: &tag}); err != nil {
		t.Fatal(err)
	}
	if _, err := service.AssignCustodian(ctx, session, device, "holder", CustodianInput{Label: " =cmd"}); err != nil {
		t.Fatal(err)
	}
	if _, err := service.CreateNote(ctx, session, device, "note", NoteCreateInput{Body: "\u00a0'+note"}); err != nil {
		t.Fatal(err)
	}
	document, err := service.ExportDetails(ctx, session)
	if err != nil {
		t.Fatal(err)
	}
	for _, cell := range []string{"\"'\uff1d1+1\"", "\"' =cmd\"", "\"'\u00a0'+note\""} {
		if !strings.Contains(string(document), cell) {
			t.Errorf("export %q has no cell %s", document, cell)
		}
	}
	if preview := mustPreview(t, service, session, string(document)); preview.Problem != nil || preview.Counts != (ImportCounts{Unchanged: 1}) {
		t.Fatalf("an untouched export = %+v, want unchanged", preview)
	}
}

// The custodian route stores a label an import would refuse, such as one with a
// line break. A row that leaves it as it is stays valid, and so does a change
// beside it; a new value like it is still invalid.
func TestImportLeavesAStoredValueItWouldRefuseAlone(t *testing.T) {
	t.Parallel()
	harness := startDeviceMetadataSchema(t)
	ctx := context.Background()
	session := seedDeviceMetadataSession(ctx, t, harness, "admin")
	device := seedDetailsDevice(ctx, t, harness, session.UserID)
	seedSerial(ctx, t, harness, device, "LINES")
	service := newDetailsService(t, harness)
	if _, err := service.AssignCustodian(ctx, session, device, "holder", CustodianInput{Label: "Sam\r\nExample"}); err != nil {
		t.Fatal(err)
	}
	document, err := service.ExportDetails(ctx, session)
	if err != nil {
		t.Fatal(err)
	}
	if preview := mustPreview(t, service, session, string(document)); preview.Problem != nil || preview.Counts != (ImportCounts{Unchanged: 1}) {
		t.Fatalf("an untouched export = %+v, want unchanged", preview)
	}
	beside := mustPreview(t, service, session, "serialNumber,custodian,department\nLINES,\"Sam\nExample\",Finance\n")
	if beside.Counts != (ImportCounts{Changed: 1}) || len(beside.Rows[0].Changes) != 1 || beside.Rows[0].Changes[0].Field != FieldDepartment {
		t.Fatalf("a change beside it = %+v, want only the department", beside)
	}
	other := mustPreview(t, service, session, "serialNumber,custodian\nLINES,\"Alex\nExample\"\n")
	if other.Counts != (ImportCounts{Invalid: 1}) || textOrEmpty(other.Rows[0].Reason) != "custodian_invalid" {
		t.Fatalf("a new label with a line break = %+v, want invalid", other)
	}
}

// The second plan can match a device the first did not, and still be the plan
// that was previewed. That device was never locked, so nothing is written.
func TestApplyRefusesAChangedDeviceTheFirstPlanDidNotLock(t *testing.T) {
	t.Parallel()
	harness := startDeviceMetadataSchema(t)
	ctx := context.Background()
	session := seedDeviceMetadataSession(ctx, t, harness, "admin")
	always := seedDetailsDevice(ctx, t, harness, session.UserID)
	late := seedDetailsDevice(ctx, t, harness, session.UserID)
	seedSerial(ctx, t, harness, always, "ALWAYS")
	seedSerial(ctx, t, harness, late, "LATE")
	service := newDetailsService(t, harness)
	document := "serialNumber,department\nALWAYS,Finance\nLATE,Finance\n"
	preview := mustPreview(t, service, session, document)
	if preview.Counts != (ImportCounts{Changed: 2}) {
		t.Fatalf("preview = %+v", preview)
	}
	// A second device with the serial makes the row ambiguous, so the first plan
	// of the apply does not match it.
	rival := seedDetailsDevice(ctx, t, harness, session.UserID)
	seedSerial(ctx, t, harness, rival, "LATE")
	holder, err := harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = holder.Rollback(ctx) }()
	if _, err := holder.Exec(ctx, `SELECT 1 FROM managed_endpoints WHERE id=$1::uuid FOR UPDATE`, always); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := service.ApplyImport(ctx, session, "late", ImportInput{CSV: document, PlanDigest: preview.PlanDigest})
		done <- err
	}()
	for waited, deadline := false, time.Now().Add(20*time.Second); !waited; {
		if time.Now().After(deadline) {
			t.Fatal("the apply never waited for the device lock")
		}
		select {
		case err := <-done:
			t.Fatalf("apply finished (%v) while another transaction held a device the plan matches", err)
		case <-time.After(20 * time.Millisecond):
		}
		if err := harness.AdminPool().QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock' AND query LIKE 'SELECT id::text FROM managed_endpoints%FOR UPDATE%')`).Scan(&waited); err != nil {
			t.Fatal(err)
		}
	}
	// The rival leaves while the apply waits: its second plan is the previewed one.
	if _, err := harness.AdminPool().Exec(ctx, `UPDATE managed_endpoints SET status='revoked',revoked_at=clock_timestamp() WHERE id=$1::uuid`, rival); err != nil {
		t.Fatal(err)
	}
	if again := mustPreview(t, service, session, document); again.PlanDigest != preview.PlanDigest {
		t.Fatalf("the fleet gives %+v, want the previewed plan again", again)
	}
	if err := holder.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if !errors.Is(err, ErrConflict) {
			t.Fatalf("apply that would write a device it did not lock = %v, want conflict", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("apply did not finish after the lock was released")
	}
	for _, device := range []string{always, late} {
		if got := readText(t, service, session, device); got["department"] != "" {
			t.Fatalf("a refused apply wrote %v", got)
		}
	}
}
