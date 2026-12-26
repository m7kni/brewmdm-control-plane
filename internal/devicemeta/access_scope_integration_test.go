package devicemeta

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestAccessGroupFactWrites(t *testing.T) {
	ctx := t.Context()
	h := startDeviceMetadataSchema(t)
	owner := seedDeviceMetadataSession(ctx, t, h, "owner")
	actor := seedDeviceMetadataSession(ctx, t, h, "operator")
	device := seedDetailsDevice(ctx, t, h, owner.UserID)
	seedSerial(ctx, t, h, device, "OFFICE")
	s := newDetailsService(t, h)
	testdb.AssignCustomRole(t, h, owner.UserID, actor.UserID, "fleet.read", "fleet.metadata.read", "fleet.metadata.manage", "fleet.metadata.redact")
	group := testdb.DeviceAccessGroup(t, h, owner.UserID, actor.UserID, device)
	note, err := s.CreateNote(ctx, actor, device, "initial", NoteCreateInput{Body: "initial"})
	if err != nil {
		t.Fatal(err)
	}
	value := "Office"
	if _, err = s.SetDetails(ctx, actor, device, "initial-details", DetailsInput{Department: &value}); err != nil {
		t.Fatal(err)
	}
	use := func(fact string) {
		testdb.SetAccessRule(t, h, owner.UserID, group, `{"predicate":{"fact":"`+fact+`","op":"equals","value":"Office"}}`)
	}
	refused := func(route string, err error) {
		t.Helper()
		if !errors.Is(err, ErrForbidden) {
			t.Errorf("%s = %v, want forbidden", route, err)
		}
	}
	use("department")
	view, err := s.ReadDetails(ctx, actor, device)
	if err != nil || len(view.ReadOnlyFields) != 1 || view.ReadOnlyFields[0] != FieldDepartment {
		t.Fatalf("scoped fields %v: %v", view.ReadOnlyFields, err)
	}
	view, err = s.ReadDetails(ctx, owner, device)
	if err != nil || len(view.ReadOnlyFields) != 0 {
		t.Fatalf("fleet-wide fields %v: %v", view.ReadOnlyFields, err)
	}
	if _, err = s.SetDetails(ctx, actor, device, "keep", DetailsInput{Department: &value, Location: &value}); err != nil {
		t.Fatalf("edit unrelated field: %v", err)
	}
	_, err = s.SetDetails(ctx, actor, device, "clear", DetailsInput{Location: &value})
	refused("clear department", err)
	delegated := actor
	delegated.AgentGrant = &auth.AgentGrant{TokenID: uuid.New(), UseID: uuid.New()}
	_, err = s.SetDetails(auth.WithAdmittedAgent(ctx, delegated), actor, device, "token", DetailsInput{Location: &value})
	refused("delegated department", err)
	document := "serialNumber,department,location\nOFFICE,Sales,Elsewhere\n"
	preview := mustPreview(t, s, owner, document)
	_, err = s.ApplyImport(ctx, actor, "import", ImportInput{CSV: document, PlanDigest: preview.PlanDigest})
	refused("import", err)
	if got := readText(t, s, owner, device); got["department"] != value || got["location"] != value {
		t.Errorf("partial edit: %v", got)
	}
	use("operator.tags")
	_, err = s.ChangeTags(ctx, actor, TagsInput{DeviceIDs: []string{device}, Add: []string{"Team"}})
	refused("tags", err)
	use("notes")
	_, err = s.CreateNote(ctx, actor, device, "create", NoteCreateInput{Body: "another"})
	refused("note.create", err)
	_, err = s.SupersedeNote(ctx, actor, device, note.SubjectID, "replace", NoteSupersedeInput{Body: "replace"})
	refused("note.supersede", err)
	_, err = s.RedactNote(ctx, actor, device, note.SubjectID, "redact")
	refused("note.redact", err)
	use("custodian")
	_, err = s.AssignCustodian(ctx, actor, device, "holder", CustodianInput{Label: value})
	refused("custodian", err)
	use("assigned_directory_department")
	_, err = s.SetDirectoryAssignment(ctx, actor, device, "share", DirectoryInput{Action: DirectoryActionShared})
	refused("directory", err)
	native, _ := seedEnrolment(ctx, t, h, "NATIVE", device)
	_, err = s.SetNativeDirectoryAssignment(ctx, actor, native.String(), "share-native", DirectoryInput{Action: DirectoryActionShared})
	refused("native directory", err)
	use("asset_tag")
	_, err = s.SetNativeDetails(ctx, actor, native.String(), "native-tag", map[string]*string{FieldAssetTag: &value})
	refused("native details", err)
	if _, err = s.SetDetails(ctx, owner, device, "full", DetailsInput{AssetTag: &value}); err != nil {
		t.Fatalf("fleet-wide edit: %v", err)
	}
}

func TestAccessGroupWriteWaitsForScopeChange(t *testing.T) {
	h := startDeviceMetadataSchema(t)
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	owner := seedDeviceMetadataSession(ctx, t, h, "owner")
	actor := seedDeviceMetadataSession(ctx, t, h, "operator")
	other := seedDeviceMetadataSession(ctx, t, h, "operator")
	device := seedDetailsDevice(ctx, t, h, owner.UserID)
	s := newDetailsService(t, h)
	testdb.AssignCustomRole(t, h, owner.UserID, actor.UserID, "fleet.read", "fleet.metadata.read", "fleet.metadata.manage", "fleet.metadata.redact")
	testdb.DeviceAccessGroup(t, h, owner.UserID, actor.UserID, device)
	root := testdb.DeviceAccessGroup(t, h, owner.UserID, other.UserID, device)
	child := uuid.NewString()
	digest := metadataDigest(child)
	if _, err := h.ApplicationPool().Exec(ctx, `DELETE FROM access_assignment_groups WHERE assignment_id=(SELECT id FROM access_assignments WHERE user_id=$1)`, other.UserID); err != nil {
		t.Fatal(err)
	}
	tx, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := tx.Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`SELECT singleton FROM group_protected_target_lease FOR UPDATE`)
	exec(`INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at) VALUES($1,'Excluded',0,$2,now(),now())`, child, owner.UserID)
	exec(`INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at) VALUES($1,1,'Excluded',$2,$3,now())`, child, digest, owner.UserID)
	exec(`UPDATE device_groups SET current_revision=1 WHERE id=$1`, child)
	exec(`INSERT INTO device_group_rules(group_id,rule,created_by_user_id,created_at,updated_at) VALUES($1,'{"predicate":{"fact":"department","op":"equals","value":"Office"}}',$2,now(),now()),($3,$4::jsonb,$2,now(),now())`, child, owner.UserID, root, `{"not":{"predicate":{"fact":"device_group","op":"present","value":"`+child+`"}}}`)
	exec(`INSERT INTO access_assignment_groups(assignment_id,group_id) SELECT id,$2 FROM access_assignments WHERE user_id=$1`, other.UserID, root)
	result := make(chan error, 1)
	go func() {
		value := "Office"
		_, err := s.SetDetails(ctx, actor, device, "concurrent", DetailsInput{Department: &value})
		result <- err
	}()
	for {
		var waiting bool
		if err := h.AdminPool().QueryRow(ctx, `SELECT EXISTS(SELECT FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid)))`, tx.Conn().PgConn().PID()).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		select {
		case err := <-result:
			t.Fatalf("write finished before scope publication: %v", err)
		case <-time.After(time.Millisecond * 10):
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-result; !errors.Is(err, ErrForbidden) {
		t.Fatalf("write after publication: %v", err)
	}
}

func TestAccessGroupPublicationBlocksEveryMetadataWriter(t *testing.T) {
	h := startDeviceMetadataSchema(t)
	ctx := t.Context()
	owner := seedDeviceMetadataSession(ctx, t, h, "owner")
	device := seedDetailsDevice(ctx, t, h, owner.UserID)
	seedSerial(ctx, t, h, device, "OFFICE")
	s := newDetailsService(t, h)
	native, _ := seedEnrolment(ctx, t, h, "NATIVE", "")
	value := "Sales"
	document := "serialNumber,department,location\nOFFICE,Sales,Elsewhere\n"
	for name, op := range map[string]func(context.Context) error{
		"tags": func(ctx context.Context) error {
			_, err := s.ChangeTags(ctx, owner, TagsInput{DeviceIDs: []string{device}, Add: []string{"Team"}})
			return err
		},
		"native": func(ctx context.Context) error {
			_, err := s.SetNativeDetails(ctx, owner, native.String(), "native", map[string]*string{FieldDepartment: &value})
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			if err := testdb.BehindGroupWriter(t, h, nil, op); err != nil {
				t.Fatal(err)
			}
		})
	}
	preview := mustPreview(t, s, owner, document)
	t.Run("import", func(t *testing.T) {
		if err := testdb.BehindGroupWriter(t, h, nil, func(ctx context.Context) error {
			_, err := s.ApplyImport(ctx, owner, "import", ImportInput{CSV: document, PlanDigest: preview.PlanDigest})
			return err
		}); err != nil {
			t.Fatal(err)
		}
	})
}

func TestAccessGroupNoteRedactionPreservesPredicates(t *testing.T) {
	h := startDeviceMetadataSchema(t)
	ctx := t.Context()
	owner := seedDeviceMetadataSession(ctx, t, h, "owner")
	actor := seedDeviceMetadataSession(ctx, t, h, "operator")
	device := seedDetailsDevice(ctx, t, h, owner.UserID)
	s := newDetailsService(t, h)
	testdb.AssignCustomRole(t, h, owner.UserID, actor.UserID, "fleet.read", "fleet.metadata.read", "fleet.metadata.manage", "fleet.metadata.redact")
	group := testdb.DeviceAccessGroup(t, h, owner.UserID, actor.UserID, device)
	testdb.SetAccessRule(t, h, owner.UserID, group, `{"not":{"predicate":{"fact":"notes","op":"contains","value":"Office"}}}`)
	create := func(body string) string {
		receipt, err := s.CreateNote(ctx, owner, device, body, NoteCreateInput{Body: body})
		if err != nil {
			t.Fatal(err)
		}
		return receipt.SubjectID
	}
	old := create("old")
	other := create("remote")
	current := create("Office-one")
	newest := create("Office-two")
	for _, note := range []string{old, newest} {
		if _, err := s.RedactNote(ctx, actor, device, note, note); err != nil {
			t.Errorf("unchanged predicate: %v", err)
		}
	}
	if _, err := s.RedactNote(ctx, actor, device, current, current); !errors.Is(err, ErrForbidden) {
		t.Errorf("changed predicate: %v", err)
	}
	if _, err := s.RedactNote(ctx, owner, device, current, "full"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RedactNote(ctx, actor, device, other, other); !errors.Is(err, ErrForbidden) {
		t.Errorf("unknown predicate: %v", err)
	}
}

func TestAccessGroupNameInputs(t *testing.T) {
	ctx := t.Context()
	h := startDeviceMetadataSchema(t)
	owner := seedDeviceMetadataSession(ctx, t, h, "owner")
	actor := seedDeviceMetadataSession(ctx, t, h, "operator")
	device := seedDetailsDevice(ctx, t, h, owner.UserID)
	seedSerial(ctx, t, h, device, "OFFICE")
	s := newDetailsService(t, h)
	testdb.AssignCustomRole(t, h, owner.UserID, actor.UserID, "fleet.read", "fleet.metadata.read", "fleet.metadata.manage", "fleet.metadata.redact")
	group := testdb.DeviceAccessGroup(t, h, owner.UserID, actor.UserID, device)
	template := func(value string) {
		t.Helper()
		if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO runtime_settings(key,value,revision,updated_by_user_id,updated_by_session_id,updated_at) VALUES('mdm.ade.deviceNameTemplate',to_jsonb($1::text),1,$2,$3,now()) ON CONFLICT(key) DO UPDATE SET value=excluded.value,revision=runtime_settings.revision+1`, value, owner.UserID, owner.ID); err != nil {
			t.Fatal(err)
		}
	}
	check := func(asset, link bool) {
		t.Helper()
		view, err := s.ReadDetails(ctx, actor, device)
		if err != nil {
			t.Fatal(err)
		}
		if slices.Contains(view.ReadOnlyFields, FieldAssetTag) != asset || slices.Contains(view.ReadOnlyFields, fieldDirectory) != link {
			t.Errorf("asset=%t directory=%t got %v", asset, link, view.ReadOnlyFields)
		}
	}
	template("{{ASSET_TAG}}-{{ASSIGNED_USER}}")
	check(false, false)
	for _, fact := range []string{"device_name", "hostname"} {
		testdb.SetAccessRule(t, h, owner.UserID, group, `{"predicate":{"fact":"`+fact+`","op":"equals","value":"Office"}}`)
		template("{{SERIAL}}")
		check(false, false)
		template("{{ASSET_TAG}}")
		check(true, false)
		template("{{ASSIGNED_USER}}")
		check(false, true)
		template("{{ASSET_TAG}}-{{ASSIGNED_USER}}")
		check(true, true)
	}
	denied := func(route string, err error) {
		t.Helper()
		if !errors.Is(err, ErrForbidden) {
			t.Errorf("%s: %v", route, err)
		}
	}
	value := "Office"
	csv := "serialNumber,assetTag\nOFFICE,Lab\n"
	preview := mustPreview(t, s, owner, csv)
	if preview.Counts.Changed != 1 {
		t.Fatalf("expected one change, got %+v", preview)
	}
	_, err := s.ApplyImport(ctx, actor, "csv", ImportInput{CSV: csv, PlanDigest: preview.PlanDigest})
	denied("csv", err)
	native, _ := seedEnrolment(ctx, t, h, "NATIVE", device)
	_, err = s.SetNativeDetails(ctx, actor, native.String(), "native", map[string]*string{FieldAssetTag: &value})
	denied("native asset", err)
	_, err = s.SetNativeDirectoryAssignment(ctx, actor, native.String(), "native-link", DirectoryInput{Action: DirectoryActionShared})
	denied("native link", err)
	_, err = s.SetDirectoryAssignment(ctx, actor, device, "link", DirectoryInput{Action: DirectoryActionShared})
	denied("endpoint link", err)
	_, err = s.SetDetails(ctx, actor, device, "device", DetailsInput{AssetTag: &value})
	denied("endpoint asset", err)
	if _, err = s.SetDetails(ctx, owner, device, "full", DetailsInput{AssetTag: &value}); err != nil {
		t.Fatal(err)
	}
	check(true, true)
}
