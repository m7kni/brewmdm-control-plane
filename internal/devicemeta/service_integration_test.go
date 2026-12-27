package devicemeta

import (
	"context"
	"crypto/sha256"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/deviceassignment"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestCreateNoteReplaysExactRequestAndRejectsChangedFingerprint(t *testing.T) {
	t.Parallel()
	harness := startDeviceMetadataSchema(t)
	ctx := context.Background()
	session := seedDeviceMetadataSession(ctx, t, harness, "operator")
	deviceID := seedDeviceMetadataEndpoint(ctx, t, harness, session.UserID)
	service := newDeviceMetadataService(t, harness)

	created, err := service.CreateNote(ctx, session, deviceID, "same-key", NoteCreateInput{Body: "internal repair context"})
	if err != nil || created.Replayed || created.Action != "note.create" || created.SubjectID == "" {
		t.Fatalf("CreateNote() = %#v, %v", created, err)
	}
	replayed, err := service.CreateNote(ctx, session, deviceID, "same-key", NoteCreateInput{Body: "internal repair context"})
	if err != nil || !replayed.Replayed || replayed.SubjectID != created.SubjectID || !replayed.RecordedAt.Equal(created.RecordedAt) {
		t.Fatalf("CreateNote() replay = %#v, %v", replayed, err)
	}
	if _, err := service.CreateNote(ctx, session, deviceID, "same-key", NoteCreateInput{Body: "changed body"}); !errors.Is(err, ErrConflict) {
		t.Fatalf("changed idempotency request error = %v, want conflict", err)
	}
	var entries, revisions, receipts int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT (SELECT count(*) FROM device_operator_note_entries),(SELECT count(*) FROM device_operator_note_revisions),(SELECT count(*) FROM device_metadata_mutation_receipts)`).Scan(&entries, &revisions, &receipts); err != nil {
		t.Fatalf("read note effects: %v", err)
	}
	if entries != 1 || revisions != 1 || receipts != 1 {
		t.Fatalf("note effects entries=%d revisions=%d receipts=%d, want 1/1/1", entries, revisions, receipts)
	}
}

func TestRedactClearsEveryPresentationBodyAndLeavesMetadata(t *testing.T) {
	t.Parallel()
	harness := startDeviceMetadataSchema(t)
	ctx := context.Background()
	session := seedDeviceMetadataSession(ctx, t, harness, "admin")
	deviceID := seedDeviceMetadataEndpoint(ctx, t, harness, session.UserID)
	service := newDeviceMetadataService(t, harness)
	created, err := service.CreateNote(ctx, session, deviceID, "create", NoteCreateInput{Body: "first body"})
	if err != nil {
		t.Fatalf("create note: %v", err)
	}
	if _, err := service.SupersedeNote(ctx, session, deviceID, created.SubjectID, "supersede", NoteSupersedeInput{Body: "replacement body"}); err != nil {
		t.Fatalf("supersede note: %v", err)
	}
	if _, err := service.RedactNote(ctx, session, deviceID, created.SubjectID, "redact"); err != nil {
		t.Fatalf("redact note: %v", err)
	}

	page, err := service.ListNotes(ctx, session, deviceID, PageInput{})
	if err != nil || len(page.Items) != 1 || !page.Items[0].Redacted || page.Items[0].Body != nil || page.Items[0].CurrentRevision.Action != "redact" {
		t.Fatalf("ListNotes() = %#v, %v", page, err)
	}
	var remainingBodies, revisions int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FILTER (WHERE body IS NOT NULL),count(*) FROM device_operator_note_revisions WHERE entry_id=$1`, created.SubjectID).Scan(&remainingBodies, &revisions); err != nil {
		t.Fatalf("read redaction chain: %v", err)
	}
	if remainingBodies != 0 || revisions != 3 {
		t.Fatalf("redaction chain bodies=%d revisions=%d, want 0/3", remainingBodies, revisions)
	}
}

func TestAuditorCanReadMetadataButCannotCreateNote(t *testing.T) {
	t.Parallel()
	harness := startDeviceMetadataSchema(t)
	ctx := context.Background()
	owner := seedDeviceMetadataSession(ctx, t, harness, "owner")
	deviceID := seedDeviceMetadataEndpoint(ctx, t, harness, owner.UserID)
	service := newDeviceMetadataService(t, harness)
	if _, err := service.CreateNote(ctx, owner, deviceID, "owner-create", NoteCreateInput{Body: "visible to auditor"}); err != nil {
		t.Fatalf("owner create: %v", err)
	}
	auditor := seedDeviceMetadataSession(ctx, t, harness, "auditor")
	if page, err := service.ListNotes(ctx, auditor, deviceID, PageInput{}); err != nil || len(page.Items) != 1 {
		t.Fatalf("auditor ListNotes() = %#v, %v", page, err)
	}
	if _, err := service.CreateNote(ctx, auditor, deviceID, "auditor-create", NoteCreateInput{Body: "not allowed"}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("auditor CreateNote() error = %v, want forbidden", err)
	}
}

func TestConcurrentSameKeyNoteCreationHasOneEffectAndOneExactReplay(t *testing.T) {
	t.Parallel()
	harness := startDeviceMetadataSchema(t)
	ctx := context.Background()
	session := seedDeviceMetadataSession(ctx, t, harness, "operator")
	deviceID := seedDeviceMetadataEndpoint(ctx, t, harness, session.UserID)
	service := newDeviceMetadataService(t, harness)
	results := make(chan MutationReceipt, 2)
	errors := make(chan error, 2)
	var started sync.WaitGroup
	started.Add(2)
	for range 2 {
		go func() {
			started.Done()
			result, err := service.CreateNote(ctx, session, deviceID, "concurrent-key", NoteCreateInput{Body: "one logical note"})
			if err != nil {
				errors <- err
				return
			}
			results <- result
		}()
	}
	started.Wait()
	var got []MutationReceipt
	for range 2 {
		select {
		case err := <-errors:
			t.Fatalf("concurrent CreateNote() error = %v", err)
		case result := <-results:
			got = append(got, result)
		}
	}
	if got[0].SubjectID != got[1].SubjectID || got[0].Replayed == got[1].Replayed {
		t.Fatalf("concurrent receipts = %#v, want one effect and one exact replay", got)
	}
	var entries int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM device_operator_note_entries`).Scan(&entries); err != nil {
		t.Fatal(err)
	}
	if entries != 1 {
		t.Fatalf("entry count = %d, want 1", entries)
	}
}

func TestCustodianAssignmentAdvancesPastTheLockedCurrentInterval(t *testing.T) {
	t.Parallel()
	harness := startDeviceMetadataSchema(t)
	ctx := context.Background()
	session := seedDeviceMetadataSession(ctx, t, harness, "operator")
	deviceID := seedDeviceMetadataEndpoint(ctx, t, harness, session.UserID)
	service := newDeviceMetadataService(t, harness)
	future := time.Now().UTC().Add(time.Second)
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_custodian_assignments(id,device_id,label,effective_from,assigned_by_user_id,recorded_at) VALUES($1,$2,'first',$3,$4,$3)`, uuid.NewString(), deviceID, future, session.UserID); err != nil {
		t.Fatalf("seed future current assignment: %v", err)
	}

	receipt, err := service.AssignCustodian(ctx, session, deviceID, "next-assignment", CustodianInput{Label: "second"})
	if err != nil {
		t.Fatalf("AssignCustodian() error = %v", err)
	}
	var previousUntil, currentFrom, currentRecorded time.Time
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT
		(SELECT effective_until FROM device_custodian_assignments WHERE device_id=$1 AND label='first'),
		(SELECT effective_from FROM device_custodian_assignments WHERE device_id=$1 AND label='second'),
		(SELECT recorded_at FROM device_custodian_assignments WHERE device_id=$1 AND label='second')`, deviceID).Scan(&previousUntil, &currentFrom, &currentRecorded); err != nil {
		t.Fatalf("read assignment intervals: %v", err)
	}
	if !previousUntil.Equal(currentFrom) || !currentRecorded.Equal(currentFrom) || !receipt.RecordedAt.Equal(currentFrom) || !currentFrom.After(future) {
		t.Fatalf("assignment boundary previous=%s current=%s recorded=%s receipt=%s, want one monotonic instant after %s", previousUntil, currentFrom, currentRecorded, receipt.RecordedAt, future)
	}
}

func TestListCustodiansReportsDirectoryAssignmentAndLabelNeverReplacesIt(t *testing.T) {
	t.Parallel()
	harness := startDeviceMetadataSchema(t)
	ctx := context.Background()
	session := seedDeviceMetadataSession(ctx, t, harness, "operator")
	deviceID := seedDeviceMetadataEndpoint(ctx, t, harness, session.UserID)
	service := newDeviceMetadataService(t, harness)

	page, err := service.ListCustodians(ctx, session, deviceID, PageInput{})
	if err != nil || page.Directory.Holder != deviceassignment.HolderUnassigned || page.Directory.Current != nil {
		t.Fatalf("fresh device directory = %#v, %v; want unassigned", page.Directory, err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_directory_assignments(id,device_id,kind,source,verified,started_at) VALUES($1,$2,'shared','manual',false,clock_timestamp())`, uuid.NewString(), deviceID); err != nil {
		t.Fatalf("seed assignment: %v", err)
	}
	if _, err := service.AssignCustodian(ctx, session, deviceID, "label-key", CustodianInput{Label: "Front desk"}); err != nil {
		t.Fatalf("AssignCustodian() = %v", err)
	}
	page, err = service.ListCustodians(ctx, session, deviceID, PageInput{})
	if err != nil || page.Directory.Holder != deviceassignment.HolderShared || len(page.Items) != 1 || page.Items[0].Label != "Front desk" {
		t.Fatalf("directory after label = %#v items %#v, %v; want shared beside the advisory label", page.Directory, page.Items, err)
	}
}

func seedDirectoryUser(ctx context.Context, t *testing.T, harness *testdb.Harness, subject, userName string) {
	t.Helper()
	pool := harness.ApplicationPool()
	user := uuid.NewString()
	if _, err := pool.Exec(ctx, `WITH person AS (INSERT INTO users(id,state) VALUES ($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'operator',false FROM person`, user); err != nil {
		t.Fatalf("seed directory user: %v", err)
	}
	// One connection is active, shared with the signed-in sessions.
	identity := testdb.EnsureIdentity(ctx, t, pool, user)
	if _, err := pool.Exec(ctx, `UPDATE oidc_identities SET subject=$2 WHERE id=$1`, identity, subject); err != nil {
		t.Fatalf("seed identity: %v", err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO scim_identities(id,external_id,user_name,user_id,oidc_identity_id,oidc_issuer,oidc_subject,active,created_at,updated_at)
		SELECT $1,$2,$3,user_id,id,issuer,subject,true,clock_timestamp(),clock_timestamp() FROM oidc_identities WHERE id=$4`, uuid.NewString(), subject, userName, identity); err != nil {
		t.Fatalf("seed scim identity: %v", err)
	}
}

func TestSetDirectoryAssignmentAssignsSharesClearsAndAudits(t *testing.T) {
	t.Parallel()
	harness := startDeviceMetadataSchema(t)
	ctx := context.Background()
	session := seedDeviceMetadataSession(ctx, t, harness, "operator")
	deviceID := seedDeviceMetadataEndpoint(ctx, t, harness, session.UserID)
	service := newDeviceMetadataService(t, harness)
	seedDirectoryUser(ctx, t, harness, "alice-subject", "alice@example.test")
	seedDirectoryUser(ctx, t, harness, "bob-subject", "bob@example.test")
	directory := func() deviceassignment.View {
		page, err := service.ListCustodians(ctx, session, deviceID, PageInput{})
		if err != nil {
			t.Fatalf("ListCustodians() = %v", err)
		}
		return page.Directory
	}

	receipt, err := service.SetDirectoryAssignment(ctx, session, deviceID, "key-alice-0001", DirectoryInput{Action: DirectoryActionAssign, UserName: "alice@example.test"})
	if err != nil || receipt.Replayed || receipt.Action != "directory.assign" {
		t.Fatalf("assign = %#v, %v", receipt, err)
	}
	if view := directory(); view.Holder != deviceassignment.HolderUser || view.Current == nil || !view.Current.Verified || *view.Current.UserName != "alice@example.test" || view.Current.Source != deviceassignment.SourceManual {
		t.Fatalf("after assign = %#v", view)
	}
	replay, err := service.SetDirectoryAssignment(ctx, session, deviceID, "key-alice-0001", DirectoryInput{Action: DirectoryActionAssign, UserName: "alice@example.test"})
	if err != nil || !replay.Replayed || replay.SubjectID != receipt.SubjectID {
		t.Fatalf("replay = %#v, %v", replay, err)
	}
	if _, err := service.SetDirectoryAssignment(ctx, session, deviceID, "key-alice-0001", DirectoryInput{Action: DirectoryActionShared}); !errors.Is(err, ErrConflict) {
		t.Fatalf("same key, changed request = %v, want ErrConflict", err)
	}
	if _, err := service.SetDirectoryAssignment(ctx, session, deviceID, "key-bob-00001", DirectoryInput{Action: DirectoryActionAssign, UserName: "bob@example.test"}); err != nil {
		t.Fatalf("reassign = %v", err)
	}
	if view := directory(); *view.Current.UserName != "bob@example.test" || len(view.History) != 1 || *view.History[0].EndReason != "reassigned" {
		t.Fatalf("after reassign = %#v", view)
	}
	if _, err := service.SetDirectoryAssignment(ctx, session, deviceID, "key-shared-001", DirectoryInput{Action: DirectoryActionShared}); err != nil {
		t.Fatalf("shared = %v", err)
	}
	if view := directory(); view.Holder != deviceassignment.HolderShared {
		t.Fatalf("after shared = %#v", view)
	}
	if _, err := service.SetDirectoryAssignment(ctx, session, deviceID, "key-clear-0001", DirectoryInput{Action: DirectoryActionClear}); err != nil {
		t.Fatalf("clear = %v", err)
	}
	if view := directory(); view.Holder != deviceassignment.HolderUnassigned || len(view.History) != 2 || *view.History[0].EndReason != "cleared" || *view.History[1].EndReason != "reassigned" {
		t.Fatalf("after clear = %#v", view)
	}
	if _, err := service.SetDirectoryAssignment(ctx, session, deviceID, "key-clear-0002", DirectoryInput{Action: DirectoryActionClear}); !errors.Is(err, ErrConflict) {
		t.Fatalf("clear of nothing = %v, want ErrConflict", err)
	}
	var sets, clears int
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT count(*) FILTER (WHERE event_type='device.directory-assignment.set'), count(*) FILTER (WHERE event_type='device.directory-assignment.cleared') FROM audit_events WHERE subject_id=$1::uuid AND actor_user_id=$2::uuid`, deviceID, session.UserID).Scan(&sets, &clears); err != nil || sets != 3 || clears != 1 {
		t.Fatalf("audit facts set=%d cleared=%d, %v; want 3 and 1", sets, clears, err)
	}
}

func TestSetDirectoryAssignmentUnresolvedAndAuthority(t *testing.T) {
	t.Parallel()
	harness := startDeviceMetadataSchema(t)
	ctx := context.Background()
	session := seedDeviceMetadataSession(ctx, t, harness, "operator")
	auditor := seedDeviceMetadataSession(ctx, t, harness, "auditor")
	deviceID := seedDeviceMetadataEndpoint(ctx, t, harness, session.UserID)
	service := newDeviceMetadataService(t, harness)
	seedDirectoryUser(ctx, t, harness, "twin-one", "twin@example.test")
	seedDirectoryUser(ctx, t, harness, "twin-two", "TWIN@example.test")

	for key, name := range map[string]string{"key-missing-001": "missing@example.test", "key-ambiguous1": "twin@example.test"} {
		if _, err := service.SetDirectoryAssignment(ctx, session, deviceID, key, DirectoryInput{Action: DirectoryActionAssign, UserName: name}); !errors.Is(err, ErrUnresolved) {
			t.Fatalf("assign %q = %v, want ErrUnresolved", name, err)
		}
	}
	if _, err := service.SetDirectoryAssignment(ctx, session, deviceID, "key-invalid-01", DirectoryInput{Action: DirectoryActionShared, UserName: "x"}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("shared with a user name = %v, want ErrInvalidInput", err)
	}
	if _, err := service.SetDirectoryAssignment(ctx, auditor, deviceID, "key-auditor-01", DirectoryInput{Action: DirectoryActionShared}); !errors.Is(err, ErrForbidden) {
		t.Fatalf("auditor = %v, want ErrForbidden", err)
	}
	page, err := service.ListCustodians(ctx, session, deviceID, PageInput{})
	if err != nil || page.Directory.Holder != deviceassignment.HolderUnassigned || len(page.Directory.History) != 0 {
		t.Fatalf("directory after refusals = %#v, %v; want nothing recorded", page.Directory, err)
	}
}

func TestCustodianLabelCannotOverwriteVerifiedDirectoryAssignment(t *testing.T) {
	t.Parallel()
	harness := startDeviceMetadataSchema(t)
	ctx := context.Background()
	session := seedDeviceMetadataSession(ctx, t, harness, "operator")
	deviceID := seedDeviceMetadataEndpoint(ctx, t, harness, session.UserID)
	service := newDeviceMetadataService(t, harness)
	seedDirectoryUser(ctx, t, harness, "alice-subject", "alice@example.test")
	if _, err := service.SetDirectoryAssignment(ctx, session, deviceID, "key-alice-0001", DirectoryInput{Action: DirectoryActionAssign, UserName: "alice@example.test"}); err != nil {
		t.Fatalf("assign = %v", err)
	}
	if _, err := service.AssignCustodian(ctx, session, deviceID, "label-key-0001", CustodianInput{Label: "Front desk"}); err != nil {
		t.Fatalf("AssignCustodian() = %v", err)
	}
	page, err := service.ListCustodians(ctx, session, deviceID, PageInput{})
	if err != nil || page.Directory.Current == nil || !page.Directory.Current.Verified || *page.Directory.Current.UserName != "alice@example.test" || len(page.Directory.History) != 0 {
		t.Fatalf("directory after a label = %#v, %v; want the verified assignment untouched", page.Directory, err)
	}
	if len(page.Items) != 1 || page.Items[0].Label != "Front desk" {
		t.Fatalf("label history = %#v, want the advisory label recorded beside it", page.Items)
	}
}

func newDeviceMetadataService(t *testing.T, harness *testdb.Harness) *Service {
	t.Helper()
	service, err := NewService(harness.ApplicationPool(), Limits{PageItems: 2, CursorUTF8Bytes: 1024, ResponseBytes: 4096, CustodianLabelUTF8Bytes: 128, NoteBodyUTF8Bytes: 512})
	if err != nil {
		t.Fatalf("NewService() error = %v", err)
	}
	return service
}

func seedDeviceMetadataSession(ctx context.Context, t *testing.T, harness *testdb.Harness, role string) auth.Session {
	t.Helper()
	userID, sessionID := uuid.NewString(), uuid.NewString()
	if _, err := harness.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state) VALUES ($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,$2,false FROM person`, userID, role); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),'infinity'::timestamptz,'infinity'::timestamptz)`, sessionID, userID, metadataDigest(sessionID+"token"), metadataDigest(sessionID+"csrf")); err != nil {
		t.Fatalf("seed session: %v", err)
	}
	testdb.SignIn(ctx, t, harness.ApplicationPool(), sessionID)
	return auth.Session{ID: sessionID, UserID: userID, Scope: authz.GeneralSession}
}

func metadataDigest(value string) []byte {
	digest := sha256.Sum256([]byte(value))
	return digest[:]
}

func seedDeviceMetadataEndpoint(ctx context.Context, t *testing.T, harness *testdb.Harness, approverID string) string {
	t.Helper()
	id := uuid.NewString()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,authority_version,created_at,platform,homebrew_prefix) VALUES($1,$2,'test','active',$3,1,clock_timestamp(),'macos','/opt/homebrew')`, id, "Metadata test Mac", approverID); err != nil {
		t.Fatalf("seed endpoint: %v", err)
	}
	return id
}

func startDeviceMetadataSchema(t *testing.T) *testdb.Harness {
	t.Helper()
	entries, err := os.ReadDir("../../db/schema")
	if err != nil {
		t.Fatalf("read schema: %v", err)
	}
	files := fstest.MapFS{}
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".sql" {
			continue
		}
		content, err := fs.ReadFile(os.DirFS("../../db/schema"), entry.Name())
		if err != nil {
			t.Fatalf("read %s: %v", entry.Name(), err)
		}
		files[entry.Name()] = &fstest.MapFile{Data: content}
	}
	source, err := appschema.Build(files)
	if err != nil {
		t.Fatalf("build schema: %v", err)
	}
	return testdb.StartWithSchema(t, source)
}
