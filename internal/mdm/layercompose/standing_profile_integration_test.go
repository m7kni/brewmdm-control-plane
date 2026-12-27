package layercompose

import (
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	mdmcommand "github.com/m7kni/brewmdm-control-plane/internal/mdm/command"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/micromdm/plist"
)

type standingProfile struct {
	h         *testdb.Harness
	service   *profiles.Service
	delivery  *profiles.PostgresStore
	worker    *Worker
	enrolment uuid.UUID
	author    auth.Session
}

func newStandingProfile(t *testing.T) standingProfile {
	t.Helper()
	h := layerHarness(t)
	e := layerEnrolment(t, h)
	if _, err := h.ApplicationPool().Exec(t.Context(), `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, e); err != nil {
		t.Fatal(err)
	}
	v, err := profiles.NewValidator(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	store := profiles.NewPostgresStore(h.ApplicationPool(), audit.NewPostgresAppender())
	service, err := profiles.NewService(store, v)
	if err != nil {
		t.Fatal(err)
	}
	service.SetLayerAdapter(NewAuthoring(h.ApplicationPool(), v, nil))
	return standingProfile{h, service, store, NewWorker(h.ApplicationPool(), store, nil), e, layerSession(t, h, "admin")}
}

func (f standingProfile) disable(t *testing.T, who auth.Session) {
	t.Helper()
	if _, err := f.h.MigrationPool().Exec(t.Context(), `UPDATE users SET state='disabled',disabled_at=now() WHERE id=$1`, who.UserID); err != nil {
		t.Fatal(err)
	}
}

func (f standingProfile) poll(t *testing.T, status, id string, raw []byte) *mdmcommand.QueueCommand {
	t.Helper()
	queue := mdmcommand.NewPostgresQueue(f.h.ApplicationPool(), f.delivery.ObserveCommandResult).WithProfilePollGuard(f.delivery.GuardQueuedCommands)
	result, err := queue.ReportAndNext(t.Context(), f.enrolment, mdmcommand.Result{Status: status, CommandUUID: id, Raw: raw})
	if err != nil {
		t.Fatal(err)
	}
	return result.Command
}

func (f standingProfile) checkSave(t *testing.T, revision int, state string) {
	t.Helper()
	var count int
	if err := f.h.ApplicationPool().QueryRow(t.Context(), `SELECT count(*) FROM audit_events e JOIN mdm_layer_assignments a ON a.id=e.subject_id
 WHERE a.enrolment_id=$1 AND e.actor_user_id=$2 AND e.event_type='mdm.profile.assignment-changed'
 AND e.data->>'revision'=$3::integer::text AND e.data->>'state'=$4`, f.enrolment, f.author.UserID, revision, state).Scan(&count); err != nil || count != 1 {
		t.Errorf("audit for %s revision %d by author: %d, %v", state, revision, count, err)
	}
}

func (f standingProfile) upload(t *testing.T) profiles.Delivery {
	t.Helper()
	result, err := f.service.Upload(t.Context(), f.author, f.enrolment.String(), q4Profile(), "standing-upload-key")
	if err != nil || result.LayerAssignmentID == "" {
		t.Fatalf("save layer assignment: %v", err)
	}
	return result
}

func TestStandingProfileSurvivesAuthorDeparture(t *testing.T) {
	for _, kind := range []string{"upload", "PPPC", "FileVault", "system extensions", "removal"} {
		t.Run(kind, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			var f standingProfile
			var err error
			switch kind {
			case "FileVault":
				f.h, f.service, _, f.delivery, f.worker, f.enrolment, _, _, f.author = fileVaultLayerFixture(t)
			case "PPPC":
				f = newStandingProfile(t)
				_, err = f.service.SavePPPCEditor(ctx, f.author, profiles.PPPCEditorSaveRequest{EnrolmentID: f.enrolment.String(), DisplayName: "Privacy", ProfileIdentifier: "com.example.layer-editor", Payload: []byte(`{"Services":{"AddressBook":[{"Identifier":"com.example.app","IdentifierType":"bundleID","CodeRequirement":"identifier com.example.app","Authorization":"Allow"}]}}`)}, "standing-pppc-key")
			case "system extensions":
				f = newStandingProfile(t)
				_, err = f.service.SaveSystemExtensionsEditor(ctx, f.author, profiles.SystemExtensionsEditorSaveRequest{EnrolmentID: f.enrolment.String(), DisplayName: "System extensions", ProfileIdentifier: "app.example.service-sysext", Payload: []byte(`{"AllowedSystemExtensions":{"TEAMFIXTURE":["app.example.extension"]}}`)}, "standing-sysext-key")
			default:
				f = newStandingProfile(t)
				f.upload(t)
				f.upload(t) // A replay must not produce a second save event.
			}
			if err != nil {
				t.Fatal(err)
			}
			f.checkSave(t, 1, "claim")
			want := "InstallProfile"
			if kind == "removal" {
				if err := f.worker.Tick(ctx); err != nil {
					t.Fatal(err)
				}
				cmd := f.poll(t, "Idle", "", nil)
				if cmd == nil || cmd.RequestType != "InstallProfile" {
					t.Fatal("missing install")
				}
				probe := f.poll(t, "Acknowledged", cmd.UUID, []byte(`<plist version="1.0"><dict/></plist>`))
				if probe == nil || probe.RequestType != "ProfileList" {
					t.Fatal("missing observation")
				}
				var identifier, id string
				if err := f.h.ApplicationPool().QueryRow(ctx, `SELECT p.profile_identifier,p.profile_uuid::text FROM mdm_layer_units u JOIN mdm_profiles p ON p.id=u.profile_id WHERE u.enrolment_id=$1`, f.enrolment).Scan(&identifier, &id); err != nil {
					t.Fatal(err)
				}
				raw, err := plist.Marshal(map[string]any{"ProfileList": []any{map[string]any{"PayloadIdentifier": identifier, "PayloadUUID": id}}})
				if err != nil {
					t.Fatal(err)
				}
				f.poll(t, "Acknowledged", probe.UUID, raw)
				if _, err := f.service.Remove(ctx, f.author, f.enrolment.String(), "com.example.layer-adapter", "standing-remove-key"); err != nil {
					t.Fatal(err)
				}
				f.checkSave(t, 2, "retracted")
				want = "RemoveProfile"
			}
			f.disable(t, f.author)
			if err := f.worker.Tick(ctx); err != nil {
				t.Fatal(err)
			}
			cmd := f.poll(t, "Idle", "", nil)
			if cmd == nil || cmd.RequestType != want {
				t.Fatalf("expected %s after author left", want)
			}
			if repeated := f.poll(t, "Idle", "", nil); repeated == nil || repeated.UUID != cmd.UUID {
				t.Fatal("missing repeat")
			}
		})
	}
}

func TestStandingProfileChecksAccessAtSave(t *testing.T) {
	for _, reason := range []string{"disabled", "out of scope"} {
		t.Run(reason, func(t *testing.T) {
			t.Parallel()
			f := newStandingProfile(t)
			if reason == "disabled" {
				f.disable(t, f.author)
			} else {
				f.author = layerSession(t, f.h, "operator")
				owner := layerSession(t, f.h, "owner")
				if _, err := f.h.ApplicationPool().Exec(t.Context(), `UPDATE access_assignments SET limited=true,set_by_user_id=$2,set_at=now() WHERE user_id=$1`, f.author.UserID, owner.UserID); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := f.service.Upload(t.Context(), f.author, f.enrolment.String(), q4Profile(), "standing-save-denied"); !errors.Is(err, profiles.ErrForbidden) {
				t.Errorf("upload: %v", err)
			}
			var saved int
			if err := f.h.ApplicationPool().QueryRow(t.Context(), `SELECT count(*) FROM mdm_layer_assignment_revisions`).Scan(&saved); err != nil || saved != 0 {
				t.Fatalf("refused save wrote %d revisions: %v", saved, err)
			}
		})
	}
}

func TestStandingProfileRetryKeepsAssignment(t *testing.T) {
	for _, mode := range []string{"retry", "closed", "unauthorised", "out of scope"} {
		t.Run(mode, func(t *testing.T) {
			t.Parallel()
			ctx := t.Context()
			f := newStandingProfile(t)
			f.upload(t)
			if err := f.worker.Tick(ctx); err != nil {
				t.Fatal(err)
			}
			cmd := f.poll(t, "Idle", "", nil)
			if cmd == nil || cmd.RequestType != "InstallProfile" {
				t.Fatal("missing original install")
			}
			f.poll(t, "Error", cmd.UUID, []byte(`<plist version="1.0"><dict/></plist>`))
			var action string
			pool := f.h.ApplicationPool()
			if err := pool.QueryRow(ctx, `SELECT action_id::text FROM mdm_profile_command_ownership WHERE command_uuid=$1`, cmd.UUID).Scan(&action); err != nil {
				t.Fatal(err)
			}
			b := layerSession(t, f.h, "operator")
			if mode == "unauthorised" {
				f.disable(t, b)
			}
			if mode == "out of scope" {
				if _, err := pool.Exec(ctx, `UPDATE access_assignments SET limited=true,set_by_user_id=$2,set_at=now() WHERE user_id=$1`, b.UserID, f.author.UserID); err != nil {
					t.Fatal(err)
				}
			}
			err := f.service.RetryDelivery(ctx, b, f.enrolment.String(), action, cmd.UUID)
			if mode == "unauthorised" || mode == "out of scope" {
				if !errors.Is(err, profiles.ErrForbidden) {
					t.Errorf("retry returned %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if err := f.delivery.Reconcile(ctx); err != nil {
				t.Fatal(err)
			}
			f.disable(t, b)
			if mode == "closed" {
				// Reconcile a closure left by a writer that recorded the retrier.
				if tag, err := pool.Exec(ctx, `UPDATE mdm_enrolment_queue SET state='cancelled',closed_reason='requester-ended' WHERE enrolment_id=$1 AND state='queued'`, f.enrolment); err != nil || tag.RowsAffected() != 1 {
					t.Fatalf("close retry: %v, %v", tag, err)
				}
				if _, err := pool.Exec(ctx, `UPDATE mdm_profile_route_actions SET retry_after=NULL WHERE id=$1`, action); err != nil {
					t.Fatal(err)
				}
				if _, err := pool.Exec(ctx, `UPDATE mdm_profile_assignments SET retry_after=NULL WHERE enrolment_id=$1`, f.enrolment); err != nil {
					t.Fatal(err)
				}
				if err := f.delivery.Reconcile(ctx); err != nil {
					t.Fatal(err)
				}
			}
			if next := f.poll(t, "Idle", "", nil); next == nil || next.RequestType != "InstallProfile" || next.UUID == cmd.UUID {
				t.Fatal("missing replacement after retrier left")
			}
			var count int
			if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit_events WHERE event_type='mdm.profile.delivery-retry-requested' AND actor_user_id=$1`, b.UserID).Scan(&count); err != nil || count != 1 {
				t.Fatalf("retry audit count %d: %v", count, err)
			}
		})
	}
}

func TestStandingProfileChecksScopeAtWithdrawal(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := newStandingProfile(t)
	f.author = layerSession(t, f.h, "operator")
	saved := f.upload(t)
	owner := layerSession(t, f.h, "owner")
	if _, err := f.h.ApplicationPool().Exec(ctx, `UPDATE access_assignments SET limited=true,set_by_user_id=$2,set_at=now() WHERE user_id=$1`, f.author.UserID, owner.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.Remove(ctx, f.author, f.enrolment.String(), saved.ProfileIdentifier, "outside-scope-withdraw"); !errors.Is(err, profiles.ErrForbidden) {
		t.Errorf("withdrawal: %v", err)
	}
	var revision int
	if err := f.h.ApplicationPool().QueryRow(ctx, `SELECT current_revision FROM mdm_layer_assignments WHERE id=$1`, saved.LayerAssignmentID).Scan(&revision); err != nil || revision != 1 {
		t.Fatalf("assignment after refusal: revision %d, %v", revision, err)
	}
}

func TestFileVaultExclusionRecordsOneClaim(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	f := newStandingProfile(t)
	f.author = layerSession(t, f.h, "operator")
	request := profiles.FileVaultEditorSaveRequest{
		EnrolmentID: f.enrolment.String(), ProfileIdentifier: "com.example.exclusion",
		DisplayName: "FileVault", Payload: []byte(`{"mode":"exclude","location":"IT"}`),
	}
	for range 2 {
		saved, err := f.service.SaveFileVaultEditor(ctx, f.author, request, "filevault-exclusion")
		if err != nil || saved.Assignment.LayerRevision != 1 || saved.Document.ProfileID != "" {
			t.Fatalf("exclusion revision %d, profile %q, error %v", saved.Assignment.LayerRevision, saved.Document.ProfileID, err)
		}
	}
	f.checkSave(t, 1, "claim")
	owner := layerSession(t, f.h, "owner")
	if _, err := f.h.ApplicationPool().Exec(ctx, `UPDATE access_assignments SET limited=true,set_by_user_id=$2,set_at=now() WHERE user_id=$1`, f.author.UserID, owner.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.SaveFileVaultEditor(ctx, f.author, request, "filevault-exclusion"); !errors.Is(err, profiles.ErrNotFound) {
		t.Fatalf("editor replay after scope change: %v", err)
	}
}
