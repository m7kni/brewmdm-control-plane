package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auditexport"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/command"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/vettedcommand"
)

// Real cookie authentication, database authority, audit reads and command runner.
// A role change is observed on the next request, not from presentation metadata.
func TestRBACCapabilitySplitsMountedPostgres(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	h := startQ1SchemaHarness(t)
	session, _ := seedOwnerEnrollmentSession(ctx, t, h, "owner")
	token, csrf := bytes.Repeat([]byte{0x51}, 32), bytes.Repeat([]byte{0x52}, 32)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := h.ApplicationPool().Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	td, cd := profileRemovalHTTPDigest("brewmdm.session-token/v1", token), profileRemovalHTTPDigest("brewmdm.session-csrf/v1", csrf)
	exec(`UPDATE sessions SET token_digest=$2,csrf_digest=$3 WHERE id=$1`, session.ID, td[:], cd[:])
	publicKey := make([]byte, 65)
	publicKey[0] = 4
	exec(`INSERT INTO policy_signing_roots(epoch,instance_id,public_key,public_key_fingerprint,wrapping_key_version,nonce,ciphertext,tag,state,created_at) SELECT 1,instance_id,$1,$2,1,$3,$4,$5,'active',clock_timestamp() FROM brewmdm_instance_identity WHERE singleton`, publicKey, operationSearchDigest("root"), make([]byte, 12), make([]byte, 32), make([]byte, 16))
	exec(`INSERT INTO policy_baselines(id,revision,activated_by_owner_user_id,activated_at,signing_epoch,canonical_payload,canonical_payload_digest) VALUES($1,1,$2,clock_timestamp(),1,$3,$4)`, uuid.New(), session.UserID, []byte("policy"), operationSearchDigest("baseline"))
	exec(`UPDATE policy_state SET current_baseline_revision=1,active_signing_epoch=1 WHERE singleton`)
	endpoint := uuid.NewString()
	exec(`INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix) VALUES($1,'RBAC fixture','test','active',$2,clock_timestamp(),'macos','/opt/homebrew')`, endpoint, session.UserID)
	exec(`INSERT INTO device_keys(id,device_id,generation,public_key,status,created_at) VALUES($1,$2,1,$3,'active',clock_timestamp())`, uuid.New(), endpoint, []byte(uuid.NewString()))
	exec(`INSERT INTO policy_effective_bundles(device_id,effective_revision,baseline_revision,signing_epoch,issued_at,canonical_payload_digest,authenticated_envelope_digest,transport,transport_digest) VALUES($1,1,1,1,clock_timestamp(),$2,$3,$4,$5)`, endpoint, operationSearchDigest("effective"), operationSearchDigest("envelope"), []byte("transport"), operationSearchDigest("transport"))
	commands := vettedcommand.NewService(h.ApplicationPool(), command.NewStore(h.ApplicationPool()))
	check, err := commands.Save(ctx, session, vettedcommand.SaveInput{Name: "doctor", Subcommand: command.CommandDoctor, TargetEndpointIDs: []string{endpoint}})
	if err != nil {
		t.Fatal(err)
	}
	group := uuid.NewString()
	exec(`WITH seeded AS (
		INSERT INTO device_groups(id,name,current_revision,created_by_user_id,created_at,updated_at)
		VALUES($1,'Check targets',1,$2,now(),now()) RETURNING id,name)
		INSERT INTO device_group_revisions(group_id,revision,name_snapshot,membership_digest,created_by_user_id,created_at)
		SELECT id,1,name,decode(repeat('ab',32),'hex'),$2,now() FROM seeded`, group, session.UserID)
	schedule := uuid.NewString()
	exec(`INSERT INTO operation_schedules(id,creator_user_id,command_kind,package_kind,package_identity,not_before,not_after,state,created_at) VALUES($1,$2,'homebrew-upgrade','formula','curl',clock_timestamp(),clock_timestamp()+interval '1 hour','pending',clock_timestamp())`, schedule, session.UserID)
	if err := commands.AssociateSchedule(ctx, session, check.ID, schedule); err != nil {
		t.Fatal(err)
	}
	sessions := auth.NewStore(h.ApplicationPool())
	reports, err := NewReportBrowserSessions(sessions, h.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	auditService, err := auditexport.NewService(h.ApplicationPool())
	if err != nil {
		t.Fatal(err)
	}
	router := chi.NewRouter()
	if err := MountAuditExportRoutes(router, &AuditExportRoutesConfig{Sessions: reports, Service: auditService, ExpectedOrigin: ownerOperationTestOrigin}); err != nil {
		t.Fatal(err)
	}
	if err := MountVettedCommandRoutes(router, &VettedCommandRoutesConfig{Sessions: sessions, Service: commands, ExpectedOrigin: ownerOperationTestOrigin, RequestBytes: 4096}); err != nil {
		t.Fatal(err)
	}
	auditEventID := uuid.NewString()
	exec(`INSERT INTO audit_events (id,event_type,actor_user_id,subject_id,occurred_at,data) VALUES ($1,'user.authenticated',$2,$2,clock_timestamp(),'{}'::jsonb)`, auditEventID, session.UserID)
	request := func(method, path, body string, want int) string {
		t.Helper()
		r := ownerOperationRequest(method, path, body, token, csrf).WithContext(ctx)
		w := httptest.NewRecorder()
		router.ServeHTTP(w, r)
		if w.Code != want {
			t.Errorf("%s %s = %d want %d: %s", method, path, w.Code, want, w.Body)
		}
		return w.Body.String()
	}
	for _, role := range []string{"owner", "admin", "operator", "auditor"} {
		t.Run(role, func(t *testing.T) {
			exec(`UPDATE access_assignments SET role=$2 WHERE user_id=$1`, session.UserID, role)
			read, run, manage := http.StatusOK, http.StatusCreated, http.StatusForbidden
			if role == "operator" {
				read = http.StatusUnauthorized
			}
			if role == "operator" || role == "auditor" {
				run = http.StatusForbidden
			}
			administrative := role == "owner" || role == "admin"
			if administrative {
				manage = http.StatusNoContent
			}
			request(http.MethodGet, "/api/v1/audit-events/timeline", "", read)
			body := request(http.MethodGet, "/api/v1/audit-events/timeline?eventId="+auditEventID, "", read)
			if read == http.StatusOK {
				var page auditexport.TimelinePage
				if err := json.Unmarshal([]byte(body), &page); err != nil || len(page.Items) != 1 || page.Items[0].ID != auditEventID {
					t.Errorf("exact Audit event for %s = %s: %v", role, body, err)
				}
			} else if bytes.Contains([]byte(body), []byte(auditEventID)) {
				t.Errorf("unauthorised exact read returned the event identity: %s", body)
			}
			request(http.MethodGet, "/api/v1/audit-events/export-event-types", "", read)
			export := http.StatusUnauthorized
			if administrative {
				export = http.StatusOK
			}
			request(http.MethodGet, "/api/v1/audit-events/exports", "", export)
			if !administrative {
				request(http.MethodPost, "/api/v1/audit-events/export", `{"format":"json","scope":{"eventTypes":[]}}`, http.StatusUnauthorized)
				request(http.MethodGet, "/api/v1/audit-events/exports/"+uuid.NewString(), "", http.StatusUnauthorized)
			}
			request(http.MethodPost, "/api/v1/vetted-commands/"+check.ID+"/runs", `{}`, run)
			request(http.MethodPost, "/api/v1/vetted-commands/"+check.ID+"/schedules/"+schedule, `{}`, manage)
			input, _ := json.Marshal(map[string]any{"name": "saved by " + role, "description": "", "subcommand": "doctor", "target": nil, "targetEndpointIds": []string{endpoint}})
			save := http.StatusForbidden
			if administrative {
				save = http.StatusCreated
			}
			created := request(http.MethodPost, "/api/v1/vetted-commands", string(input), save)
			path := "/api/v1/vetted-commands/" + check.ID + "/groups"
			body = `{"groupIds":["` + group + `"]}`
			if administrative {
				var saved vettedcommand.Check
				if json.Unmarshal([]byte(created), &saved) != nil || saved.ID == "" || saved.Name != "saved by "+role {
					t.Fatalf("invalid saved check: %s", created)
				}
				result := request(http.MethodPut, "/api/v1/vetted-commands/"+saved.ID+"/groups", body, http.StatusOK)
				var targets struct {
					Groups []vettedcommand.GroupTarget `json:"groups"`
				}
				if json.Unmarshal([]byte(result), &targets) != nil || len(targets.Groups) != 1 || targets.Groups[0].GroupID != group || targets.Groups[0].Revision != 1 {
					t.Fatalf("wrong pinned target: %s", result)
				}
			} else {
				request(http.MethodPut, path, body, http.StatusForbidden)
			}
			err := store.WithTx(ctx, h.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
				now, e := store.DatabaseNow(ctx, tx)
				if e != nil {
					return e
				}
				runs, e := commands.MaterializeScheduleInTx(ctx, tx, now, schedule, session.UserID)
				if e == nil && (len(runs) != 1 || runs[0].ActorUserID != session.UserID) {
					t.Errorf("scheduled receipts=%+v", runs)
				}
				// Roll back receipts so every role exercises the same schedule.
				if e == nil {
					return pgx.ErrTxClosed
				}
				return e
			})
			if run == http.StatusCreated {
				if !errors.Is(err, pgx.ErrTxClosed) {
					t.Errorf("background %s=%v", role, err)
				}
			} else if !errors.Is(err, vettedcommand.ErrForbidden) {
				t.Errorf("background %s=%v", role, err)
			}
		})
	}
}
