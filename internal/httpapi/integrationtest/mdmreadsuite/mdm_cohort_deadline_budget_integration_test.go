package mdmreadsuite

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	adminapi "github.com/m7kni/brewmdm-control-plane/api"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/cohort"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/updateenforcement"
)

// Both cases use the real aggregate continuity byte budget. Neither injects an
// error nor changes a limit: independent histories can outgrow a fleet read,
// and small per-target admissions can multiply beyond that budget at publish.
func TestCohortHTTPDeadlineReadBudgetConflictsRollBack(t *testing.T) {
	t.Parallel()
	for _, branch := range []string{"before", "after"} {
		t.Run(branch, func(t *testing.T) {
			f, service, _, declaration, call := cohortHTTPFixture(t)
			limits, err := adminapi.CohortLimitsV1()
			if err != nil {
				t.Fatal(err)
			}
			ids := []uuid.UUID{uuid.MustParse(agentRouteEnrolment), cohortHTTPMacTarget(t, f, 8191)}
			request := cohort.Request{Workloads: []cohort.Proposal{{Workload: cohort.Workload{ID: uuid.NewString(), Kind: cohort.DeclarationWorkload, Roles: []string{"server"}}, SourceID: declaration.String()}}}
			if branch == "before" {
				// Each enrolment's retained history is independently readable and
				// valid, but their union exceeds the unchanged response-byte budget.
				// These are normalized, previously withdrawn numeric-version floors,
				// not oversized policy payloads or corrupt rows.
				rows := [][]any{}
				for _, id := range ids {
					remaining := checkedCohortDeadlineBudgetInt(t, limits.ResponseBytes/uint64(len(ids))+1)
					for i := 0; remaining > 0; i++ {
						bytes := min(remaining, checkedCohortDeadlineBudgetInt(t, limits.RequestBytes/limits.Rules))
						if remaining-bytes > 0 && remaining-bytes < len(id.String())+len("2026-12-01T18:00:00")+len(fmt.Sprint(i+1)) {
							bytes = remaining
						}
						prefix := fmt.Sprint(i+1) + "."
						versionBytes := bytes - len(id.String()) - len("2026-12-01T18:00:00")
						if versionBytes < len(prefix) {
							t.Fatal("floor fixture cannot fit a normalized version")
						}
						version := prefix + strings.Repeat("1", versionBytes-len(prefix))
						if !updateenforcement.ValidVersion(version) || updateenforcement.NormalizedVersion(version) != version {
							t.Fatal("invalid retained version")
						}
						rows = append(rows, []any{id, version, "2026-12-01T18:00:00"})
						remaining -= bytes
					}
				}
				if _, err = f.h.ApplicationPool().CopyFrom(f.ctx, pgx.Identifier{"mdm_update_deadline_floors"}, []string{"enrolment_id", "os_version", "local_deadline"}, pgx.CopyFromRows(rows)); err != nil {
					t.Fatal(err)
				}
				for _, id := range ids {
					state := cohortDeadlineBudgetRead(t, f, []uuid.UUID{id}, false)
					if _, err = updateenforcement.Compare(state, state); err != nil {
						t.Fatalf("individually supported retained state: %v", err)
					}
				}
				cohortDeadlineBudgetRead(t, f, ids, true)
			} else {
				// Body bytes occur once in the preview transcript but once per target
				// in accepted desired state. Ten targets and half the workload bound
				// leave room for the transcript's layer evidence while each target
				// remains below budget and their union exceeds it.
				for len(ids) < 10 {
					ids = append(ids, cohortHTTPMacTarget(t, f, 8191))
				}
				request.Workloads = nil
				var aggregate uint64
				workloadCount := limits.Workloads / 2
				for i := uint64(0); i < workloadCount; i++ {
					version := fmt.Sprint(i+1) + strings.Repeat("1", checkedCohortDeadlineBudgetInt(t, limits.ResponseBytes/(uint64(len(ids))*workloadCount)))
					payload := enforcement(version, "2026-12-01T18:00:00")
					if _, err = updateenforcement.Parse([]byte(payload)); err != nil {
						t.Fatal(err)
					}
					id, revision := uuid.New(), uuid.New()
					for _, statement := range []struct {
						sql  string
						args []any
					}{
						{`INSERT INTO mdm_declarations(id,declaration_class,declaration_type,identifier) VALUES($1,'configuration',$2,$3)`, []any{id, updateenforcement.DeclarationType, "com.example.budget." + id.String()}},
						{`INSERT INTO mdm_declaration_revisions(id,declaration_id,payload) VALUES($1,$2,$3)`, []any{revision, id, []byte(payload)}},
						{`UPDATE mdm_declarations SET current_revision_id=$2 WHERE id=$1`, []any{id, revision}},
					} {
						if _, err = f.h.ApplicationPool().Exec(f.ctx, statement.sql, statement.args...); err != nil {
							t.Fatal(err)
						}
					}
					request.Workloads = append(request.Workloads, cohort.Proposal{Workload: cohort.Workload{ID: uuid.NewString(), Kind: cohort.UpdateWorkload, Roles: []string{"server"}}, SourceID: id.String()})
					aggregate += uint64(len(payload)) * uint64(len(ids))
				}
				if aggregate <= limits.ResponseBytes {
					t.Fatal("fixture did not cross the aggregate policy read budget")
				}
				cohortDeadlineBudgetRead(t, f, ids, false) // before read must succeed.
			}

			response := call(http.MethodPost, "/api/v1/mdm/cohorts/previews", request, true)
			var preview cohort.Preview
			if response.Code != http.StatusOK || json.Unmarshal(response.Body.Bytes(), &preview) != nil || !preview.Publishable || preview.Counts.Included != len(ids)*len(request.Workloads) {
				t.Fatalf("supported read-only preview: %d %s", response.Code, response.Body.String())
			}
			// A real persisted preview must itself fit the existing transcript budget.
			var transcriptBytes uint64
			if err = f.h.ApplicationPool().QueryRow(f.ctx, `SELECT octet_length(decisions::text) FROM mdm_cohort_previews WHERE id=$1`, preview.ID).Scan(&transcriptBytes); err != nil || transcriptBytes > limits.ResponseBytes {
				t.Fatalf("preview transcript bytes=%d: %v", transcriptBytes, err)
			}
			router := chi.NewRouter()
			if err = httpapi.MountMDMCohortRoutes(router, httpapi.MDMCohortRoutesConfig{Sessions: auth.NewStore(f.h.ApplicationPool()), Service: service, ExpectedOrigin: ownerEnrollmentTestOrigin}); err != nil {
				t.Fatal(err)
			}
			before := cohortDeadlineBudgetEffects(t, f)
			key := uuid.NewString()
			for attempt := 0; attempt < 2; attempt++ {
				// Retry the exact pending preview and caller key. A refused publish
				// must not create the preview-keyed durable accepted publication.
				req := ownerLogRequestWithCredentials(http.MethodPost, "/api/v1/mdm/cohorts/previews/"+preview.ID+"/publish", bytes.NewBufferString(`{"overrideReason":""}`), f.token, f.csrf)
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Origin", ownerEnrollmentTestOrigin)
				req.Header.Set("Sec-Fetch-Site", "same-origin")
				req.Header.Set("Sec-Fetch-Mode", "cors")
				req.Header.Set("Idempotency-Key", key)
				response := httptest.NewRecorder()
				router.ServeHTTP(response, req)
				var failure struct {
					Error string `json:"error"`
				}
				if response.Code != http.StatusConflict || json.Unmarshal(response.Body.Bytes(), &failure) != nil || failure.Error != "cohort-preview-stale" || response.Header().Get("Cache-Control") != "no-store" {
					t.Errorf("%s continuity read refusal: status=%d body=%s, want 409 cohort-preview-stale/no-store", branch, response.Code, response.Body.String())
				}
				if after := cohortDeadlineBudgetEffects(t, f); !reflect.DeepEqual(before, after) {
					for table, old := range before {
						if after[table] != old {
							t.Errorf("%s read refusal left committed %s effects", branch, table)
						}
					}
				}
			}
		})
	}
}

func checkedCohortDeadlineBudgetInt(t *testing.T, value uint64) int {
	t.Helper()
	if value <= math.MaxInt {
		return int(value)
	}
	t.Fatalf("fixture byte count does not fit int: %d", value)
	return 0
}

func cohortDeadlineBudgetRead(t *testing.T, f agentRouteFixture, ids []uuid.UUID, refused bool) updateenforcement.State {
	t.Helper()
	tx, err := f.h.ApplicationPool().Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(f.ctx) }()
	state, err := updateenforcement.Read(f.ctx, tx, ids)
	if refused {
		if !errors.Is(err, updateenforcement.ErrContinuityUnreadable) {
			t.Fatalf("aggregate fixture must refuse through real Read: %v", err)
		}
	} else if err != nil {
		t.Fatalf("supported before-state read: %v", err)
	}
	return state
}

func cohortDeadlineBudgetEffects(t *testing.T, f agentRouteFixture) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, table := range []string{"mdm_cohort_previews", "mdm_cohort_publications", "mdm_cohort_publication_decisions", "mdm_cohort_desired_revisions", "mdm_cohort_desired_heads", "mdm_cohort_target_heads", "mdm_cohort_outbox", "mdm_cohort_native_receipts", "mdm_cohort_source_movements", "mdm_update_deadline_floors", "mdm_update_deadline_acknowledgements", "mdm_declaration_assignments", "mdm_declaration_operator_receipts", "mdm_commands", "mdm_enrolment_queue", "audit_events", "outbox_events"} {
		var digest string
		if err := f.h.MigrationPool().QueryRow(f.ctx, `SELECT md5(COALESCE(jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text),'[]'::jsonb)::text) FROM `+pgx.Identifier{table}.Sanitize()+` r`).Scan(&digest); err != nil {
			t.Fatal(err)
		}
		out[table] = digest
	}
	return out
}

// Same issued-profile/correlation/facts chain as the existing HTTP fixture,
// with distinct stable identities; not a substituted targeting decision.
func cohortHTTPMacTarget(t *testing.T, f agentRouteFixture, rightsMask int64) uuid.UUID {
	t.Helper()
	pool := f.h.ApplicationPool()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(f.ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	id, endpoint, observation, issuance := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	channel := "deadline-budget-" + id.String()
	certificate := []byte(channel)
	cert, challenge := sha256.Sum256(certificate), sha256.Sum256([]byte("challenge/"+channel))
	exec(`INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,authentication_generation) VALUES($1,'macos','Mac','macOS','26.0',gen_random_uuid())`, channel)
	exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,enabled,token_update_tally,topic,push_magic,token_hex,supervised) VALUES($1,$2,$2,'device',true,1,'topic','magic','aa',true)`, id, channel)
	exec(`INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,$2)`, id, rightsMask)
	exec(`INSERT INTO mdm_scep_challenges(digest,expires_at) VALUES($1,clock_timestamp()+interval '1 hour')`, challenge[:])
	exec(`INSERT INTO mdm_issued_profile_rights(challenge_sha256,rights_mask) VALUES($1,$2)`, challenge[:], rightsMask)
	exec(`INSERT INTO mdm_scep_identities(certificate_sha256,certificate_der,expires_at,device_channel_id) VALUES($1,$2,clock_timestamp()+interval '1 year',$3)`, cert[:], certificate, channel)
	exec(`INSERT INTO mdm_issued_profile_identities(certificate_sha256,challenge_sha256) VALUES($1,$2)`, cert[:], challenge[:])
	exec(`INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256) VALUES($1,$2)`, channel, cert[:])
	// The legacy receipt supplies role provenance and requires 8191. The two
	// persisted rights rows above are the source of the synthetic mask.
	exec(`INSERT INTO mdm_profile_issuance_receipts(id,idempotency_digest,actor_user_id,request_fingerprint,challenge_sha256,profile_uuid,mdm_uuid,scep_uuid,profile_sha256,access_rights,issued_at,expires_at) SELECT $1,$2,$3,$2,$2,$4,$5,$6,$2,8191,statement_timestamp(),statement_timestamp()+interval '15 minutes'`, issuance, challenge[:], f.session.UserID, uuid.New(), uuid.New(), uuid.New())
	if err := cohort.AnnotateProfileRole(f.ctx, pool, f.session, issuance, "server"); err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,platform,homebrew_prefix,enrollment_approving_owner_user_id,created_at) VALUES($1,$3,'test','active','macos','/opt/homebrew',$2,clock_timestamp())`, endpoint, f.session.UserID, "Budget target "+endpoint.String())
	exec(`INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at) VALUES($1,$2,$3,'verified','verified','{}',$4,clock_timestamp())`, uuid.New(), channel, endpoint, cert[:])
	exec(`INSERT INTO device_fact_observations(id,device_id,collected_at,accepted_at,content_digest,facts) SELECT $1,$2,statement_timestamp()-interval '1 minute',statement_timestamp()-interval '1 minute',$3,'{"operatingSystem":{"version":"26.0"}}'`, observation, endpoint, cert[:])
	exec(`INSERT INTO device_fact_heads(device_id,observation_id,collected_at,accepted_at) SELECT device_id,id,collected_at,accepted_at FROM device_fact_observations WHERE id=$1`, observation)
	return id
}
