package fleetbrewfilesuite

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/apitoken"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/httpapi"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/cohort"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/deviceread"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/profiles"
	"github.com/micromdm/plist"
)

func TestOwnerAgentPublishedProfileConflict(t *testing.T) {
	t.Parallel()
	var authoring *layercompose.Authoring
	var profileService *profiles.Service
	var cohorts *cohort.Service
	kit := newAgentKit(t, func(kit *agentKit, config *httpapi.RouterConfig) {
		validator, err := profiles.NewValidator(1 << 20)
		if err != nil {
			t.Fatal(err)
		}
		authoring = layercompose.NewAuthoring(kit.pool, validator, nil)
		if profileService, err = profiles.NewService(profiles.NewPostgresStore(kit.pool, audit.NewPostgresAppender()), validator); err != nil {
			t.Fatal(err)
		}
		profileService.SetLayerAdapter(authoring)
		if cohorts, err = cohort.NewService(kit.pool); err != nil {
			t.Fatal(err)
		}
		cohorts.WithMaterializer(cohort.Materializer{Profiles: authoring})
		correlation, err := deviceread.NewService(kit.pool, deviceread.ProfileIdentity{Identifier: "com.example.enrolment", UUID: uuid.NewString()}, 100)
		if err != nil {
			t.Fatal(err)
		}
		kit.tokens.EnableReadScopes()
		kit.withGroups(config)
		config.MDMLayer = &httpapi.MDMLayerRoutesConfig{Sessions: kit.sessions, Authoring: authoring, Control: layercompose.NewControlWriter(kit.pool), Correlation: correlation, ExpectedOrigin: agentKitOrigin, UploadBytes: 1 << 20}
		config.MDMProfiles = &httpapi.MDMProfileRoutesConfig{Sessions: kit.sessions, Service: profileService, ExpectedOrigin: agentKitOrigin, UploadBytes: 1 << 20}
		config.MDMCohorts = &httpapi.MDMCohortRoutesConfig{Sessions: kit.sessions, Service: cohorts, ExpectedOrigin: agentKitOrigin}
	})
	enrolment := remainingSeedEnrolment(t, kit, "27.0")
	group := seedPublicationConflictGroup(t, kit, enrolment)
	const identifier = "com.example.publication-conflict"
	raw, err := plist.Marshal(map[string]any{
		"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": identifier, "PayloadUUID": uuid.NewString(), "PayloadDisplayName": "Published privacy profile",
		"PayloadContent": []any{map[string]any{
			"PayloadType": "com.apple.TCC.configuration-profile-policy", "PayloadVersion": 1, "PayloadIdentifier": identifier + ".payload", "PayloadUUID": uuid.NewString(),
			"Services": map[string]any{"AddressBook": []any{map[string]any{
				"Identifier": "com.example.app", "IdentifierType": "bundleID", "CodeRequirement": "identifier com.example.app", "Authorization": "Allow",
			}}},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	source, err := profileService.Import(kit.ctx, kit.owner, raw, uuid.NewString())
	if err != nil {
		t.Fatal(err)
	}
	workload := uuid.NewString()
	preview, err := cohorts.Preview(kit.ctx, kit.owner, cohort.Request{Workloads: []cohort.Proposal{{
		Workload: cohort.Workload{ID: workload, Kind: cohort.ProfileWorkload, IncludeGroups: []string{group}}, SourceID: source.ProfileID,
	}}})
	if err != nil || !preview.Publishable || preview.Counts.Included != 1 {
		t.Fatalf("group profile preview: %+v, %v", preview, err)
	}
	publication, err := cohorts.Publish(kit.ctx, kit.owner, preview.ID, "")
	if err != nil {
		t.Fatal(err)
	}
	var item string
	if err := kit.pool.QueryRow(kit.ctx, `SELECT authority_outbox_id::text FROM mdm_cohort_target_heads WHERE workload_id=$1 AND enrolment_id=$2`, workload, enrolment).Scan(&item); err != nil {
		t.Fatal(err)
	}
	if err := cohorts.MaterialiseOne(kit.ctx, item); err != nil {
		t.Fatal(err)
	}
	var assignment uuid.UUID
	if err := kit.pool.QueryRow(kit.ctx, `SELECT r.assignment_id FROM mdm_cohort_native_receipts r WHERE r.outbox_id=$1 AND r.kind='profile'`, item).Scan(&assignment); err != nil {
		t.Fatalf("materialised profile claim: %v", err)
	}

	// An Owner agent can already read this publication through the route that
	// requires operations.read, without a device-secrets or other add-on scope.
	read := kit.bearer(kit.grant.Secret, http.MethodGet, "/api/v1/mdm/cohorts/publications/"+publication.ID, "", "")
	var readable cohort.Publication
	if read.Code != http.StatusOK || json.Unmarshal(read.Body.Bytes(), &readable) != nil || readable.ID != publication.ID || readable.Materialised != 1 {
		t.Fatalf("Owner agent publication read: %d %s", read.Code, read.Body)
	}
	limited, err := kit.tokens.Mint(kit.ctx, kit.owner, apitoken.MintInput{Name: "Fixture read only", Scopes: []apitoken.Scope{apitoken.FleetRead}, ExpiresAt: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	writes := []struct {
		path, route, body string
		call              func(context.Context, auth.Session) error
		forbidden         error
	}{
		{"/api/v1/mdm/layer-assignments/" + assignment.String() + "/revisions", "POST /api/v1/mdm/layer-assignments/{assignmentId}/revisions", `{"state":"retracted"}`,
			func(ctx context.Context, session auth.Session) error {
				_, err := authoring.Revise(ctx, session, assignment, layercompose.RevisionInput{State: "retracted"}, uuid.NewString())
				return err
			}, layercompose.ErrForbidden},
		{"/api/v1/mdm/profiles/removals", "POST /api/v1/mdm/profiles/removals", `{"enrolmentId":"` + enrolment + `","payloadIdentifier":"` + identifier + `"}`,
			func(ctx context.Context, session auth.Session) error {
				_, err := profileService.Remove(ctx, session, enrolment, identifier, uuid.NewString())
				return err
			}, profiles.ErrForbidden},
	}
	snapshot := func() map[string]string {
		return kit.snapshot("mdm_layer_assignments", "mdm_layer_assignment_revisions", "mdm_layer_triggers", "mdm_profiles", "mdm_profile_assignments",
			"mdm_cohort_publications", "mdm_cohort_desired_revisions", "mdm_cohort_desired_heads", "mdm_cohort_target_heads", "mdm_cohort_outbox", "mdm_cohort_native_receipts",
			"mdm_commands", "mdm_enrolment_queue", "audit_events", "api_agent_resource_effects", "api_agent_domain_events")
	}
	conflictCause := func(path, actor string, response *httptest.ResponseRecorder) string {
		t.Helper()
		var body struct{ Error, Cause string }
		if response.Code != http.StatusConflict || response.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(response.Body.Bytes(), &body) != nil || body.Error != "invalid-state" || !strings.Contains(body.Cause, "group publication") {
			t.Fatalf("%s %s: want a group publication conflict, got %d %s", actor, path, response.Code, response.Body)
		}
		return body.Cause
	}
	checkConflicts := func(known bool) {
		t.Helper()
		before := snapshot()
		for _, write := range writes {
			browser := conflictCause(write.path, "browser", kit.console(http.MethodPost, write.path, write.body, uuid.NewString()))
			agent := conflictCause(write.path, "agent", kit.bearer(kit.grant.Secret, http.MethodPost, write.path, write.body, uuid.NewString()))
			kit.lastUse(write.route)
			if known {
				if !strings.Contains(browser, publication.ID) {
					t.Fatalf("%s: browser conflict does not identify its known publication: %q", write.path, browser)
				}
				if agent != browser {
					t.Errorf("%s: admitted agent conflict does not match the browser's known publication: agent %q, browser %q", write.path, agent, browser)
				}
			} else if agent != browser || strings.Contains(agent, publication.ID) || strings.Contains(agent, uuid.Nil.String()) {
				t.Errorf("%s: unknown ownership must keep the same conflict without a publication ID: agent %q, browser %q", write.path, agent, browser)
			}
		}
		kit.unchanged(before)
	}
	checkConflicts(true)

	before := snapshot()
	for _, write := range writes {
		if w := kit.bearer(limited.Secret, http.MethodPost, write.path, write.body, uuid.NewString()); w.Code != http.StatusForbidden || strings.Contains(w.Body.String(), publication.ID) {
			t.Errorf("read-scoped token %s: want 403 without publication ID, got %d %s", write.path, w.Code, w.Body)
		}
		// Retain a live primary grant but do not bind that use to the service
		// call's context. The additional disclosure needs the exact admission.
		_, session := kit.admit(write.route, authz.OperationsCreate)
		var conflict *profiles.PublishedClaimConflict
		if err := write.call(kit.ctx, session); !errors.As(err, &conflict) || conflict.PublicationID != uuid.Nil {
			t.Errorf("%s without matching admission: want a conflict without publication ID, got %v", write.path, err)
		}
	}
	kit.unchanged(before)

	// Keep the existing claim but simulate the absence of a current receipt
	// link. Neither route may guess which publication owns the claim.
	if tag, err := kit.pool.Exec(kit.ctx, `UPDATE mdm_cohort_target_heads SET native_receipt_id=NULL WHERE workload_id=$1 AND enrolment_id=$2 AND native_receipt_id IS NOT NULL`, workload, enrolment); err != nil || tag.RowsAffected() != 1 {
		t.Fatalf("unlink fixture receipt: %v, %v", tag, err)
	}
	checkConflicts(false)

	// An otherwise valid use admitted before revocation still has to pass the
	// primary write check inside the service transaction.
	lateChecks := make([]func(), 0, len(writes))
	for _, write := range writes {
		ctx, session := kit.admit(write.route, authz.OperationsCreate)
		lateChecks = append(lateChecks, func() {
			var conflict *profiles.PublishedClaimConflict
			if err := write.call(ctx, session); !errors.Is(err, write.forbidden) || errors.As(err, &conflict) {
				t.Errorf("%s after revocation of the admitted use: want forbidden, got %v", write.path, err)
			}
			if w := kit.bearer(kit.grant.Secret, http.MethodPost, write.path, write.body, uuid.NewString()); w.Code != http.StatusUnauthorized || strings.Contains(w.Body.String(), publication.ID) {
				t.Errorf("revoked token %s: want 401 without publication ID, got %d %s", write.path, w.Code, w.Body)
			}
		})
	}
	kit.revoke()
	before = snapshot()
	for _, check := range lateChecks {
		check()
	}
	kit.unchanged(before)
}

// Qualify one actual group member for cohort publication with current issued
// profile lineage and fresh device facts, without enrolling a real device.
func seedPublicationConflictGroup(t *testing.T, kit *agentKit, enrolment string) string {
	t.Helper()
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := kit.h.MigrationPool().Exec(kit.ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	var channel string
	if err := kit.pool.QueryRow(kit.ctx, `SELECT device_channel_id FROM mdm_enrolments WHERE id=$1`, enrolment).Scan(&channel); err != nil {
		t.Fatal(err)
	}
	issuance, observation := uuid.New(), uuid.New()
	challenge := sha256.Sum256([]byte(issuance.String()))
	certificate := sha256.Sum256([]byte("certificate-" + issuance.String()))
	exec(`INSERT INTO mdm_scep_challenges(digest,expires_at) VALUES($1,clock_timestamp()+interval '1 hour')`, challenge[:])
	exec(`INSERT INTO mdm_issued_profile_rights(challenge_sha256,rights_mask) VALUES($1,8191)`, challenge[:])
	exec(`INSERT INTO mdm_scep_identities(certificate_sha256,certificate_der,expires_at,device_channel_id) VALUES($1,$1,clock_timestamp()+interval '1 year',$2)`, certificate[:], channel)
	exec(`INSERT INTO mdm_issued_profile_identities(certificate_sha256,challenge_sha256) VALUES($1,$2)`, certificate[:], challenge[:])
	exec(`INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256) VALUES($1,$2)`, channel, certificate[:])
	exec(`INSERT INTO mdm_profile_issuance_receipts(id,idempotency_digest,actor_user_id,request_fingerprint,challenge_sha256,profile_uuid,mdm_uuid,scep_uuid,profile_sha256,access_rights,issued_at,expires_at)
VALUES($1,$2,$3,$2,$2,$4,$5,$6,$2,8191,statement_timestamp(),statement_timestamp()+interval '15 minutes')`, issuance, challenge[:], kit.owner.UserID, uuid.New(), uuid.New(), uuid.New())
	if err := cohort.AnnotateProfileRole(kit.ctx, kit.pool, kit.owner, issuance, "server"); err != nil {
		t.Fatal(err)
	}
	endpoint := kit.device()
	digest := sha256.Sum256([]byte(observation.String()))
	exec(`INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at) VALUES($1,$2,$3,'verified','verified','{}',$4,clock_timestamp())`, uuid.New(), channel, endpoint, digest[:])
	exec(`INSERT INTO device_fact_observations(id,device_id,collected_at,accepted_at,content_digest,facts) VALUES($1,$2,statement_timestamp(),statement_timestamp(),$3,'{"operatingSystem":{"version":"27.0"}}')`, observation, endpoint, digest[:])
	exec(`INSERT INTO device_fact_heads(device_id,observation_id,collected_at,accepted_at) SELECT device_id,id,collected_at,accepted_at FROM device_fact_observations WHERE id=$1`, observation)
	w := kit.console(http.MethodPost, "/api/v1/device-groups", `{"name":"Published profile group","endpointIds":["`+endpoint+`"]}`, uuid.NewString())
	if w.Code != http.StatusCreated {
		t.Fatalf("create publication group: %d %s", w.Code, w.Body)
	}
	var group groups.CurrentDetail
	kit.decode(w, &group)
	return group.Result.Group.ID
}
