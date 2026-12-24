package cohort

import (
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/appinstall"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
	"github.com/micromdm/plist"
)

func TestCohortMixedWorkloadsClassifyRealTargetsAndAuditOverride(t *testing.T) {
	t.Parallel()
	service, h, owner, request, conflictDevice := publicationFixture(t)
	ctx := t.Context()
	pool := h.ApplicationPool()
	add := func(role string, stale bool) uuid.UUID {
		t.Helper()
		enrolment, endpoint := uuid.New(), uuid.New()
		channel := "mixed-" + uuid.NewString()
		generation := uuid.New()
		exec := func(query string, args ...any) {
			t.Helper()
			if _, err := pool.Exec(ctx, query, args...); err != nil {
				t.Fatal(err)
			}
		}
		exec(`INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,authentication_generation)VALUES($1,'macos','Mac','macOS','27.0',$2)`, channel, generation)
		exec(`INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally,supervised)VALUES($1,$2,$2,'device','com.apple.mgmt.synthetic','magic','aa',true,1,true)`, enrolment, channel)
		exec(`INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask)VALUES($1,8191)`, enrolment)
		issuance, cert := seedIssuance(t, h, owner, channel)
		if err := AnnotateProfileRole(ctx, pool, owner, issuance, role); err != nil {
			t.Fatal(err)
		}
		exec(`INSERT INTO mdm_certificate_auth_associations(device_channel_id,certificate_sha256)VALUES($1,$2)`, channel, cert)
		exec(`INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,platform,homebrew_prefix,enrollment_approving_owner_user_id,created_at)VALUES($1,'Mixed cohort Mac '||gen_random_uuid()::text,'test','active','macos','/opt/homebrew',$2,clock_timestamp())`, endpoint, owner.UserID)
		digest := sha256.Sum256([]byte(endpoint.String()))
		exec(`INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at)VALUES($1,$2,$3,'verified','verified','{}',$4,clock_timestamp())`, uuid.New(), channel, endpoint, digest[:])
		observation := uuid.New()
		collected := time.Now().UTC().Add(-time.Minute)
		if stale {
			collected = collected.Add(-secondsBound(service.limits.FactsMaxAgeSeconds))
		}
		exec(`INSERT INTO device_fact_observations(id,device_id,collected_at,accepted_at,content_digest,facts)VALUES($1,$2,$3,$3,$4,'{"operatingSystem":{"version":"27.0"}}')`, observation, endpoint, collected, digest[:])
		exec(`INSERT INTO device_fact_heads(device_id,observation_id,collected_at,accepted_at)VALUES($1,$2,$3,$3)`, endpoint, observation, collected)
		return enrolment
	}
	included := add("server", false)
	_ = add("laptop", false)
	_ = add("server", true)
	identifier := "com.example.cohort.baseline"
	raw, err := plist.Marshal(map[string]any{"PayloadType": "Configuration", "PayloadVersion": 1, "PayloadIdentifier": identifier, "PayloadUUID": uuid.NewString(), "PayloadDisplayName": "Cohort baseline", "PayloadContent": []any{map[string]any{"PayloadType": "com.apple.applicationaccess", "PayloadVersion": 1, "PayloadIdentifier": identifier + ".restrictions", "PayloadUUID": uuid.NewString(), "allowCamera": false}}})
	if err != nil {
		t.Fatal(err)
	}
	profile, err := service.profileValidator.ValidateForLayer(raw)
	if err != nil {
		t.Fatal(err)
	}
	profileID := uuid.New()
	if _, err = pool.Exec(ctx, `INSERT INTO mdm_profiles(id,profile_identifier,profile_uuid,display_name,raw_profile,raw_sha256,payload_types,source)VALUES($1,$2,$3,$4,$5,$6,$7,'raw_upload')`, profileID, profile.ProfileIdentifier, profile.ProfileUUID, profile.DisplayName, profile.Raw, profile.RawSHA256[:], profile.PayloadTypes); err != nil {
		t.Fatal(err)
	}
	author := layercompose.NewAuthoring(pool, service.profileValidator, nil)
	if _, err = author.Create(ctx, owner, layercompose.AssignmentInput{SelectorKind: "device", EnrolmentID: conflictDevice, DisplayName: "Existing opposing claim", AbsentKeys: []string{"opaque/profile/" + identifier}}, "mixed-cohort-opposing-claim"); err != nil {
		t.Fatal(err)
	}
	apps, err := appinstall.NewService(pool, "https://console.example.test")
	if err != nil {
		t.Fatal(err)
	}
	application, err := apps.Create(ctx, owner, appinstall.Input{EnrolmentID: included.String(), Package: appinstall.Package{URL: "https://packages.example.test/cohort.pkg", SHA256: sha256.Sum256([]byte("synthetic package")), Size: 17}, BundleIdentifier: "com.example.cohort.app", ExpectedVersion: "1.0"})
	if err != nil {
		t.Fatal(err)
	}
	update, updateRevision := uuid.New(), uuid.New()
	if _, err = pool.Exec(ctx, `INSERT INTO mdm_declarations(id,declaration_class,declaration_type,identifier)VALUES($1,'configuration','com.apple.configuration.softwareupdate.enforcement.specific','com.example.cohort.update')`, update); err != nil {
		t.Fatal(err)
	}
	if _, err = pool.Exec(ctx, `INSERT INTO mdm_declaration_revisions(id,declaration_id,payload)VALUES($1,$2,'{"TargetOSVersion":"27.1","TargetLocalDateTime":"2026-12-01T18:00:00"}')`, updateRevision, update); err != nil {
		t.Fatal(err)
	}
	if _, err = pool.Exec(ctx, `UPDATE mdm_declarations SET current_revision_id=$2 WHERE id=$1`, update, updateRevision); err != nil {
		t.Fatal(err)
	}
	request.Workloads = append(request.Workloads, Proposal{Workload: Workload{ID: uuid.NewString(), Kind: ProfileWorkload, Roles: []string{"server"}}, SourceID: profileID.String()}, Proposal{Workload: Workload{ID: uuid.NewString(), Kind: AppWorkload, Roles: []string{"server"}}, SourceID: application.ID}, Proposal{Workload: Workload{ID: uuid.NewString(), Kind: UpdateWorkload, Roles: []string{"server"}}, SourceID: update.String()})
	service.WithMaterializer(Materializer{Profiles: author, Declarations: declarative.NewPostgresEngine(pool, false), Applications: apps})
	preview, err := service.Preview(ctx, owner, request)
	if err != nil {
		t.Fatal(err)
	}
	if preview.Total != len(request.Workloads)*4 || preview.Counts.Included == 0 || preview.Counts.Excluded == 0 || preview.Counts.Unknown == 0 || preview.Counts.Conflicting == 0 || preview.Publishable {
		t.Fatalf("four-class mixed preview=%+v", preview)
	}
	if _, err = service.Publish(ctx, owner, preview.ID, ""); !errors.Is(err, ErrBlocked) {
		t.Fatalf("blocked preview publish=%v", err)
	}
	assertNoPublication(ctx, t, pool)
	publication, err := service.Publish(ctx, owner, preview.ID, "Known targets accepted; unresolved targets retain prior desired state.")
	if err != nil {
		t.Fatal(err)
	}
	var revisions int
	var reason string
	if err = pool.QueryRow(ctx, `SELECT count(*) FROM mdm_cohort_desired_revisions WHERE publication_id=$1`, publication.ID).Scan(&revisions); err != nil || revisions != len(request.Workloads) {
		t.Fatalf("atomic workload revisions=%d err=%v", revisions, err)
	}
	if err = pool.QueryRow(ctx, `SELECT override_reason FROM mdm_cohort_publications WHERE id=$1 AND actor_user_id=$2`, publication.ID, owner.UserID).Scan(&reason); err != nil || reason == "" {
		t.Fatalf("audited override reason=%q err=%v", reason, err)
	}
}
