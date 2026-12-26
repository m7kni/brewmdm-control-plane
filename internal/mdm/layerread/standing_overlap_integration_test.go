package layerread_test

import (
	"crypto/sha256"
	"io/fs"
	"os"
	"reflect"
	"sync"
	"testing"
	"testing/fstest"

	"github.com/google/uuid"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/groups"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/declarative"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layercompose"
	"github.com/m7kni/brewmdm-control-plane/internal/mdm/layerread"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb/rolefixture"
)

var (
	layerReadSchemaOnce   sync.Once
	layerReadSchemaSource appschema.Source
	layerReadSchemaErr    error
)

func layerReadDB(t *testing.T) *testdb.Harness {
	t.Helper()
	layerReadSchemaOnce.Do(func() {
		root := os.DirFS("../../../db/schema")
		files := fstest.MapFS{}
		names, err := fs.Glob(root, "*.sql")
		if err != nil {
			layerReadSchemaErr = err
			return
		}
		for _, name := range names {
			raw, err := fs.ReadFile(root, name)
			if err != nil {
				layerReadSchemaErr = err
				return
			}
			files[name] = &fstest.MapFile{Data: raw}
		}
		layerReadSchemaSource, layerReadSchemaErr = appschema.Build(files)
	})
	if layerReadSchemaErr != nil {
		t.Fatal(layerReadSchemaErr)
	}
	return testdb.StartWithSchema(t, layerReadSchemaSource)
}

func layerReadOwnerSession(t *testing.T, h *testdb.Harness) auth.Session {
	t.Helper()
	ctx := t.Context()
	user, identity, sid := uuid.New(), uuid.New(), uuid.New()
	digest := sha256.Sum256([]byte(sid.String()))
	csrf := sha256.Sum256([]byte("csrf-" + sid.String()))
	if _, err := rolefixture.Create(ctx, h.ApplicationPool(), rolefixture.RoleSpec{UserID: user, Role: "owner"}); err != nil {
		t.Fatal(err)
	}
	testdb.SeedStartupBoundIdentity(ctx, t, h.ApplicationPool(), identity, user)
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO sessions(id,user_id,scope,oidc_identity_id,token_digest,csrf_digest,fresh_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,$5,clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '1 day')`, sid, user, identity, digest[:], csrf[:]); err != nil {
		t.Fatal(err)
	}
	return auth.Session{ID: sid.String(), UserID: user.String(), Scope: authz.GeneralSession}
}

func seedFleetOverlapMember(t *testing.T, h *testdb.Harness, engine *declarative.PostgresEngine, ownerID, channel string) (uuid.UUID, string) {
	t.Helper()
	ctx := t.Context()
	pool := h.ApplicationPool()
	enrolment, endpoint, generation := uuid.New(), uuid.New(), uuid.New()
	const capabilities = `{"supported-payloads":{"declarations":{"configurations":["com.apple.configuration.passcode.settings"]}}}`
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_devices(device_channel_id,platform,model_family,operating_system,os_version,authentication_generation) VALUES($1,'macos','Mac','macOS','26.0',$2)`, channel, generation); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_enrolments(id,normalised_id,device_channel_id,enrolment_type,topic,push_magic,token_hex,enabled,token_update_tally,supervised,ddm_client_capabilities) VALUES($1,$2,$2,'device','com.apple.mgmt.synthetic','magic','aa',true,1,true,$3::jsonb)`, enrolment, channel, capabilities); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_issued_access_rights(enrolment_id,rights_mask) VALUES($1,8191)`, enrolment); err != nil {
		t.Fatal(err)
	}
	report := uuid.New()
	if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO mdm_declaration_status_reports(id,enrolment_id,report,report_digest,authentication_generation) VALUES($2,$1,jsonb_build_object('StatusItems',jsonb_build_object('management.client-capabilities',$3::jsonb),'Errors','[]'::jsonb),sha256($2::uuid::text::bytea),$4)`, enrolment, report, capabilities, generation); err != nil {
		t.Fatal(err)
	}
	if _, err := h.MigrationPool().Exec(ctx, `INSERT INTO mdm_declaration_status_facts(enrolment_id,status_item,path,value,report_id,observed_at) VALUES($1,'management.client-capabilities','management.client-capabilities',$2::jsonb,$3,clock_timestamp())`, enrolment, capabilities, report); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO managed_endpoints(id,name,endpoint_update_variant,status,created_at,enrollment_approving_owner_user_id,platform,homebrew_prefix) VALUES($1,$3,'test','active',clock_timestamp(),$2,'macos','/opt/homebrew')`, endpoint, ownerID, "Fleet member "+endpoint.String()); err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte("fleet overlap correlation " + endpoint.String()))
	if _, err := pool.Exec(ctx, `INSERT INTO mdm_agent_device_correlations(id,device_channel_id,agent_device_id,status,confidence,evidence,evidence_digest,evaluated_at) VALUES($1,$2,$3,'verified','verified','{}',$4,clock_timestamp())`, uuid.New(), channel, endpoint, digest[:]); err != nil {
		t.Fatal(err)
	}
	if err := engine.Enable(ctx, enrolment, "fleet-overlap-enable"); err != nil {
		t.Fatal(err)
	}
	return enrolment, endpoint.String()
}

func TestGroupOverlapsForStandingDeclarationUsesEvaluatedTargets(t *testing.T) {
	t.Parallel()
	h := layerReadDB(t)
	ctx := t.Context()
	pool := h.ApplicationPool()
	owner := layerReadOwnerSession(t, h)
	engine := declarative.NewPostgresEngine(pool, false).WithStatusSubscriptionsEnabled(true)
	operator := declarative.NewOperatorService(pool, audit.NewPostgresAppender(), false)
	author := layercompose.NewAuthoring(pool, nil, nil)

	direct, _ := seedFleetOverlapMember(t, h, engine, owner.UserID, "native-overlap-direct")
	fleet, _ := seedFleetOverlapMember(t, h, engine, owner.UserID, "native-overlap-fleet")
	const identifier = "com.example.native-fleet-overlap"
	const otherIdentifier = "com.example.native-device-overlap"
	save := func(declarationID, name, payload, key string, targets ...string) {
		t.Helper()
		if _, err := operator.Save(ctx, owner, declarative.OperatorSaveRequest{
			DeclarationID:    declarationID,
			DeclarationClass: "configuration",
			DeclarationType:  "com.apple.configuration.passcode.settings",
			Identifier:       name,
			Payload:          []byte(payload),
			EnrolmentIDs:     targets,
		}, key); err != nil {
			t.Fatal(err)
		}
	}
	// The standing claim is pinned at creation for provenance but delivers the
	// declaration's current revision. That later revision adds the shared key.
	save("", identifier, `{"MaximumGracePeriodInMinutes":5}`, "native-overlap-base", direct.String())
	save("", otherIdentifier, `{"MinimumLength":6}`, "native-overlap-other", fleet.String(), direct.String())
	var declarationID uuid.UUID
	if err := pool.QueryRow(ctx, `SELECT id FROM mdm_declarations WHERE identifier=$1`, identifier).Scan(&declarationID); err != nil {
		t.Fatal(err)
	}
	standing, err := author.CreateStandingDeclaration(ctx, owner, layercompose.StandingDeclarationInput{
		DisplayName: "Fleet passcode baseline", DeclarationID: declarationID,
	}, "native-overlap-standing-create")
	if err != nil {
		t.Fatal(err)
	}
	save(declarationID.String(), identifier, `{"MinimumLength":8}`, "native-overlap-edit", direct.String())
	if _, err := engine.ReconcileStatusSubscriptionsCount(ctx); err != nil {
		t.Fatal(err)
	}

	reader, err := layerread.NewService(pool, 100)
	if err != nil {
		t.Fatal(err)
	}
	view, err := reader.GroupOverlaps(ctx, owner, layerread.GroupOverlapQuery{LayerAssignmentID: standing.AssignmentID.String()})
	if err != nil {
		t.Fatal(err)
	}
	if view.Members != 1 || view.Checked != 1 || view.Comparison != layerread.ComparisonPartial || len(view.Affected) != 1 || view.Affected[0].EnrolmentID != fleet.String() {
		t.Fatalf("standing overlap = %+v, want partial coverage of fleet-owned device %s only", view, fleet)
	}
	sources := map[string]string{}
	for _, overlap := range view.Affected[0].Overlaps {
		for _, source := range overlap.Sources {
			sources[source.Identifier] = source.Key
		}
	}
	if want := (map[string]string{identifier: "MinimumLength", otherIdentifier: "MinimumLength"}); !reflect.DeepEqual(sources, want) {
		t.Fatalf("overlapping sources = %v, want %v", sources, want)
	}
}

func TestGroupOverlapsReportsNativeFleetClaimsForCohortPublish(t *testing.T) {
	t.Parallel()
	h := layerReadDB(t)
	ctx := t.Context()
	pool := h.ApplicationPool()
	owner := layerReadOwnerSession(t, h)
	engine := declarative.NewPostgresEngine(pool, false).WithStatusSubscriptionsEnabled(true)
	appender := audit.NewPostgresAppender()
	operator := declarative.NewOperatorService(pool, appender, false)
	author := layercompose.NewAuthoring(pool, nil, nil)
	groupSvc := groups.NewService(pool, groups.Limits{PageItems: 10, CursorUTF8Bytes: 1024, ResponseBytes: 65536, NameUTF8Bytes: 128, DescriptionUTF8Bytes: 512, MaximumTargets: 10})

	elsewhere, _ := seedFleetOverlapMember(t, h, engine, owner.UserID, "fleet-overlap-elsewhere")
	included, includedEndpoint := seedFleetOverlapMember(t, h, engine, owner.UserID, "fleet-overlap-included")
	excluded, excludedEndpoint := seedFleetOverlapMember(t, h, engine, owner.UserID, "fleet-overlap-excluded")
	outside, _ := seedFleetOverlapMember(t, h, engine, owner.UserID, "fleet-overlap-outside")

	createGroup := func(name string, endpoints ...string) string {
		t.Helper()
		key := sha256.Sum256([]byte("fleet-overlap-group-key-" + name))
		fp := sha256.Sum256([]byte("fleet-overlap-group-fp-" + name))
		created, err := groupSvc.Create(ctx, groups.CreateInput{
			UserID: owner.UserID, SessionID: owner.ID, Name: name,
			EndpointIDs: endpoints, IdempotencyDigest: key[:], RequestFingerprint: fp[:],
		})
		if err != nil {
			t.Fatal(err)
		}
		return created.Group.ID
	}
	cohortGroupID := createGroup("Cohort target group", includedEndpoint, excludedEndpoint)
	excludedGroupID := createGroup("Standing exclusion group", excludedEndpoint)

	const identifier = "com.example.fleet-overlap"
	if _, err := operator.Save(ctx, owner, declarative.OperatorSaveRequest{
		DeclarationClass: "configuration",
		DeclarationType:  "com.apple.configuration.passcode.settings",
		Identifier:       identifier,
		Payload:          []byte(`{"MinimumLength":8}`),
		EnrolmentIDs:     []string{elsewhere.String()},
	}, "fleet-overlap-save-key"); err != nil {
		t.Fatal(err)
	}
	var declarationID uuid.UUID
	if err := pool.QueryRow(ctx, `SELECT id FROM mdm_declarations WHERE identifier=$1`, identifier).Scan(&declarationID); err != nil {
		t.Fatal(err)
	}

	macOS := "macos"
	standing, err := author.CreateStandingDeclaration(ctx, owner, layercompose.StandingDeclarationInput{
		Platform:        &macOS,
		ExcludeGroupIDs: []uuid.UUID{uuid.MustParse(excludedGroupID)},
		DisplayName:     "Fleet passcode baseline",
		DeclarationID:   declarationID,
	}, "fleet-overlap-standing-create")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := engine.ReconcileStatusSubscriptionsCount(ctx); err != nil {
		t.Fatal(err)
	}

	// Verify included and outside hold standing-owned rows, while excluded does not.
	var includedOwner, outsideOwner *uuid.UUID
	if err := pool.QueryRow(ctx, `SELECT standing_assignment_id FROM mdm_declaration_assignments WHERE declaration_id=$1 AND enrolment_id=$2`, declarationID, included).Scan(&includedOwner); err != nil || includedOwner == nil || *includedOwner != standing.AssignmentID {
		t.Fatalf("included standing owner=%v err=%v", includedOwner, err)
	}
	if err := pool.QueryRow(ctx, `SELECT standing_assignment_id FROM mdm_declaration_assignments WHERE declaration_id=$1 AND enrolment_id=$2`, declarationID, outside).Scan(&outsideOwner); err != nil || outsideOwner == nil || *outsideOwner != standing.AssignmentID {
		t.Fatalf("outside standing owner=%v err=%v", outsideOwner, err)
	}
	var excludedCount int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM mdm_declaration_assignments WHERE declaration_id=$1 AND enrolment_id=$2`, declarationID, excluded).Scan(&excludedCount); err != nil || excludedCount != 0 {
		t.Fatalf("excluded assignment count=%d err=%v", excludedCount, err)
	}

	reader, err := layerread.NewService(pool, 100)
	if err != nil {
		t.Fatal(err)
	}
	view, err := reader.GroupOverlaps(ctx, owner, layerread.GroupOverlapQuery{
		Kind:     "declaration",
		SourceID: declarationID.String(),
		Include:  []string{cohortGroupID},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := []layerread.FleetClaim{{
		EnrolmentID:  included,
		Key:          identifier,
		AssignmentID: standing.AssignmentID,
		Revision:     1,
	}}
	if view.Members != 2 || !reflect.DeepEqual(view.FleetClaims, want) {
		t.Fatalf("GroupOverlaps members=%d fleetClaims=%+v, want members=2 fleetClaims=%+v", view.Members, view.FleetClaims, want)
	}

	// Retracting the standing claim removes it from cohort overlap readback
	// immediately, even before the maintenance sweep cleans up the rows.
	if _, err := author.Revise(ctx, owner, standing.AssignmentID, layercompose.RevisionInput{State: "retracted"}, "fleet-overlap-standing-retract"); err != nil {
		t.Fatal(err)
	}
	afterRetract, err := reader.GroupOverlaps(ctx, owner, layerread.GroupOverlapQuery{
		Kind:     "declaration",
		SourceID: declarationID.String(),
		Include:  []string{cohortGroupID},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(afterRetract.FleetClaims) != 0 {
		t.Fatalf("retracted fleet claim remained in overlap readback: %+v", afterRetract.FleetClaims)
	}
}
