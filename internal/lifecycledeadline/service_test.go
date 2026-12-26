package lifecycledeadline

import (
	"context"
	"crypto/sha256"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"testing/fstest"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestDeadlineDefinitionsNamePublishedMonthsWithoutInventingDays(t *testing.T) {
	definitions := deadlineDefinitions()
	if len(definitions) != 3 {
		t.Fatalf("deadline definitions = %#v, want three", definitions)
	}
	if definitions[0].ID != "macos-x86_64-tier-3" || definitions[0].DeadlineMonth != "2026-09" {
		t.Fatalf("tier 3 definition = %#v", definitions[0])
	}
	if definitions[1].ID != "macos-x86_64-removal" || definitions[1].DeadlineMonth != "2027-09" {
		t.Fatalf("removal definition = %#v", definitions[1])
	}
	if definitions[2].ID != "unsigned-cask-removal" || definitions[2].DeadlineMonth != "2026-09" {
		t.Fatalf("unsigned cask definition = %#v", definitions[2])
	}
}

func TestArchitectureClassificationKeepsUnknownDistinctFromAffected(t *testing.T) {
	for architecture, want := range map[string]classification{
		"x86_64": affected,
		"arm64":  unaffected,
		"":       unknown,
		"i386":   unknown,
	} {
		if got := classifyArchitecture(architecture); got != want {
			t.Errorf("classifyArchitecture(%q) = %q, want %q", architecture, got, want)
		}
	}
}

func TestLinkIdentitiesRemainStableForDeviceAndPackageViews(t *testing.T) {
	if got := packageIdentity("homebrew/cask", "example"); got != "homebrew/cask/example" {
		t.Fatalf("tapped package identity = %q", got)
	}
	if got := packageIdentity("", "example"); got != "example" {
		t.Fatalf("untapped package identity = %q", got)
	}
}

func TestReportUsesCurrentFactsForIntelExposureAndKeepsUnavailableEvidenceUnknown(t *testing.T) {
	harness := startLifecycleDeadlineSchema(t)
	ctx := context.Background()
	owner := seedLifecycleDeadlineSession(ctx, t, harness)

	seedLifecycleDeadlineDevice(ctx, t, harness, owner.UserID, "A Arm", "arm64", false)
	intelID := seedLifecycleDeadlineDevice(ctx, t, harness, owner.UserID, "B Intel", "x86_64", true)
	unknownID := seedLifecycleDeadlineDevice(ctx, t, harness, owner.UserID, "C Unknown", "", false)

	report, err := NewService(harness.ApplicationPool(), 1).Report(ctx, owner)
	if err != nil {
		t.Fatalf("Report(): %v", err)
	}
	if len(report.Deadlines) != 3 {
		t.Fatalf("deadlines = %#v", report.Deadlines)
	}
	for _, deadline := range report.Deadlines[:2] {
		if deadline.Status != "supported" || len(deadline.AffectedDevices) != 1 || deadline.AffectedDevices[0].ID != intelID || deadline.Truncated {
			t.Fatalf("Intel deadline = %#v", deadline)
		}
		if len(deadline.UnknownDevices) != 1 || deadline.UnknownDevices[0].ID != unknownID {
			t.Fatalf("Intel unknown architecture = %#v", deadline.UnknownDevices)
		}
	}
	casks := report.Deadlines[2]
	if casks.Status != "unknown" || len(casks.AffectedPackages) != 0 || len(casks.UnknownPackages) != 1 || casks.UnknownPackages[0] != (Package{Kind: "cask", Identity: "homebrew/cask/example"}) {
		t.Fatalf("cask signing report = %#v", casks)
	}
	// None of these heads carries a v2 prefix pair, so no device is flagged
	// and every device stays unknown; one row per page is a truncation.
	if report.PrefixDrift.Status != "supported" || len(report.PrefixDrift.AffectedDevices) != 0 || len(report.PrefixDrift.UnknownDevices) != 1 || !report.PrefixDrift.Truncated {
		t.Fatalf("prefix drift = %#v", report.PrefixDrift)
	}
	for _, offset := range []string{"-1 year", "1 minute"} {
		if _, err := harness.MigrationPool().Exec(ctx, `UPDATE device_fact_observations SET collected_at = transaction_timestamp() + $2::interval WHERE device_id = $1`, intelID, offset); err != nil {
			t.Fatal(err)
		}
		report, err := NewService(harness.ApplicationPool(), 10).Report(ctx, owner)
		if err != nil {
			t.Fatal(err)
		}
		for _, deadline := range report.Deadlines[:2] {
			if len(deadline.AffectedDevices) != 0 || len(deadline.UnknownDevices) != 2 || deadline.UnknownDevices[0].ID != intelID || deadline.UnknownDevices[0].Architecture != "" {
				t.Fatalf("Report() with noncurrent Intel facts (%s) = %#v", offset, deadline)
			}
		}
	}
}

// Read through the production query in one transaction so equality is exact,
// rather than depending on scheduler timing between fixture and report calls.
func TestArchitectureReadUsesPolicyCutoffAndRejectsFutureFacts(t *testing.T) {
	harness := startLifecycleDeadlineSchema(t)
	ctx := context.Background()
	owner := seedLifecycleDeadlineSession(ctx, t, harness)
	ids := map[string]string{}
	for _, name := range []string{"stale", "equal", "future", "current"} {
		ids[name] = seedLifecycleDeadlineDevice(ctx, t, harness, owner.UserID, name, "x86_64", false)
	}
	tx, err := harness.MigrationPool().BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `UPDATE endpoint_liveness_runtime_policy SET stale_after = interval '1 hour', revision = revision + 1 WHERE singleton`); err != nil {
		t.Fatal(err)
	}
	for name, offset := range map[string]string{"stale": "-1 hour -1 microsecond", "equal": "-1 hour", "future": "1 microsecond", "current": "-30 minutes"} {
		if _, err := tx.Exec(ctx, `UPDATE device_fact_observations SET collected_at = transaction_timestamp() + $2::interval WHERE device_id = $1`, ids[name], offset); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, `UPDATE device_fact_heads SET collected_at = transaction_timestamp() + $2::interval WHERE device_id = $1`, ids[name], offset); err != nil {
			t.Fatal(err)
		}
	}
	assertRead := func(wantAffected, wantUnknown []string) {
		t.Helper()
		affected, unknown, truncated, err := NewService(harness.ApplicationPool(), 10).architectureDevices(ctx, tx)
		if err != nil {
			t.Fatal(err)
		}
		if truncated {
			t.Fatal("unexpected truncation")
		}
		for _, item := range unknown {
			if item.Architecture != "" {
				t.Fatalf("noncurrent architecture exposed as current: %#v", item)
			}
		}
		for _, check := range []struct {
			items []Device
			names []string
		}{{affected, wantAffected}, {unknown, wantUnknown}} {
			if len(check.items) != len(check.names) {
				t.Fatalf("devices = %#v, want names %v", check.items, check.names)
			}
			for i, name := range check.names {
				if check.items[i].ID != ids[name] {
					t.Fatalf("devices = %#v, want names %v", check.items, check.names)
				}
			}
		}
	}
	assertRead([]string{"current", "equal"}, []string{"future", "stale"})
	if _, err := tx.Exec(ctx, `UPDATE endpoint_liveness_runtime_policy SET stale_after = interval '2 hours', revision = revision + 1 WHERE singleton`); err != nil {
		t.Fatal(err)
	}
	assertRead([]string{"current", "equal", "stale"}, []string{"future"})
	// The upper bound also includes equality. Move the fixture to that boundary.
	if _, err := tx.Exec(ctx, `UPDATE device_fact_observations SET collected_at = transaction_timestamp() WHERE device_id = $1`, ids["future"]); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `UPDATE device_fact_heads SET collected_at = transaction_timestamp() WHERE device_id = $1`, ids["future"]); err != nil {
		t.Fatal(err)
	}
	assertRead([]string{"current", "equal", "future", "stale"}, nil)
}

func startLifecycleDeadlineSchema(t *testing.T) *testdb.Harness {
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
			t.Fatalf("read schema fragment %s: %v", entry.Name(), err)
		}
		files[entry.Name()] = &fstest.MapFile{Data: content}
	}
	source, err := appschema.Build(files)
	if err != nil {
		t.Fatalf("build schema: %v", err)
	}
	return testdb.StartWithSchema(t, source)
}

func seedLifecycleDeadlineSession(ctx context.Context, t *testing.T, harness *testdb.Harness) auth.Session {
	t.Helper()
	userID, sessionID := uuid.NewString(), uuid.NewString()
	tokenDigest := sha256.Sum256([]byte("lifecycle-deadline-token"))
	csrfDigest := sha256.Sum256([]byte("lifecycle-deadline-csrf"))
	if _, err := harness.ApplicationPool().Exec(ctx, `WITH person AS (INSERT INTO users(id,state) VALUES ($1,'active') RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'owner',false FROM person`, userID); err != nil {
		t.Fatalf("seed user: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO sessions (id,user_id,scope,token_digest,csrf_digest,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES ($1,$2,'general',$3,$4,clock_timestamp(),clock_timestamp(),'infinity','infinity')`, sessionID, userID, tokenDigest[:], csrfDigest[:]); err != nil {
		t.Fatalf("seed session: %v", err)
	}
	testdb.SignIn(ctx, t, harness.ApplicationPool(), sessionID)
	return auth.Session{ID: sessionID, UserID: userID, Scope: authz.GeneralSession}
}

func seedLifecycleDeadlineDevice(ctx context.Context, t *testing.T, harness *testdb.Harness, approverID, name, architecture string, cask bool) string {
	t.Helper()
	deviceID, observationID := uuid.NewString(), uuid.NewString()
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO managed_endpoints (id,name,endpoint_update_variant,status,enrollment_approving_owner_user_id,created_at,platform,homebrew_prefix) VALUES ($1,$2,'test','active',$3,clock_timestamp(),'macos','/opt/homebrew')`, deviceID, name, approverID); err != nil {
		t.Fatalf("seed endpoint: %v", err)
	}
	if architecture != "" {
		digest := sha256.Sum256([]byte(deviceID + "-facts"))
		factID := uuid.NewString()
		if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_fact_observations (id,device_id,collected_at,accepted_at,content_digest,facts) VALUES ($1,$2,clock_timestamp(),clock_timestamp(),$3,jsonb_build_object('hardware',jsonb_build_object('architecture',$4::text)))`, factID, deviceID, digest[:], architecture); err != nil {
			t.Fatalf("seed device facts: %v", err)
		}
		if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_fact_heads (device_id,observation_id,collected_at,accepted_at) SELECT $2,$1,collected_at,accepted_at FROM device_fact_observations WHERE id=$1`, factID, deviceID); err != nil {
			t.Fatalf("seed device-fact head: %v", err)
		}
	}
	if !cask {
		return deviceID
	}
	evidenceDigest := sha256.Sum256([]byte(deviceID + "-inventory"))
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO homebrew_inventory_evidence_descriptors (device_id,evidence_digest,codec,raw_byte_length,created_at) VALUES ($1,$2,'gzip',1,clock_timestamp())`, deviceID, evidenceDigest[:]); err != nil {
		t.Fatalf("seed evidence: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO homebrew_inventory_observations (device_id,observation_id,collected_at,accepted_at,last_seen_collected_at,last_seen_accepted_at,agent_version,homebrew_version,content_hash,evidence_digest,became_current,projection_outcome) VALUES ($1,$2,clock_timestamp(),clock_timestamp(),clock_timestamp(),clock_timestamp(),'test','test',$3,$4,true,'baseline')`, deviceID, observationID, "hash-"+deviceID, evidenceDigest[:]); err != nil {
		t.Fatalf("seed inventory observation: %v", err)
	}
	if _, err := harness.ApplicationPool().Exec(ctx, `INSERT INTO device_homebrew_inventory_current_packages (device_id,kind,tap_key,token,observation_id,first_observed_at,facts) VALUES ($1,'cask','homebrew/cask','example',$2,clock_timestamp(),jsonb_build_object('installedVersion','1.0'))`, deviceID, observationID); err != nil {
		t.Fatalf("seed cask: %v", err)
	}
	return deviceID
}
