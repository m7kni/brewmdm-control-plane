package schema_test

import (
	"slices"
	"testing"

	"github.com/google/uuid"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// Run unchanged against the first episode writer as well as its replacement.
func TestEpisodeAuthority273(t *testing.T) {
	ctx := t.Context()
	current := currentSchemaCached(t)
	index := slices.IndexFunc(current.Steps, func(s appschema.Step) bool { return s.ID == "273" })
	if index < 0 {
		t.Fatal("missing episode transition")
	}
	target := current
	if index+1 < len(current.Steps) {
		target = fingerprinttest.SnapshotSource(t, current, index+1)
	}
	h := startEmptyParallel(t)
	for _, path := range []string{"fresh", "upgrade272"} {
		t.Run(path, func(t *testing.T) {
			var f episodeMaterial
			if path == "upgrade272" {
				h.Reset(t)
				fingerprinttest.Apply(ctx, t, h, fingerprinttest.SnapshotSource(t, current, index))
				f = seedEpisodeMaterial(t, h)
			}
			fingerprinttest.Apply(ctx, t, h, target)
			if path == "fresh" {
				f = seedEpisodeMaterial(t, h)
			}
			f.rejectFalseEvidence(t, h)
		})
	}
}

const episodeRefreshSQL = `INSERT INTO advisory_refreshes(id,provider,provider_state,inventory_as_of,provider_as_of,completed_at) VALUES($1,'multi','available',now(),now(),now())`
const episodeAssessmentSQL = `INSERT INTO advisory_package_assessments(refresh_id,device_id,observation_id,kind,tap_key,token,installed_version,assessment_state,upstream_ecosystem,upstream_name,mapping_confidence,mapping_provenance,mapping_catalogue_version)
 VALUES($1,$2,$3,'formula','homebrew/core','curl','1',$4,'example','curl','curated','example','1')`
const episodeRetentionSQL = `INSERT INTO advisory_finding_transition_retention(id,retention_days,updated_at) VALUES(true,$1,now()) ON CONFLICT (id) DO UPDATE SET retention_days=excluded.retention_days,updated_at=excluded.updated_at`

func (f episodeMaterial) rejectFalseEvidence(t *testing.T, h *testdb.Harness) {
	t.Helper()
	ctx, app := t.Context(), h.ApplicationPool()
	for _, scenario := range []string{"provider outage", "rewritten historical rows"} {
		t.Run(scenario, func(t *testing.T) {
			id := uuid.New()
			if scenario == "rewritten historical rows" {
				mustExec(ctx, t, app, episodeRefreshSQL, id)
				mustExec(ctx, t, app, episodeAssessmentSQL, id, f.device, f.observation, "zero-findings")
			}
			tx, err := app.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(ctx) }()
			if scenario == "provider outage" {
				if _, err := tx.Exec(ctx, episodeRefreshSQL, id); err != nil {
					t.Fatal(err)
				}
				if _, err := tx.Exec(ctx, episodeAssessmentSQL, id, f.device, f.observation, "provider-unavailable"); err != nil {
					t.Fatal(err)
				}
			} else {
				if _, err := tx.Exec(ctx, `UPDATE advisory_refreshes SET completed_at=now() WHERE id=$1`, id); err != nil {
					t.Fatal(err)
				}
				if _, err := tx.Exec(ctx, `UPDATE advisory_package_assessments SET assessment_state='provider-unavailable' WHERE refresh_id=$1`, id); err != nil {
					t.Fatal(err)
				}
			}
			var recorded bool
			if err := tx.QueryRow(ctx, `SELECT advisory_record_episode_gap($1,$2)`, f.detection, id).Scan(&recorded); err != nil {
				t.Fatal(err)
			}
			if recorded {
				t.Fatalf("%s recorded as an explicitly incomplete answer", scenario)
			}
		})
	}
	// Seed an already recorded gap independently of the writer under test.
	id := uuid.New()
	mustExec(ctx, t, app, episodeRefreshSQL, id)
	mustExec(ctx, t, h.MigrationPool(), `INSERT INTO advisory_episode_gaps(detected_transition_sequence,inconclusive_refresh_id,completed_at) VALUES($1,$2,now())`, f.detection, id)
	mustExec(ctx, t, app, episodeRetentionSQL, 30)
	mustExec(ctx, t, app, `SELECT sweep_advisory_finding_transitions('infinity',1)`)
	var retained bool
	if err := app.QueryRow(ctx, `SELECT EXISTS(SELECT FROM advisory_episode_gaps WHERE detected_transition_sequence=$1 AND inconclusive_refresh_id=$2)`, f.detection, id).Scan(&retained); err != nil {
		t.Fatal(err)
	}
	if !retained {
		t.Fatal("application sweep deleted a fresh episode gap before configured expiry")
	}
}
