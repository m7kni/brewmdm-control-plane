package schema_test

import (
	"bytes"
	"errors"
	"slices"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
	appschema "github.com/m7kni/brewmdm-control-plane/internal/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/schema/fingerprinttest"
)

func TestDailyAdvisoryMigration275(t *testing.T) {
	ctx := t.Context()
	current := currentSchemaCached(t)
	index := slices.IndexFunc(current.Steps, func(s appschema.Step) bool { return s.ID == "275" })
	if index < 1 || current.Steps[index-1].ID != "274" {
		t.Fatal("missing daily advisory transition 274 to 275")
	}
	target := current
	if index+1 < len(current.Steps) {
		target = fingerprinttest.SnapshotSource(t, current, index+1)
	}
	h := startEmptyParallel(t)
	var fresh []byte
	for _, path := range []string{"fresh", "upgrade274"} {
		t.Run(path, func(t *testing.T) {
			if path == "upgrade274" {
				h.Reset(t)
				fingerprinttest.Apply(ctx, t, h, fingerprinttest.SnapshotSource(t, current, index))
			} else {
				fingerprinttest.Apply(ctx, t, h, target)
			}
			app := h.ApplicationPool()
			mustExec(ctx, t, app, `INSERT INTO daily_fleet_trends(day,metric,dimension,count,observed_at) VALUES
 ('2026-01-01','vulnerabilities','open',4,'2026-01-01 03:00Z'),
 ('2026-01-02','posture','unknown',0,'2026-01-02 01:00Z'),
 ('2026-01-02','liveness','current',2,'2026-01-02 01:00Z')`)
			if path == "upgrade274" {
				fingerprinttest.Apply(ctx, t, h, target)
				if !bytes.Equal(fresh, fingerprinttest.CatalogFingerprint(ctx, t, h)) {
					t.Fatal("upgraded daily advisory catalogue differs from fresh")
				}
			} else {
				fresh = fingerprinttest.CatalogFingerprint(ctx, t, h)
			}
			var ok bool
			if err := app.QueryRow(ctx, `SELECT count(*)=3 AND bool_and(completeness IS NULL AND reported_count IS NULL)
 AND bool_or(metric='vulnerabilities' AND count=4 AND observed_at='2026-01-01 03:00Z')
 AND bool_or(metric='posture' AND count=0) AND bool_or(metric='liveness' AND count=2)
 AND NOT has_table_privilege(current_user,'daily_fleet_trends','UPDATE') FROM daily_fleet_trends`).Scan(&ok); err != nil || !ok {
				t.Fatalf("legacy rows or permissions changed: %v", err)
			}
			mustExec(ctx, t, app, `INSERT INTO daily_fleet_trends(day,metric,dimension,count,observed_at,completeness,reported_count) VALUES
 ('2026-01-03','vulnerabilities','open',0,'2026-01-03 00:00Z','complete',0),
 ('2026-01-04','vulnerabilities','open',NULL,'2026-01-03 20:30-04','partial',5),
 ('2026-01-05','vulnerabilities','open',NULL,'2026-01-05 01:00Z','partial',0),
 ('2026-01-06','vulnerabilities','open',NULL,'2026-01-06 01:00Z','missing',NULL)`)
			mustExec(ctx, t, app, `INSERT INTO daily_fleet_trends(day,metric,dimension,count,observed_at)
 VALUES ('2026-01-04','vulnerabilities','open',0,'2026-01-04 02:00Z') ON CONFLICT DO NOTHING`)
			if err := app.QueryRow(ctx, `SELECT count(*)=4 AND count(count)=1
 AND bool_or(completeness='complete' AND count=0 AND reported_count=0)
 AND bool_or(completeness='partial' AND reported_count=5 AND observed_at='2026-01-04 00:30Z')
 AND bool_or(completeness='partial' AND reported_count=0)
 AND bool_or(completeness='missing' AND reported_count IS NULL)
 FROM daily_fleet_trends WHERE day >= '2026-01-03'`).Scan(&ok); err != nil || !ok {
				t.Fatalf("daily evidence changed or became a total: %v", err)
			}
			for _, values := range []string{
				"'posture','unknown',1,'complete',1", "'liveness','current',NULL,'partial',2",
				"'liveness','current',NULL,NULL,NULL", "'vulnerabilities','other',NULL,'missing',NULL",
				"'vulnerabilities','open',NULL,NULL,NULL", "'vulnerabilities','open',2,NULL,2",
				"'vulnerabilities','open',NULL,'complete',0", "'vulnerabilities','open',1,'complete',NULL",
				"'vulnerabilities','open',2,'complete',1", "'vulnerabilities','open',-1,'complete',-1",
				"'vulnerabilities','open',0,'partial',0", "'vulnerabilities','open',NULL,'partial',NULL",
				"'vulnerabilities','open',NULL,'partial',-1", "'vulnerabilities','open',0,'missing',NULL",
				"'vulnerabilities','open',NULL,'missing',0", "'vulnerabilities','open',NULL,'other',0",
			} {
				_, err := app.Exec(ctx, `INSERT INTO daily_fleet_trends(day,observed_at,metric,dimension,count,completeness,reported_count)
 VALUES ('2026-01-07','2026-01-07 01:00Z',`+values+`)`)
				var pgErr *pgconn.PgError
				if !errors.As(err, &pgErr) || pgErr.Code != "23514" {
					t.Fatalf("expected check violation for %s, got %v", values, err)
				}
			}
			if _, err := app.Exec(ctx, `INSERT INTO daily_fleet_trends(day,observed_at,metric,dimension,count,completeness,reported_count)
 VALUES ('2026-01-07','2026-01-07 23:30-04','vulnerabilities','open',NULL,'partial',2)`); err == nil {
				t.Fatal("accepted a partial observation on the wrong UTC day")
			}
		})
	}
}
