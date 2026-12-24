package advisory

import "testing"

func TestPruneReachesBeyondTheLatestRefreshPage(t *testing.T) {
	t.Parallel()
	h := startAdvisoryReadSchema(t)
	ctx := t.Context()
	owner := seedAdvisoryReadSession(ctx, t, h)
	device, obs := seedAdvisoryReadObservation(ctx, t, h, owner.UserID, "old-clean", "1.0")
	pool := h.ApplicationPool()
	// Miss more than two pages, as after a prolonged interruption.
	if _, err := pool.Exec(ctx, `WITH inserted AS (
 INSERT INTO advisory_refreshes(id,provider,provider_state,inventory_as_of,provider_as_of,completed_at)
 SELECT gen_random_uuid(),'osv','available',now()-n*interval '1 day',now()-n*interval '1 day',now()-n*interval '1 day'
 FROM generate_series(1,$1::int) n RETURNING id
 )
 INSERT INTO advisory_package_assessments(refresh_id,device_id,observation_id,kind,tap_key,token,installed_version,assessment_state)
 SELECT id,$2,$3,'formula','','tool','1.0','unmapped' FROM inserted`, advisoryPruneRefreshes*2+3, device, obs); err != nil {
		t.Fatal(err)
	}
	service := &Service{pool: pool}
	for i := 0; i < 4; i++ {
		n, err := service.pruneSupersededAssessments(ctx)
		if err != nil || n > advisoryPruneRefreshes {
			t.Fatalf("pass %d removed %d rows: %v", i, n, err)
		}
	}
	var left, current int
	if err := pool.QueryRow(ctx, `SELECT count(*),count(*) FILTER (WHERE refresh_id=(SELECT id FROM advisory_refreshes ORDER BY completed_at DESC,id DESC LIMIT 1))
 FROM advisory_package_assessments`).Scan(&left, &current); err != nil || left != 1 || current != 1 {
		t.Fatalf("kept %d assessments, %d current: %v", left, current, err)
	}
}
