package posture

import "testing"

func TestPostureFleetReadReturnsOnlyPostureHistory(t *testing.T) {
	t.Parallel()
	p := startPosture(t)
	ctx := t.Context()
	if _, err := p.h.ApplicationPool().Exec(ctx, `INSERT INTO daily_fleet_trends (day, metric, dimension, count, observed_at)
SELECT (observed_at AT TIME ZONE 'UTC')::date, metric, dimension, count, observed_at
FROM (VALUES ('posture', 'unknown', 4, now() - interval '1 day'),
             ('liveness', 'stale', 2, now())) AS sample(metric, dimension, count, observed_at)`); err != nil {
		t.Fatal(err)
	}
	view, err := p.service.Fleet(ctx, p.reader)
	if err != nil || *view.Counts != (Counts{}) || view.DailyHistory == nil || len(view.DailyHistory.Items) != 1 {
		t.Fatalf("current counts = %+v, history = %+v, err = %v", view.Counts, view.DailyHistory, err)
	}
	if item := view.DailyHistory.Items[0]; item.Metric != "posture" || item.Dimension != "unknown" || item.Count == nil || *item.Count != 4 || item.Day >= view.DailyHistory.AsOf {
		t.Fatalf("daily posture observation = %+v", item)
	}
}
