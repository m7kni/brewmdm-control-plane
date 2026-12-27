package report

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
)

func TestMonthlySchedulePreviewCalendar(t *testing.T) {
	for _, test := range []struct {
		name, day, clock, zone, after string
		want                          []string
	}{
		{"day 31 clamps in a leap year without moving the anchor", "31", "09:00", "UTC", "2024-01-01T00:00:00Z",
			[]string{"2024-01-31T09:00:00Z", "2024-02-29T09:00:00Z", "2024-03-31T09:00:00Z", "2024-04-30T09:00:00Z"}},
		{"day 31 clamps to 28 in a common year", "31", "09:00", "UTC", "2025-01-31T09:00:00Z",
			[]string{"2025-02-28T09:00:00Z", "2025-03-31T09:00:00Z"}},
		{"missing spring time runs at the first valid instant", "30", "01:30", "Europe/London", "2025-03-01T00:00:00Z",
			[]string{"2025-03-30T01:00:00Z", "2025-04-30T00:30:00Z"}},
		{"autumn time runs once at the earlier instant", "26", "01:30", "Europe/London", "2025-10-01T00:00:00Z",
			[]string{"2025-10-26T00:30:00Z", "2025-11-26T01:30:00Z"}},
		{"month boundaries use the schedule zone and not UTC", "1", "00:30", "Pacific/Auckland", "2025-05-31T12:29:59Z",
			[]string{"2025-05-31T12:30:00Z", "2025-06-30T12:30:00Z"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			query := url.Values{"scheduleKind": {"monthly"}, "localMonthDay": {test.day}, "localTime": {test.clock}, "timeZone": {test.zone}}
			request := httptest.NewRequest(http.MethodGet, "/api/v1/report-schedules/next-run?"+query.Encode(), nil)
			timing, ok := scheduleTimingHTTPQuery(request)
			if !ok {
				t.Fatal("preview rejected a monthly schedule with a local day, time and zone")
			}
			after := utcInstant(t, test.after)
			for _, want := range test.want {
				next, err := NextOccurrence(timing, after)
				if err != nil || !next.After(after) || !next.Equal(utcInstant(t, want)) {
					t.Fatalf("next after %s = %s, %v; want %s", after, next, err, want)
				}
				after = next
			}
		})
	}
}

func TestMonthlyScheduleAdvancesAcrossStoreRestart(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool := startReportScheduleSchema(t).ApplicationPool()
	creator, id := uuid.New(), uuid.New()
	created := utcInstant(t, "2024-01-01T00:00:00Z")
	due := utcInstant(t, "2024-01-31T09:00:00Z")
	want := utcInstant(t, "2024-02-29T09:00:00Z")
	// The creator row satisfies the foreign key only. This test does not use
	// sign-in, a recipient, a provider, or the delivery path.
	if _, err := pool.Exec(ctx, `WITH person AS (INSERT INTO users(id,created_at) VALUES ($1,$2) RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,'admin',false FROM person`, creator, created); err != nil {
		t.Fatal(err)
	}
	// Seed an active lease independently of database wall time. The schedule
	// clock is fixed, but lease ownership is checked against database time.
	if _, err := pool.Exec(ctx, `INSERT INTO report_schedules
(id,created_by_user_id,cadence_seconds,window_seconds,next_due_at,created_at,updated_at,lease_generation,lease_until,schedule_kind,local_time,local_month_day,time_zone)
VALUES ($1,$2,2592000,3600,$3,$4,$4,1,'infinity','monthly','09:00',31,'UTC')`, id, creator, due, created); err != nil {
		t.Fatalf("persist monthly schedule: %v", err)
	}

	store := NewPostgreSQLScheduleStore(pool)
	if err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		return store.MarkEnqueued(ctx, tx, id.String(), due, 1)
	}); err != nil {
		t.Fatalf("advance the leased January occurrence: %v", err)
	}

	restarted := NewPostgreSQLScheduleStore(pool)
	if candidate, found, err := restarted.NextDue(ctx, want.Add(-time.Microsecond)); err != nil || found {
		t.Fatalf("restart before the February occurrence: got %s, %t, %v; want no due schedule", candidate.DueAt, found, err)
	}
	candidate, found, err := restarted.NextDue(ctx, want)
	if err != nil || !found || candidate.Schedule.ID != id.String() || !candidate.DueAt.Equal(want) || !candidate.DueAt.After(due) || candidate.LeaseGeneration != 2 {
		t.Fatalf("restart at the February occurrence: got ID %s, due %s, generation %d, found %t, error %v; want ID %s, due %s, generation 2",
			candidate.Schedule.ID, candidate.DueAt, candidate.LeaseGeneration, found, err, id, want)
	}
}

type monthlyScheduleSession struct{ session auth.Session }

func (s monthlyScheduleSession) AuthorizeReportRequest(*http.Request, authz.Capability) (auth.Session, error) {
	return s.session, nil
}

func TestMonthlyScheduleMountedPreviewSaveEditAndList(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	harness := startReportScheduleSchema(t)
	user, session, contact := seedScheduleAuthority(ctx, t, harness)
	limits := scheduleTestLimits()
	service, err := NewScheduleService(harness.ApplicationPool(), limits, fixedEmailAvailability{available: true})
	if err != nil {
		t.Fatal(err)
	}
	const origin = "https://control.example.test"
	const schedules = "/api/v1/report-schedules"
	router := chi.NewRouter()
	if err := MountHTTPRoutes(router, HTTPConfig{
		Sessions:  monthlyScheduleSession{auth.Session{ID: session.String(), UserID: user.String(), Scope: authz.GeneralSession}},
		Generator: contactTestGenerator{}, Limits: limits, Schedules: service, ExpectedOrigin: origin,
		GeneratedAt: func(*http.Request) (time.Time, error) { return time.Now().UTC(), nil },
	}); err != nil {
		t.Fatal(err)
	}
	request := func(method, path, key string, body map[string]any, status int, target any) {
		t.Helper()
		var payload []byte
		if body != nil {
			var err error
			payload, err = json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
		}
		req := httptest.NewRequest(method, path, bytes.NewReader(payload)).WithContext(ctx)
		if key != "" {
			req.Header.Set("Origin", origin)
			req.Header.Set("Sec-Fetch-Site", "same-origin")
			req.Header.Set("Sec-Fetch-Mode", "cors")
			req.Header.Set("Idempotency-Key", key)
			req.Header.Set("Content-Type", "application/json")
		}
		res := httptest.NewRecorder()
		router.ServeHTTP(res, req)
		if res.Code != status {
			t.Fatalf("%s %s = %d, want %d: %s", method, path, res.Code, status, res.Body)
		}
		if target != nil {
			if err := json.Unmarshal(res.Body.Bytes(), target); err != nil {
				t.Fatal(err)
			}
		}
	}
	// Neither save can cross the previewed minute: it is twelve hours away
	// on the same database clock the handlers use.
	var now time.Time
	if err := harness.ApplicationPool().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	clock := now.UTC().Add(12 * time.Hour).Format("15:04")
	query := url.Values{"scheduleKind": {"monthly"}, "localTime": {clock}, "timeZone": {"UTC"}}
	previewPath := func() string { return schedules + "/next-run?" + query.Encode() }
	for _, day := range []string{"0", "32", "01"} {
		query.Set("localMonthDay", day)
		request(http.MethodGet, previewPath(), "", nil, http.StatusBadRequest, nil)
	}
	query.Set("localMonthDay", "31")
	query.Set("localWeekday", "1")
	request(http.MethodGet, previewPath(), "", nil, http.StatusBadRequest, nil)
	query.Del("localWeekday")
	var preview ScheduleNextRun
	request(http.MethodGet, previewPath(), "", nil, http.StatusOK, &preview)

	body := map[string]any{
		"types": []Type{CompliancePosture}, "windowSeconds": limits.DefaultWindowSeconds,
		"recipientEmailIdentityIds": []string{contact.String()}, "scheduleKind": "monthly",
		"localTime": clock, "localMonthDay": 31, "timeZone": "UTC",
	}
	type view struct {
		ID, ScheduleKind, LocalTime, TimeZone string
		LocalMonthDay                         int
		LocalWeekday                          *int
		AttachCSV                             bool
		NextDueAt, UpdatedAt                  time.Time
	}
	assertView := func(got view, day int, attachCSV bool) {
		t.Helper()
		if got.ID == "" || got.ScheduleKind != "monthly" || got.LocalMonthDay != day || got.LocalWeekday != nil || got.LocalTime != clock || got.TimeZone != "UTC" || got.AttachCSV != attachCSV || !got.NextDueAt.Equal(preview.NextDueAt) {
			t.Fatalf("monthly day %d attachCsv=%t: got %#v, preview %s", day, attachCSV, got, preview.NextDueAt)
		}
	}
	var saved, updated view
	request(http.MethodPost, schedules, "fixture-monthly-create", body, http.StatusOK, &saved)
	assertView(saved, 31, false)

	// Updating only the day must reschedule, not preserve the previous due time.
	query.Set("localMonthDay", "1")
	request(http.MethodGet, previewPath(), "", nil, http.StatusOK, &preview)
	if preview.NextDueAt.Equal(saved.NextDueAt) {
		t.Fatal("different monthly days returned the same preview")
	}
	body["localMonthDay"], body["attachCsv"], body["expectedUpdatedAt"] = 1, true, saved.UpdatedAt.UTC().Format(time.RFC3339Nano)
	request(http.MethodPut, schedules+"/"+saved.ID, "fixture-monthly-update", body, http.StatusOK, &updated)
	assertView(updated, 1, true)

	var list struct{ Items []view }
	request(http.MethodGet, schedules, "", nil, http.StatusOK, &list)
	if len(list.Items) != 1 || list.Items[0].ID != saved.ID {
		t.Fatalf("list did not return the saved schedule: %#v", list.Items)
	}
	assertView(list.Items[0], 1, true)
}
