package auditstream

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	dbschema "github.com/m7kni/brewmdm-control-plane/db/schema"
	"github.com/m7kni/brewmdm-control-plane/internal/audit"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/endpointsecret"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

// maskingCipher stores a value as base64 behind a marker, so a test can tell
// the sealed form from the plaintext.
type maskingCipher struct{}

func (maskingCipher) Seal(_ context.Context, revision string, plaintext []byte) (endpointsecret.SealedValue, error) {
	return endpointsecret.SealedValue{DEKGeneration: 1, AADVersion: 1, Nonce: []byte("nonce"), Tag: []byte("tag"),
		Ciphertext: []byte("sealed:" + revision + ":" + base64.StdEncoding.EncodeToString(plaintext))}, nil
}

func (maskingCipher) Open(_ context.Context, revision string, sealed endpointsecret.SealedValue) ([]byte, error) {
	prefix := "sealed:" + revision + ":"
	if !strings.HasPrefix(string(sealed.Ciphertext), prefix) {
		return nil, errors.New("wrong revision")
	}
	return base64.StdEncoding.DecodeString(strings.TrimPrefix(string(sealed.Ciphertext), prefix))
}

type sentBatch struct {
	target  Target
	secret  string
	records []Record
}

type recordingSender struct {
	mutex    sync.Mutex
	attempts []int
	// poison makes any batch holding one of these event ids fail with its code.
	poison   map[string]FailureCode
	batches  []sentBatch
	failures []error
}

func (sender *recordingSender) Send(_ context.Context, target Target, secret []byte, records []Record) error {
	sender.mutex.Lock()
	defer sender.mutex.Unlock()
	sender.attempts = append(sender.attempts, len(records))
	for _, record := range records {
		if code, ok := sender.poison[record.ID]; ok {
			return failure(code)
		}
	}
	if len(sender.failures) > 0 {
		failure := sender.failures[0]
		sender.failures = sender.failures[1:]
		if failure != nil {
			return failure
		}
	}
	sender.batches = append(sender.batches, sentBatch{target: target, secret: string(secret), records: append([]Record(nil), records...)})
	return nil
}

func (sender *recordingSender) ids() []string {
	sender.mutex.Lock()
	defer sender.mutex.Unlock()
	var ids []string
	for _, batch := range sender.batches {
		for _, record := range batch.records {
			if record.ID != "" {
				ids = append(ids, record.ID)
			}
		}
	}
	return ids
}

type fixture struct {
	service *Service
	sender  *recordingSender
	harness *testdb.Harness
	actor   uuid.UUID
	owner   auth.Session
	clock   *time.Time
}

func newFixture(t *testing.T, mutate func(*Settings)) fixture {
	t.Helper()
	source, err := dbschema.Source()
	if err != nil {
		t.Fatal(err)
	}
	harness := testdb.StartWithSchema(t, source)
	owner := seedSession(t, harness, "owner", true)
	actor := uuid.MustParse(owner.UserID)
	start := time.Date(2026, 11, 29, 3, 0, 0, 0, time.UTC)
	settings := DefaultSettings()
	if mutate != nil {
		mutate(&settings)
	}
	sender := &recordingSender{}
	clock := start
	service, err := NewService(Dependencies{Pool: harness.ApplicationPool(), Cipher: maskingCipher{}, Audit: audit.NewPostgresAppender(), Sender: sender, Settings: settings})
	if err != nil {
		t.Fatal(err)
	}
	service.now = func(context.Context, pgx.Tx) (time.Time, error) { return clock, nil }
	service.jitter = func() float64 { return 1 }
	return fixture{service: service, sender: sender, harness: harness, actor: actor, owner: owner, clock: &clock}
}

func (f fixture) advance(by time.Duration) { *f.clock = f.clock.Add(by) }

// events appends count audit events one second apart from from, oldest first,
// each in its own committed transaction, and returns their ids.
func (f fixture) events(t *testing.T, from time.Time, count int) []string {
	t.Helper()
	var ids []string
	for index := range count {
		var id string
		err := f.harness.ApplicationPool().QueryRow(context.Background(),
			"INSERT INTO audit_events (event_type,actor_user_id,subject_id,occurred_at,data) VALUES ('user.authenticated',$1,$1,$2,'{}'::jsonb) RETURNING id::text",
			f.actor, from.Add(time.Duration(index)*time.Second)).Scan(&id)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	return ids
}

func (f fixture) configure(t *testing.T) View {
	t.Helper()
	view, err := f.service.Configure(context.Background(), f.owner, Input{Kind: KindHTTPS, Endpoint: "https://logs.example.test/ingest", Secret: "SYNTHETIC-SIGNING-SECRET"})
	if err != nil {
		t.Fatal(err)
	}
	// The configuration is itself an audit event the stream delivers (see
	// TestTheStreamsOwnConfigurationEventIsDelivered). Most tests count only the
	// events they create, so they start with an empty queue.
	if _, err := f.harness.AdminPool().Exec(context.Background(), "DELETE FROM audit_stream_queue"); err != nil {
		t.Fatal(err)
	}
	return view
}

// seedSession creates a user and a signed-in general session. fresh sets
// whether the session was proved recently.
func seedSession(t *testing.T, harness *testdb.Harness, role string, fresh bool) auth.Session {
	t.Helper()
	ctx := context.Background()
	userID, sessionID := uuid.New(), uuid.New()
	pool := harness.ApplicationPool()
	if _, err := pool.Exec(ctx, `WITH person AS (INSERT INTO users(id,state,created_at) VALUES ($1,'active',clock_timestamp()) RETURNING id)
		INSERT INTO access_assignments(user_id,role,limited) SELECT id,$2,false FROM person`, userID, role); err != nil {
		t.Fatal(err)
	}
	freshAt := "clock_timestamp()"
	if !fresh {
		freshAt = "clock_timestamp() - interval '2 hours'"
	}
	token, csrf := sha256.Sum256([]byte("stream-token-"+sessionID.String())), sha256.Sum256([]byte("stream-csrf-"+sessionID.String()))
	if _, err := pool.Exec(ctx, `INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,fresh_at,created_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,'general',$3,$4,`+freshAt+`,clock_timestamp(),clock_timestamp(),clock_timestamp()+interval '1 hour',clock_timestamp()+interval '3 hours')`, sessionID, userID, token[:], csrf[:]); err != nil {
		t.Fatal(err)
	}
	testdb.SignIn(ctx, t, pool, sessionID)
	return auth.Session{ID: sessionID.String(), UserID: userID.String(), Scope: authz.GeneralSession}
}

// deliveredWithoutStreamFacts is what the sender received, minus the stream's
// own audit.stream.* facts.
func (f fixture) deliveredWithoutStreamFacts(t *testing.T) []string {
	t.Helper()
	rows, err := f.harness.AdminPool().Query(context.Background(), "SELECT id::text FROM audit_events WHERE event_type LIKE 'audit.stream.%'")
	if err != nil {
		t.Fatal(err)
	}
	own := map[string]bool{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			t.Fatal(err)
		}
		own[id] = true
	}
	rows.Close()
	var out []string
	for _, id := range f.sender.ids() {
		if !own[id] {
			out = append(out, id)
		}
	}
	return out
}

func equalIDs(left, right []string) bool { return slices.Equal(left, right) }

func (f fixture) queued(t *testing.T) int {
	t.Helper()
	var count int
	if err := f.harness.AdminPool().QueryRow(context.Background(), "SELECT count(*) FROM audit_stream_queue").Scan(&count); err != nil {
		t.Fatal(err)
	}
	return count
}

func TestOnlyEventsCommittedAfterConfigurationAreQueued(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	before := f.events(t, f.clock.Add(-time.Hour), 2)
	f.configure(t)
	after := f.events(t, f.clock.Add(time.Second), 2)
	if f.queued(t) != 2 {
		t.Fatalf("queued %d, want only the two events after configuration", f.queued(t))
	}
	f.advance(10 * time.Second)
	if _, err := f.service.DeliverOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := f.sender.ids(); !equalIDs(got, after) {
		t.Fatalf("delivered %v, want %v and nothing from before configuration (%v)", got, after, before)
	}
}

func TestDeliversEveryEventInOrderAndRemovesDeliveredRows(t *testing.T) {
	t.Parallel()
	f := newFixture(t, func(settings *Settings) { settings.BatchEvents = 2 })
	f.configure(t)
	ids := f.events(t, f.clock.Add(time.Second), 5)
	f.advance(10 * time.Second)
	for range 3 {
		outcome, err := f.service.DeliverOnce(context.Background())
		if err != nil || outcome.Failure != nil {
			t.Fatalf("%+v %v", outcome, err)
		}
	}
	if got := f.sender.ids(); !equalIDs(got, ids) {
		t.Fatalf("delivered %v, want the five events in order %v", got, ids)
	}
	if f.queued(t) != 0 {
		t.Fatalf("%d rows left after delivery", f.queued(t))
	}
	f.advance(time.Minute)
	if outcome, _ := f.service.DeliverOnce(context.Background()); !outcome.Idle {
		t.Fatalf("a caught-up stream must be idle, got %+v", outcome)
	}
	view, err := f.service.Get(context.Background())
	if err != nil || view.LastDeliveredEvent == nil || *view.LastDeliveredEvent != ids[4] || view.PendingEvents != 0 || view.LagSeconds != 0 || view.LastFailureCode != nil {
		t.Fatalf("view after catching up: %+v %v", view, err)
	}
}

// An event appended in a transaction that commits after a later event was
// delivered must still be delivered: the queue row is visible exactly when the
// event is, so no wall-clock cursor can pass over it.
func TestAnEventThatCommitsLateIsStillDelivered(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	f.configure(t)
	ctx := context.Background()
	slow, err := f.harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = slow.Rollback(ctx) }()
	var slowID string
	// The slow transaction captured the earliest occurred_at, then did long work.
	if err := slow.QueryRow(ctx, "INSERT INTO audit_events (event_type,actor_user_id,subject_id,occurred_at,data) VALUES ('user.authenticated',$1,$1,$2,'{}'::jsonb) RETURNING id::text", f.actor, f.clock.Add(time.Second)).Scan(&slowID); err != nil {
		t.Fatal(err)
	}
	later := f.events(t, f.clock.Add(5*time.Second), 1)
	f.advance(time.Minute)
	if _, err := f.service.DeliverOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if got := f.sender.ids(); !equalIDs(got, later) {
		t.Fatalf("delivered %v, want only the committed later event %v", got, later)
	}
	if err := slow.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	f.advance(time.Minute)
	if _, err := f.service.DeliverOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if got := f.sender.ids(); !equalIDs(got, []string{later[0], slowID}) {
		t.Fatalf("delivered %v, want the late event %s delivered after it committed", got, slowID)
	}
	// A rolled back event is never queued.
	rolled, err := f.harness.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := rolled.Exec(ctx, "INSERT INTO audit_events (event_type,actor_user_id,subject_id,occurred_at,data) VALUES ('user.authenticated',$1,$1,$2,'{}'::jsonb)", f.actor, f.clock); err != nil {
		t.Fatal(err)
	}
	if err := rolled.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if f.queued(t) != 0 {
		t.Fatalf("a rolled back event left %d queue rows", f.queued(t))
	}
}

func TestFailureKeepsTheQueueAndRetriesWithBackoffThenRedelivers(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	f.configure(t)
	ids := f.events(t, f.clock.Add(time.Second), 3)
	f.advance(10 * time.Second)
	f.sender.failures = []error{failure(FailureUnreachable), failure(FailureRejected), nil}

	outcome, err := f.service.DeliverOnce(context.Background())
	if err != nil || outcome.Failure == nil || *outcome.Failure != FailureUnreachable {
		t.Fatalf("first attempt: %+v %v", outcome, err)
	}
	view, _ := f.service.Get(context.Background())
	if view.ConsecutiveFailures != 1 || view.LastFailureCode == nil || *view.LastFailureCode != FailureUnreachable || view.LastDeliveredEvent != nil || view.PendingEvents != 3 {
		t.Fatalf("after one failure: %+v", view)
	}
	if want := f.clock.Add(DefaultSettings().RetryBase); !view.NextAttemptAt.Equal(want) {
		t.Fatalf("next attempt %v, want one RetryBase out (%v)", view.NextAttemptAt, want)
	}
	if outcome, _ := f.service.DeliverOnce(context.Background()); !outcome.Idle {
		t.Fatalf("a stream waiting out its backoff must be idle, got %+v", outcome)
	}
	f.advance(DefaultSettings().RetryBase)
	outcome, _ = f.service.DeliverOnce(context.Background())
	if outcome.Failure == nil || *outcome.Failure != FailureRejected {
		t.Fatalf("second attempt: %+v", outcome)
	}
	view, _ = f.service.Get(context.Background())
	if want := f.clock.Add(2 * DefaultSettings().RetryBase); view.ConsecutiveFailures != 2 || !view.NextAttemptAt.Equal(want) {
		t.Fatalf("backoff did not double: %+v want %v", view, want)
	}
	f.advance(2 * DefaultSettings().RetryBase)
	outcome, _ = f.service.DeliverOnce(context.Background())
	if outcome.Failure != nil || outcome.Delivered != 3 {
		t.Fatalf("third attempt: %+v", outcome)
	}
	if got := f.sender.ids(); !equalIDs(got, ids) {
		t.Fatalf("redelivered %v, want the same batch %v", got, ids)
	}
	view, _ = f.service.Get(context.Background())
	if view.ConsecutiveFailures != 0 || view.LastFailureCode != nil || view.LastDeliveredEvent == nil || *view.LastDeliveredEvent != ids[2] || f.queued(t) != 0 {
		t.Fatalf("after recovery: %+v", view)
	}
}

func TestBackoffIsCapped(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	settings := DefaultSettings()
	if got := f.service.backoff(40); got != settings.RetryMax {
		t.Fatalf("backoff %v, want the cap %v", got, settings.RetryMax)
	}
	if got := f.service.backoff(1); got != settings.RetryBase {
		t.Fatalf("first backoff %v", got)
	}
}

func TestPauseHoldsTheStreamAndResumeDeliversWhatQueuedMeanwhile(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	f.configure(t)
	first := f.events(t, f.clock.Add(time.Second), 2)
	f.advance(10 * time.Second)
	if outcome, _ := f.service.DeliverOnce(context.Background()); outcome.Delivered != 2 {
		t.Fatalf("first delivery %+v", outcome)
	}
	view, err := f.service.SetState(context.Background(), f.actor.String(), StatePaused)
	if err != nil || view.State != StatePaused {
		t.Fatalf("pause: %+v %v", view, err)
	}
	second := f.events(t, f.clock.Add(time.Second), 2)
	f.advance(30 * time.Second)
	if outcome, _ := f.service.DeliverOnce(context.Background()); !outcome.Idle {
		t.Fatalf("a paused stream must not deliver: %+v", outcome)
	}
	if got := f.deliveredWithoutStreamFacts(t); !equalIDs(got, first) {
		t.Fatalf("paused stream sent %v", got)
	}
	view, _ = f.service.Get(context.Background())
	// The two events; the pause fact itself went out as the final notice.
	if view.PendingEvents != 2 || view.LagSeconds <= 0 {
		t.Fatalf("a paused stream reports its lag: %+v", view)
	}
	if _, err := f.service.SetState(context.Background(), f.actor.String(), StateActive); err != nil {
		t.Fatal(err)
	}
	// The two events and the resume fact.
	if outcome, _ := f.service.DeliverOnce(context.Background()); outcome.Delivered != 3 {
		t.Fatalf("resume: %+v", outcome)
	}
	if got := f.deliveredWithoutStreamFacts(t); !equalIDs(got, append(append([]string{}, first...), second...)) {
		t.Fatalf("resume replayed or skipped: %v", got)
	}
}

func TestEventsRetentionDeletedBeforeDeliveryAreReportedAsAGap(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	f.configure(t)
	ids := f.events(t, f.clock.Add(time.Second), 3)
	// The destination was down; retention removed the first two events.
	if _, err := f.harness.AdminPool().Exec(context.Background(), "DELETE FROM audit_events WHERE id = ANY($1::uuid[])", ids[:2]); err != nil {
		t.Fatal(err)
	}
	f.advance(time.Hour)
	outcome, err := f.service.DeliverOnce(context.Background())
	if err != nil || outcome.Delivered != 1 {
		t.Fatalf("delivery: %+v %v", outcome, err)
	}
	if len(f.sender.batches) != 1 || len(f.sender.batches[0].records) != 2 || f.sender.batches[0].records[0].EventType != "audit-stream.gap" {
		t.Fatalf("the gap marker must lead the batch: %+v", f.sender.batches)
	}
	var marker struct {
		Data struct{ From, To string } `json:"data"`
	}
	if err := json.Unmarshal(f.sender.batches[0].records[0].JSON, &marker); err != nil || marker.Data.From == "" || marker.Data.To == "" {
		t.Fatalf("marker %s: %v", f.sender.batches[0].records[0].JSON, err)
	}
	if got := f.sender.ids(); !equalIDs(got, ids[2:]) {
		t.Fatalf("delivered %v, want the retained event %v", got, ids[2:])
	}
	view, _ := f.service.Get(context.Background())
	if view.Gap == nil || !view.Gap.Reported || !view.Gap.From.Equal(f.clock.Add(-time.Hour+time.Second)) || !view.Gap.To.Equal(f.clock.Add(-time.Hour+2*time.Second)) {
		t.Fatalf("gap in view: %+v", view.Gap)
	}
	// Delivered events that retention deletes later are not a gap.
	if _, err := f.harness.AdminPool().Exec(context.Background(), "DELETE FROM audit_events WHERE id=$1", ids[2]); err != nil {
		t.Fatal(err)
	}
	f.advance(time.Hour)
	if _, err := f.service.DeliverOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if again, _ := f.service.Get(context.Background()); again.Gap == nil || !again.Gap.DetectedAt.Equal(view.Gap.DetectedAt) {
		t.Fatalf("gap changed without a new loss: %+v", again.Gap)
	}
}

func TestAnIdleDestinationIsNotAGap(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	f.configure(t)
	for range 10 {
		f.advance(24 * time.Hour)
		if _, err := f.service.DeliverOnce(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if view, _ := f.service.Get(context.Background()); view.Gap != nil {
		t.Fatalf("an idle but healthy stream reported a gap: %+v", view.Gap)
	}
}

func TestRunDeliversOnItsOwnWithoutAnyOutbox(t *testing.T) {
	t.Parallel()
	f := newFixture(t, func(settings *Settings) { settings.PollInterval = 20 * time.Millisecond })
	f.service.now = store.DatabaseNow
	f.configure(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		f.service.Run(ctx, nil)
	}()
	ids := f.events(t, time.Now().UTC(), 3)
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) && len(f.sender.ids()) < 3 {
		time.Sleep(50 * time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not stop when its context ended")
	}
	if got := f.sender.ids(); !equalIDs(got, ids) {
		t.Fatalf("Run delivered %v, want %v", got, ids)
	}
}

func TestSecretIsSealedAtRestNeverReadBackAndSentToTheSender(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	view := f.configure(t)
	if !view.HasSecret {
		t.Fatal("view must say a secret is set")
	}
	encoded, err := json.Marshal(view)
	if err != nil || bytes.Contains(encoded, []byte("SYNTHETIC-SIGNING-SECRET")) || bytes.Contains(bytes.ToLower(encoded), []byte("secret\":\"")) {
		t.Fatalf("view discloses the secret: %s %v", encoded, err)
	}
	var stored []byte
	if err := f.harness.AdminPool().QueryRow(context.Background(), "SELECT secret_ciphertext FROM audit_stream_destinations").Scan(&stored); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(stored, []byte("SYNTHETIC-SIGNING-SECRET")) {
		t.Fatal("secret is stored in plaintext")
	}
	f.events(t, f.clock.Add(time.Second), 1)
	f.advance(10 * time.Second)
	if _, err := f.service.DeliverOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(f.sender.batches) != 1 || f.sender.batches[0].secret != "SYNTHETIC-SIGNING-SECRET" {
		t.Fatalf("the sender must receive the opened secret: %+v", f.sender.batches)
	}
	// Reconfiguring without a secret keeps it and the queue.
	replaced, err := f.service.Configure(context.Background(), f.owner, Input{Kind: KindHTTPS, Endpoint: "https://logs.example.test/v2"})
	if err != nil || !replaced.HasSecret || replaced.LastDeliveredEvent == nil {
		t.Fatalf("reconfigure: %+v %v", replaced, err)
	}
	// A destination whose secret cannot be opened fails with a closed code.
	if _, err := f.harness.AdminPool().Exec(context.Background(), "UPDATE audit_stream_destinations SET secret_revision_id=gen_random_uuid()"); err != nil {
		t.Fatal(err)
	}
	f.events(t, f.clock.Add(time.Second), 1)
	f.advance(10 * time.Second)
	outcome, _ := f.service.DeliverOnce(context.Background())
	if outcome.Failure == nil || *outcome.Failure != FailureSecretUnavailable {
		t.Fatalf("an unopenable secret must fail closed: %+v", outcome)
	}
}

func TestConfigureValidatesTheDestination(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	cases := []struct {
		name  string
		input Input
	}{
		{"plain http", Input{Kind: KindHTTPS, Endpoint: "http://logs.example.test/", Secret: "s"}},
		{"credentials in the URL", Input{Kind: KindHTTPS, Endpoint: "https://" + strings.Join([]string{"someone", "else"}, ":") + "@logs.example.test/", Secret: "s"}},
		{"query string", Input{Kind: KindHTTPS, Endpoint: "https://logs.example.test/?token=x", Secret: "s"}},
		{"https without a secret", Input{Kind: KindHTTPS, Endpoint: "https://logs.example.test/"}},
		{"control character in the secret", Input{Kind: KindHTTPS, Endpoint: "https://logs.example.test/", Secret: "a\nb"}},
		{"syslog with a secret", Input{Kind: KindSyslogTLS, Endpoint: "logs.example.test:6514", Secret: "s"}},
		{"syslog without a port", Input{Kind: KindSyslogTLS, Endpoint: "logs.example.test"}},
		{"unknown kind", Input{Kind: "udp", Endpoint: "logs.example.test:514"}},
		{"secret below the minimum", Input{Kind: KindHTTPS, Endpoint: "https://logs.example.test/", Secret: "short"}},
	}
	for _, test := range cases {
		if _, err := f.service.Configure(context.Background(), f.owner, test.input); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: want ErrInvalid, got %v", test.name, err)
		}
	}
	if _, err := f.service.Configure(context.Background(), auth.Session{ID: "not-a-uuid", UserID: "not-a-uuid"}, Input{Kind: KindHTTPS, Endpoint: "https://logs.example.test/", Secret: "s"}); !errors.Is(err, ErrInvalid) {
		t.Errorf("bad actor: %v", err)
	}
	if _, err := f.service.Get(context.Background()); !errors.Is(err, ErrNotFound) {
		t.Errorf("nothing configured must be ErrNotFound: %v", err)
	}
	if _, err := f.service.Configure(context.Background(), f.owner, Input{Kind: KindSyslogTLS, Endpoint: "logs.example.test:6514"}); err != nil {
		t.Fatal(err)
	}
	if err := f.service.Delete(context.Background(), f.actor.String()); err != nil {
		t.Fatal(err)
	}
	if f.queued(t) != 0 {
		t.Errorf("removing the destination left %d queued rows", f.queued(t))
	}
	if err := f.service.Delete(context.Background(), f.actor.String()); !errors.Is(err, ErrNotFound) {
		t.Errorf("second delete: %v", err)
	}
	// With no destination nothing is queued.
	f.events(t, f.clock.Add(time.Second), 1)
	if f.queued(t) != 0 {
		t.Errorf("an event with no destination was queued")
	}
}

func TestStreamPayloadsUseTheAuditExportRedaction(t *testing.T) {
	service := &Service{settings: DefaultSettings()}
	id := uuid.New()
	events := []eventRow{{id: id, eventType: "user.authenticated", occurredAt: time.Date(2026, 11, 29, 3, 0, 0, 0, time.UTC),
		data: json.RawMessage(`{"safe":"visible","password":"SYNTHETIC-PASSWORD","nested":{"Challenge":"SYNTHETIC-CHALLENGE","access_token":"SYNTHETIC-TOKEN"}}`)}}
	records, kept, err := service.encode(events, row{})
	if err != nil || kept != 1 || len(records) != 1 {
		t.Fatalf("encode: %d %d %v", len(records), kept, err)
	}
	line := string(records[0].JSON)
	for _, leaked := range []string{"SYNTHETIC-PASSWORD", "SYNTHETIC-CHALLENGE", "SYNTHETIC-TOKEN"} {
		if strings.Contains(line, leaked) {
			t.Fatalf("stream line discloses %s: %s", leaked, line)
		}
	}
	if !strings.Contains(line, `"safe":"visible"`) || !strings.Contains(line, id.String()) {
		t.Fatalf("stream line lost its content: %s", line)
	}
}

func TestBatchByteBoundKeepsOrderAndSendsAnOversizedEventAlone(t *testing.T) {
	service := &Service{settings: Settings{BatchEvents: 10, MaximumBatchBytes: 2048}}
	big := json.RawMessage(`{"note":"` + strings.Repeat("x", 1500) + `"}`)
	now := time.Date(2026, 11, 29, 3, 0, 0, 0, time.UTC)
	events := []eventRow{
		{id: uuid.New(), eventType: "a", occurredAt: now, data: big},
		{id: uuid.New(), eventType: "b", occurredAt: now.Add(time.Second), data: big},
	}
	records, kept, err := service.encode(events, row{})
	if err != nil || kept != 1 || len(records) != 1 {
		t.Fatalf("the second event must wait for the next batch: %d %d %v", len(records), kept, err)
	}
	huge := []eventRow{{id: uuid.New(), eventType: "a", occurredAt: now, data: json.RawMessage(`{"note":"` + strings.Repeat("x", 5000) + `"}`)}}
	if records, kept, _ := service.encode(huge, row{}); kept != 1 || len(records) != 1 {
		t.Fatalf("an oversized event must still be sent alone: %d %d", len(records), kept)
	}
	gap := row{gapFrom: &now, gapTo: &now, gapDetectedAt: &now}
	if records, kept, err := service.encode(huge, gap); err != nil || kept != 0 || len(records) != 1 || records[0].EventType != "audit-stream.gap" {
		t.Fatalf("the marker must take its own batch before an oversized event: %d %d %v", len(records), kept, err)
	}
}

func TestSealingASecretNeedsAFreshAdministrativeSession(t *testing.T) {
	f := newFixture(t, nil)
	input := Input{Kind: KindHTTPS, Endpoint: "https://logs.example.test/ingest", Secret: "SYNTHETIC-SIGNING-SECRET"}
	unsigned := seedSession(t, f.harness, "owner", true)
	if _, err := f.harness.ApplicationPool().Exec(context.Background(), `UPDATE sessions SET oidc_identity_id=NULL WHERE id=$1`, unsigned.ID); err != nil {
		t.Fatal(err)
	}
	for name, session := range map[string]auth.Session{
		"a stale session":                       seedSession(t, f.harness, "owner", false),
		"an Auditor's session":                  seedSession(t, f.harness, "auditor", true),
		"a stale Admin session":                 seedSession(t, f.harness, "admin", false),
		"a session no identity provider proved": unsigned,
		"no session":                            {},
	} {
		if _, err := f.service.Configure(context.Background(), session, input); !errors.Is(err, ErrStepUpRequired) && !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: want a step-up refusal, got %v", name, err)
		}
	}
	var rows, events int
	if err := f.harness.AdminPool().QueryRow(context.Background(), "SELECT (SELECT count(*) FROM audit_stream_destinations),(SELECT count(*) FROM audit_events WHERE event_type LIKE 'audit.stream.%')").Scan(&rows, &events); err != nil || rows != 0 || events != 0 {
		t.Fatalf("a refused change left %d rows and %d audit events (%v)", rows, events, err)
	}
	stale := seedSession(t, f.harness, "owner", false)
	if _, err := f.service.Configure(context.Background(), stale, input); !errors.Is(err, ErrStepUpRequired) {
		t.Fatalf("a stale session must need step-up, got %v", err)
	}
	if _, err := f.service.Configure(t.Context(), seedSession(t, f.harness, "admin", true), input); err != nil {
		t.Fatalf("fresh Admin configuration: %v", err)
	}
	if _, err := f.service.Configure(context.Background(), stale, Input{Kind: KindHTTPS, Endpoint: "https://logs.example.test/other"}); !errors.Is(err, ErrStepUpRequired) {
		t.Fatalf("replace with a stale session: %v", err)
	}
	// Pause, resume and delete are routine: they need no step-up.
	if _, err := f.service.SetState(context.Background(), stale.UserID, StatePaused); err != nil {
		t.Fatalf("pause: %v", err)
	}
}

func TestEveryChangeOfTheDestinationIsAudited(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	ctx := context.Background()
	f.configure(t)
	if _, err := f.service.Configure(ctx, f.owner, Input{Kind: KindHTTPS, Endpoint: "https://logs.example.test/v2/secret-path?x", Secret: "SYNTHETIC-SECOND-SECRET"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a query string must be refused: %v", err)
	}
	f.advance(time.Second)
	if _, err := f.service.Configure(ctx, f.owner, Input{Kind: KindHTTPS, Endpoint: "https://logs2.example.test:8443/v2/path-token", Secret: "SYNTHETIC-SECOND-SECRET"}); err != nil {
		t.Fatal(err)
	}
	f.advance(time.Second)
	if _, err := f.service.SetState(ctx, f.actor.String(), StatePaused); err != nil {
		t.Fatal(err)
	}
	f.advance(time.Second)
	if _, err := f.service.SetState(ctx, f.actor.String(), StateActive); err != nil {
		t.Fatal(err)
	}
	f.advance(time.Second)
	if err := f.service.Delete(ctx, f.actor.String()); err != nil {
		t.Fatal(err)
	}
	rows, err := f.harness.AdminPool().Query(ctx, "SELECT event_type, actor_user_id::text, subject_id IS NULL, data::text FROM audit_events WHERE event_type LIKE 'audit.stream.%' ORDER BY occurred_at, id")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	type event struct{ kind, actor, data string }
	var got []event
	for rows.Next() {
		var kind, actor, data string
		var noSubject bool
		if err := rows.Scan(&kind, &actor, &noSubject, &data); err != nil {
			t.Fatal(err)
		}
		if !noSubject {
			t.Errorf("%s has a subject", kind)
		}
		got = append(got, event{kind, actor, data})
	}
	want := []string{"audit.stream.configured", "audit.stream.configured", "audit.stream.paused", "audit.stream.resumed", "audit.stream.removed"}
	if len(got) != len(want) {
		t.Fatalf("audit events %+v, want %v", got, want)
	}
	for index, name := range want {
		if got[index].kind != name || got[index].actor != f.actor.String() {
			t.Errorf("event %d: %+v, want %s by %s", index, got[index], name, f.actor)
		}
	}
	fact := func(index int) map[string]any {
		var decoded map[string]any
		if err := json.Unmarshal([]byte(got[index].data), &decoded); err != nil {
			t.Fatal(err)
		}
		return decoded
	}
	if first := fact(0); first["created"] != true || first["secretReplaced"] != true || first["host"] != "logs.example.test" || first["kind"] != "https" {
		t.Errorf("first configure data: %s", got[0].data)
	}
	if replaced := fact(1); replaced["created"] != false || replaced["secretReplaced"] != true || replaced["host"] != "logs2.example.test:8443" {
		t.Errorf("replace data: %s", got[1].data)
	}
	for _, index := range []int{2, 3, 4} {
		if acted := fact(index); acted["host"] != "logs2.example.test:8443" || acted["created"] != false || acted["secretReplaced"] != false {
			t.Errorf("event %d data: %s", index, got[index].data)
		}
	}
	for _, event := range got {
		for _, leaked := range []string{"SYNTHETIC", "path-token", "/ingest", "secret-path"} {
			if strings.Contains(event.data, leaked) {
				t.Errorf("%s discloses %q: %s", event.kind, leaked, event.data)
			}
		}
	}
}

func TestTheStreamsOwnConfigurationEventIsDelivered(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	ctx := context.Background()
	if _, err := f.service.Configure(ctx, f.owner, Input{Kind: KindHTTPS, Endpoint: "https://logs.example.test/ingest", Secret: "SYNTHETIC-SIGNING-SECRET"}); err != nil {
		t.Fatal(err)
	}
	f.advance(10 * time.Second)
	if _, err := f.service.DeliverOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if len(f.sender.batches) != 1 || len(f.sender.batches[0].records) != 1 || f.sender.batches[0].records[0].EventType != "audit.stream.configured" {
		t.Fatalf("the destination must learn when it was set: %+v", f.sender.batches)
	}
	if line := string(f.sender.batches[0].records[0].JSON); strings.Contains(line, "SYNTHETIC") || !strings.Contains(line, "logs.example.test") {
		t.Fatalf("the configuration event line: %s", line)
	}
}

func TestPauseAndRemoveSendAFinalNoticeAndNeverFailBecauseOfIt(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	ctx := context.Background()
	f.configure(t)
	f.events(t, f.clock.Add(time.Second), 2)
	f.advance(10 * time.Second)
	if _, err := f.service.SetState(ctx, f.actor.String(), StatePaused); err != nil {
		t.Fatal(err)
	}
	// The two queued events and the pause fact reach the collector before it stops.
	if len(f.sender.batches) != 1 || len(f.sender.batches[0].records) != 3 || f.sender.batches[0].records[2].EventType != "audit.stream.paused" {
		t.Fatalf("the collector must learn the feed stopped: %+v", f.sender.batches)
	}
	if f.queued(t) != 0 {
		t.Fatalf("%d rows left after the final notice", f.queued(t))
	}
	if _, err := f.service.SetState(ctx, f.actor.String(), StateActive); err != nil {
		t.Fatal(err)
	}
	f.advance(10 * time.Second)
	if err := f.service.Delete(ctx, f.actor.String()); err != nil {
		t.Fatal(err)
	}
	last := f.sender.batches[len(f.sender.batches)-1].records
	if last[len(last)-1].EventType != "audit.stream.removed" {
		t.Fatalf("the collector must learn the destination was removed: %+v", last)
	}

	// A destination that is down does not stop a pause or a removal.
	f2 := newFixture(t, nil)
	f2.configure(t)
	f2.sender.failures = []error{failure(FailureUnreachable), failure(FailureUnreachable)}
	f2.advance(time.Second)
	view, err := f2.service.SetState(ctx, f2.actor.String(), StatePaused)
	if err != nil || view.State != StatePaused || f2.queued(t) != 1 {
		t.Fatalf("pause with the destination down: %+v %v (queued %d)", view, err, f2.queued(t))
	}
	if err := f2.service.Delete(ctx, f2.actor.String()); err != nil {
		t.Fatalf("remove with the destination down: %v", err)
	}
	if _, err := f2.service.Get(ctx); !errors.Is(err, ErrNotFound) {
		t.Fatalf("destination still configured: %v", err)
	}
}

func TestOneEventTheDestinationRefusesIsIsolatedThenSkippedWithAReceipt(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	ctx := context.Background()
	f.configure(t)
	ids := f.events(t, f.clock.Add(time.Second), 3)
	f.sender.poison = map[string]FailureCode{ids[0]: FailureRefused}
	f.advance(time.Minute)
	limits := f.service.limits
	total := limits.IsolateAfterRefusals + limits.SkipAfterRefusals
	for attempt := 1; attempt <= total; attempt++ {
		outcome, err := f.service.DeliverOnce(ctx)
		if err != nil || outcome.Failure == nil || *outcome.Failure != FailureRefused {
			t.Fatalf("attempt %d: %+v %v", attempt, outcome, err)
		}
		f.advance(time.Hour)
	}
	// Whole batches first, then the head on its own.
	for index, size := range f.sender.attempts {
		want := 3
		if index >= limits.IsolateAfterRefusals {
			want = 1
		}
		if size != want {
			t.Fatalf("attempt %d sent %d events, want %d (%v)", index+1, size, want, f.sender.attempts)
		}
	}
	// Now the event behind it is sent alone; accepted, so the head is skipped.
	outcome, err := f.service.DeliverOnce(ctx)
	if err != nil || outcome.Delivered != 1 || outcome.Failure != nil {
		t.Fatalf("probe attempt: %+v %v", outcome, err)
	}
	if got := f.sender.ids(); !equalIDs(got, []string{ids[1]}) {
		t.Fatalf("the event behind the refused head must go first: %v", got)
	}
	view, _ := f.service.Get(ctx)
	if view.Gap == nil || view.Gap.Reported || len(view.Gap.SkippedEvents) != 1 || view.Gap.SkippedEvents[0] != ids[0] || f.queued(t) != 1 || view.ConsecutiveFailures != 0 {
		t.Fatalf("after the skip: %+v queued %d", view, f.queued(t))
	}
	// The rest follows, led by the skip receipt.
	f.advance(time.Hour)
	if outcome, err := f.service.DeliverOnce(ctx); err != nil || outcome.Delivered != 1 {
		t.Fatalf("after the skip: %+v %v", outcome, err)
	}
	records := f.sender.batches[len(f.sender.batches)-1].records
	if len(records) != 2 || records[0].EventType != "audit-stream.gap" || !strings.Contains(string(records[0].JSON), ids[0]) || !strings.Contains(string(records[0].JSON), "refused") {
		t.Fatalf("the skip receipt must lead the next batch: %+v", records)
	}
	if got := f.sender.ids(); !equalIDs(got, ids[1:]) {
		t.Fatalf("delivered %v, want %v", got, ids[1:])
	}
}

func TestDeliveryCheckpointFollowsBatches(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	const batchBytes = 1100
	f := newFixture(t, func(settings *Settings) {
		settings.MaximumBatchBytes = batchBytes
		settings.BatchEvents = 2
		settings.PollInterval = time.Second
	})
	const refusals = 2
	f.service.limits.IsolateAfterRefusals = refusals
	f.service.limits.SkipAfterRefusals = refusals
	f.configure(t)
	deliveredAt := *f.clock
	prior := f.events(t, deliveredAt, 1)[0]
	if outcome, err := f.service.DeliverOnce(ctx); err != nil || outcome.Delivered != 1 {
		t.Fatalf("initial delivery: %+v %v", outcome, err)
	}
	f.advance(time.Second)
	ids := f.events(t, *f.clock, 2)
	// Start from saved delivery state. The fixture marker and either event fit
	// on their own, but not together.
	if _, err := f.harness.AdminPool().Exec(ctx, `UPDATE audit_stream_destinations
		SET refused_batches=$1, refused_event_id=$2, refused_event_attempts=$1,
		    gap_from=$3, gap_to=$3, gap_detected_at=$4, gap_reported=false,
		    gap_skipped_event_ids=ARRAY(SELECT gen_random_uuid() FROM generate_series(1,21))
		WHERE singleton`, refusals, ids[0], deliveredAt.Add(-time.Second), *f.clock); err != nil {
		t.Fatal(err)
	}

	outcome, err := f.service.DeliverOnce(ctx)
	if err != nil || outcome.Failure != nil {
		t.Fatalf("second delivery: %+v %v", outcome, err)
	}
	if batches := f.sender.batches; len(batches) != 2 || len(batches[1].records) != 1 || batches[1].records[0].EventType != "audit-stream.gap" {
		t.Fatal("expected a marker-only second batch")
	}
	view, err := f.service.Get(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if view.LastDeliveredEvent == nil || *view.LastDeliveredEvent != prior || view.LastDeliveredAt == nil || !view.LastDeliveredAt.Equal(deliveredAt) {
		t.Error("delivery checkpoint changed without an accepted event")
	}
	if view.PendingEvents != 2 {
		t.Errorf("pending events after marker: got %d, want 2", view.PendingEvents)
	}
	if outcome.Delivered != 0 || !outcome.More || view.Gap == nil || !view.Gap.Reported {
		t.Fatalf("marker delivery status: %+v; gap %+v", outcome, view.Gap)
	}

	if outcome, err := f.service.DeliverOnce(ctx); err != nil || outcome.Failure != nil || outcome.Delivered != 1 {
		t.Fatalf("next delivery: %+v %v", outcome, err)
	}
	if batches := f.sender.batches; len(batches) != 3 || len(batches[2].records) != 1 || batches[2].records[0].ID != ids[1] {
		t.Fatal("expected the next pending event in its own batch")
	}
	view, err = f.service.Get(ctx)
	if err != nil || view.PendingEvents != 0 || view.LastDeliveredEvent == nil || *view.LastDeliveredEvent != ids[1] {
		t.Fatalf("status after event delivery: %+v %v", view, err)
	}
}

func TestReplacingTheDestinationPreservesQueueOrder(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newFixture(t, func(settings *Settings) {
		settings.BatchEvents = 3
		settings.RetryBase = time.Second
		settings.RetryMax = time.Second
	})
	const isolateAfter, skipAfter = 2, 2
	f.service.limits.IsolateAfterRefusals = isolateAfter
	f.service.limits.SkipAfterRefusals = skipAfter
	f.configure(t)
	ids := f.events(t, f.clock.Add(time.Second), 2)
	f.sender.poison = map[string]FailureCode{ids[0]: FailureRefused}
	for attempt := range isolateAfter + skipAfter {
		f.advance(time.Second)
		outcome, err := f.service.DeliverOnce(ctx)
		if err != nil || outcome.Failure == nil || *outcome.Failure != FailureRefused {
			t.Fatalf("attempt %d at original destination: %+v %v", attempt+1, outcome, err)
		}
	}

	const replacement = "https://logs2.example.test/ingest"
	if _, err := f.service.Configure(ctx, f.owner, Input{Kind: KindHTTPS, Endpoint: replacement}); err != nil {
		t.Fatal(err)
	}
	f.sender.poison = nil
	if outcome, err := f.service.DeliverOnce(ctx); err != nil || outcome.Failure != nil || outcome.Idle {
		t.Fatalf("delivery to replacement destination: %+v %v", outcome, err)
	}
	if len(f.sender.batches) != 1 || f.sender.batches[0].target.Endpoint != replacement {
		t.Fatal("expected one batch accepted at the replacement destination")
	}
	records := f.sender.batches[0].records
	if len(records) == 0 || records[0].ID != ids[0] {
		t.Fatal("replacement destination did not receive the pending head first")
	}
	if len(records) < 2 || records[1].ID != ids[1] {
		t.Fatal("replacement destination did not receive the next pending event in the first batch")
	}
	if view, err := f.service.Get(ctx); err != nil || view.Gap != nil {
		t.Fatalf("expected no gap after delivery to replacement destination: %+v %v", view.Gap, err)
	}
}

func TestAStrugglingOrUnauthorisedDestinationNeverCausesASkip(t *testing.T) {
	t.Parallel()
	for _, code := range []FailureCode{FailureServerError, FailureRejected, FailureUnreachable, FailureTLS, FailureTimeout} {
		f := newFixture(t, nil)
		ctx := context.Background()
		f.configure(t)
		ids := f.events(t, f.clock.Add(time.Second), 2)
		f.advance(time.Minute)
		for range f.service.limits.SkipAfterRefusals + 3 {
			f.sender.failures = append(f.sender.failures, failure(code))
		}
		for range f.service.limits.SkipAfterRefusals + 3 {
			if _, err := f.service.DeliverOnce(ctx); err != nil {
				t.Fatal(err)
			}
			f.advance(time.Hour)
		}
		if f.queued(t) != 2 {
			t.Fatalf("%s: events were dropped (%d queued)", code, f.queued(t))
		}
		if outcome, _ := f.service.DeliverOnce(ctx); outcome.Delivered != 2 {
			t.Fatalf("%s: recovery %+v", code, outcome)
		}
		if got := f.sender.ids(); !equalIDs(got, ids) {
			t.Fatalf("%s: delivered %v", code, got)
		}
	}
}

func TestAReadNeverReturnsTheEndpointPath(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	view := f.configure(t)
	encoded, _ := json.Marshal(view)
	if view.Host != "logs.example.test" || !view.HasPath || strings.Contains(string(encoded), "/ingest") {
		t.Fatalf("view %s", encoded)
	}
	plain, err := f.service.Configure(context.Background(), f.owner, Input{Kind: KindHTTPS, Endpoint: "https://logs2.example.test:8443/"})
	if err != nil || plain.Host != "logs2.example.test:8443" || plain.HasPath {
		t.Fatalf("a bare endpoint has no path: %+v %v", plain, err)
	}
	syslog, err := f.service.Configure(context.Background(), f.owner, Input{Kind: KindSyslogTLS, Endpoint: "logs3.example.test:6514"})
	if err != nil || syslog.Host != "logs3.example.test:6514" || syslog.HasPath {
		t.Fatalf("syslog: %+v %v", syslog, err)
	}
}

func TestASigningSecretBelowTheMinimumIsRefused(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	short := strings.Repeat("x", f.service.limits.MinimumSecretBytes-1)
	if _, err := f.service.Configure(context.Background(), f.owner, Input{Kind: KindHTTPS, Endpoint: "https://logs.example.test/", Secret: short}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a %d byte secret: %v", len(short), err)
	}
	if _, err := f.service.Configure(context.Background(), f.owner, Input{Kind: KindHTTPS, Endpoint: "https://logs.example.test/", Secret: short + "x"}); err != nil {
		t.Fatalf("a minimum length secret: %v", err)
	}
}

func TestTheAuditStreamCheckRefusesAMalformedFact(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	ctx := context.Background()
	insert := func(eventType, data string, actor any, subject any) error {
		_, err := f.harness.ApplicationPool().Exec(ctx, "INSERT INTO audit_events (event_type,actor_user_id,subject_id,occurred_at,data) VALUES ($1,$2,$3,clock_timestamp(),$4::jsonb)", eventType, actor, subject, data)
		return err
	}
	good := `{"schemaVersion":1,"kind":"https","host":"logs.example.test","created":false,"secretReplaced":false}`
	if err := insert("audit.stream.paused", good, f.actor, nil); err != nil {
		t.Fatalf("a well formed fact: %v", err)
	}
	for name, bad := range map[string][3]any{
		"no actor":              {"audit.stream.paused", good, nil},
		"a subject":             {"audit.stream.paused", good, f.actor},
		"an extra member":       {"audit.stream.paused", `{"schemaVersion":1,"kind":"https","host":"h","created":false,"secretReplaced":false,"x":1}`, nil},
		"a missing member":      {"audit.stream.paused", `{"schemaVersion":1,"kind":"https","host":"h","created":false}`, nil},
		"an unknown kind":       {"audit.stream.paused", `{"schemaVersion":1,"kind":"udp","host":"h","created":false,"secretReplaced":false}`, nil},
		"an empty host":         {"audit.stream.paused", `{"schemaVersion":1,"kind":"https","host":"","created":false,"secretReplaced":false}`, nil},
		"a pause that created":  {"audit.stream.paused", `{"schemaVersion":1,"kind":"https","host":"h","created":true,"secretReplaced":false}`, nil},
		"a removal with secret": {"audit.stream.removed", `{"schemaVersion":1,"kind":"https","host":"h","created":false,"secretReplaced":true}`, nil},
		"a string boolean":      {"audit.stream.configured", `{"schemaVersion":1,"kind":"https","host":"h","created":"true","secretReplaced":false}`, nil},
	} {
		actor := any(f.actor)
		var subject any
		if name == "a subject" {
			subject = f.actor
		}
		if name == "no actor" {
			actor = nil
		}
		if err := insert(bad[0].(string), bad[1].(string), actor, subject); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// A run of outages followed by one refusal must not make the stream throw away
// an event: transient failures count for nothing towards a skip.
func TestOutagesNeverCountTowardsSkippingAnEvent(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	ctx := context.Background()
	f.configure(t)
	ids := f.events(t, f.clock.Add(time.Second), 3)
	f.advance(time.Minute)
	for range 9 {
		f.sender.failures = append(f.sender.failures, failure(FailureServerError))
	}
	f.sender.failures = append(f.sender.failures, failure(FailureRefused))
	for range 10 {
		if _, err := f.service.DeliverOnce(ctx); err != nil {
			t.Fatal(err)
		}
		f.advance(time.Hour)
	}
	// The next attempt sends the whole batch again: nothing was isolated or skipped.
	outcome, err := f.service.DeliverOnce(ctx)
	if err != nil || outcome.Delivered != 3 || outcome.Failure != nil {
		t.Fatalf("after nine outages and one refusal: %+v %v", outcome, err)
	}
	if got := f.sender.ids(); !equalIDs(got, ids) {
		t.Fatalf("delivered %v, want all of %v", got, ids)
	}
	if view, _ := f.service.Get(ctx); view.Gap != nil {
		t.Fatalf("an event was skipped: %+v", view.Gap)
	}
}

// One poisoned event among valid ones: only it is skipped. The valid head that
// the stream isolates is accepted, which clears the refusal evidence.
func TestOnlyThePoisonedEventIsSkippedAndTheValidHeadIsKept(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	ctx := context.Background()
	f.configure(t)
	ids := f.events(t, f.clock.Add(time.Second), 3)
	f.sender.poison = map[string]FailureCode{ids[1]: FailureRefused}
	f.advance(time.Minute)
	for range 80 {
		if _, err := f.service.DeliverOnce(ctx); err != nil {
			t.Fatal(err)
		}
		f.advance(time.Hour)
		if f.queued(t) == 0 {
			break
		}
	}
	if f.queued(t) != 0 {
		t.Fatalf("%d events still queued", f.queued(t))
	}
	// A last attempt carries the skip receipt if it is still waiting.
	f.advance(time.Hour)
	if _, err := f.service.DeliverOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if got := f.sender.ids(); !equalIDs(got, []string{ids[0], ids[2]}) {
		t.Fatalf("delivered %v, want the valid events %v and %v", got, ids[0], ids[2])
	}
	view, _ := f.service.Get(ctx)
	if view.Gap == nil || len(view.Gap.SkippedEvents) != 1 || view.Gap.SkippedEvents[0] != ids[1] {
		t.Fatalf("only the poisoned event may be skipped: %+v", view.Gap)
	}
}

// Refusal evidence about a head that is no longer the head does not carry over.
func TestRefusalEvidenceResetsWhenTheQueueHeadChanges(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	ctx := context.Background()
	f.configure(t)
	ids := f.events(t, f.clock.Add(time.Second), 2)
	f.advance(time.Minute)
	limits := f.service.limits
	f.sender.poison = map[string]FailureCode{ids[0]: FailureRefused}
	// Refuse the batch, then the isolated head, one short of a skip.
	for range limits.IsolateAfterRefusals + limits.SkipAfterRefusals - 1 {
		if _, err := f.service.DeliverOnce(ctx); err != nil {
			t.Fatal(err)
		}
		f.advance(time.Hour)
	}
	// The head is delivered by another route (an operator edit of the queue in
	// this test) and a new head arrives.
	if _, err := f.harness.AdminPool().Exec(ctx, "DELETE FROM audit_stream_queue WHERE event_id=$1", ids[0]); err != nil {
		t.Fatal(err)
	}
	f.sender.poison = map[string]FailureCode{ids[1]: FailureRefused}
	for range 3 {
		if _, err := f.service.DeliverOnce(ctx); err != nil {
			t.Fatal(err)
		}
		f.advance(time.Hour)
	}
	if view, _ := f.service.Get(ctx); view.Gap != nil || f.queued(t) != 1 {
		t.Fatalf("the new head inherited the old head's refusals: gap %+v queued %d", view.Gap, f.queued(t))
	}
}

// A destination that refuses every request must block, not drain the queue into
// a gap one event at a time.
func TestADestinationRefusingEverythingNeverDrainsTheQueue(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	ctx := context.Background()
	f.configure(t)
	ids := f.events(t, f.clock.Add(time.Second), 4)
	f.sender.poison = map[string]FailureCode{}
	for _, id := range ids {
		f.sender.poison[id] = FailureRefused
	}
	f.advance(time.Minute)
	for range 60 {
		if _, err := f.service.DeliverOnce(ctx); err != nil {
			t.Fatal(err)
		}
		f.advance(time.Hour)
	}
	view, _ := f.service.Get(ctx)
	if f.queued(t) != 4 || view.Gap != nil {
		t.Fatalf("the queue was drained: %d queued, gap %+v", f.queued(t), view.Gap)
	}
	if view.LastFailureCode == nil || *view.LastFailureCode != FailureRefused {
		t.Fatalf("the destination must be reported as refusing: %+v", view)
	}
	// Alone in the queue, a refused event also stays.
	if _, err := f.harness.AdminPool().Exec(ctx, "DELETE FROM audit_stream_queue WHERE event_id <> $1", ids[0]); err != nil {
		t.Fatal(err)
	}
	for range 30 {
		if _, err := f.service.DeliverOnce(ctx); err != nil {
			t.Fatal(err)
		}
		f.advance(time.Hour)
	}
	if view, _ := f.service.Get(ctx); f.queued(t) != 1 || view.Gap != nil {
		t.Fatalf("a lone refused event was skipped: %d queued, gap %+v", f.queued(t), view.Gap)
	}
}

func TestQueueRowsLeftByARemovedDestinationAreNotDeliveredByTheNextOne(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	ctx := context.Background()
	f.configure(t)
	if err := f.service.Delete(ctx, f.actor.String()); err != nil {
		t.Fatal(err)
	}
	// An event whose transaction was open during the removal commits after it.
	stale := f.events(t, f.clock.Add(time.Second), 1)
	if _, err := f.harness.AdminPool().Exec(ctx, "INSERT INTO audit_stream_queue (event_id, occurred_at) VALUES ($1, $2)", stale[0], f.clock.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.Configure(ctx, f.owner, Input{Kind: KindHTTPS, Endpoint: "https://logs.example.test/ingest", Secret: "SYNTHETIC-SIGNING-SECRET"}); err != nil {
		t.Fatal(err)
	}
	fresh := f.events(t, f.clock.Add(2*time.Second), 1)
	f.advance(time.Minute)
	if _, err := f.service.DeliverOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if got := f.deliveredWithoutStreamFacts(t); !equalIDs(got, fresh) {
		t.Fatalf("delivered %v, want only %v", got, fresh)
	}
}

func TestRemovingADestinationWithABacklogSaysHowManyEventsItDiscards(t *testing.T) {
	t.Parallel()
	f := newFixture(t, func(settings *Settings) { settings.BatchEvents = 2 })
	ctx := context.Background()
	f.configure(t)
	ids := f.events(t, f.clock.Add(time.Second), 15)
	f.advance(time.Minute)
	if err := f.service.Delete(ctx, f.actor.String()); err != nil {
		t.Fatal(err)
	}
	if len(f.sender.batches) != 1 {
		t.Fatalf("batches %d", len(f.sender.batches))
	}
	records := f.sender.batches[0].records
	// The final notice is a bounded prefix: 5 batches of 2 events.
	if records[0].EventType != "audit-stream.gap" {
		t.Fatalf("a removal that discards events must lead with a marker: %+v", records[0])
	}
	var marker struct {
		Data struct {
			Reason        string
			DroppedEvents int
		} `json:"data"`
	}
	if err := json.Unmarshal(records[0].JSON, &marker); err != nil || marker.Data.Reason != "removed" || marker.Data.DroppedEvents != 6 {
		t.Fatalf("marker %s: %v", records[0].JSON, err)
	}
	if got := f.sender.ids(); !equalIDs(got, ids[:10]) {
		t.Fatalf("the notice must be the contiguous queue head: %v", got)
	}
}

func TestRemovalReportsTheFinalBatch(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	const batchBytes, queuedBehind = 1100, 10
	f := newFixture(t, func(settings *Settings) {
		settings.BatchEvents = 2
		settings.MaximumBatchBytes = batchBytes
	})
	f.configure(t)
	headAt := f.clock.Add(time.Second)
	causes := make([]map[string]any, 32)
	for i := range causes {
		causes[i] = map[string]any{"key": "example.setting", "kind": "priority", "revision": i + 1}
	}
	entry, err := audit.NewMDMProfileLayerComposed(uuid.New(), uuid.New(), 1, "imperative", causes, headAt)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.WithTx(ctx, f.harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		return audit.NewPostgresAppender().Append(ctx, tx, entry)
	}); err != nil {
		t.Fatal(err)
	}
	f.events(t, headAt.Add(time.Second), queuedBehind)
	f.advance(time.Minute)
	if err := f.service.Delete(ctx, f.actor.String()); err != nil {
		t.Fatal(err)
	}
	if len(f.sender.batches) != 1 {
		t.Fatalf("expected one final batch, got %d", len(f.sender.batches))
	}
	records := f.sender.batches[0].records
	if len(records) != 1 || records[0].EventType != "audit-stream.gap" || records[0].ID != "" || len(records[0].JSON)+1 > batchBytes {
		t.Fatalf("expected only a bounded gap marker; got %d records", len(records))
	}
	var marker struct {
		Data struct {
			Reason        string
			DroppedEvents int
			From, To      time.Time
		}
	}
	// The discarded queue includes its head, the following events and the removal fact.
	if err := json.Unmarshal(records[0].JSON, &marker); err != nil || marker.Data.Reason != "removed" || marker.Data.DroppedEvents != queuedBehind+2 || !marker.Data.From.Equal(headAt) || !marker.Data.To.Equal(*f.clock) {
		t.Fatalf("unexpected removal marker: %s (%v)", records[0].JSON, err)
	}
	if _, err := f.service.Get(ctx); !errors.Is(err, ErrNotFound) || f.queued(t) != 0 {
		t.Fatalf("destination or queue remains after removal: %v", err)
	}
}

func TestAPauseNeverReordersEventsQueuedBehindItsNotice(t *testing.T) {
	t.Parallel()
	f := newFixture(t, func(settings *Settings) { settings.BatchEvents = 2 })
	ctx := context.Background()
	f.configure(t)
	ids := f.events(t, f.clock.Add(time.Second), 15)
	f.advance(time.Minute)
	if _, err := f.service.SetState(ctx, f.actor.String(), StatePaused); err != nil {
		t.Fatal(err)
	}
	if got := f.deliveredWithoutStreamFacts(t); !equalIDs(got, ids[:10]) {
		t.Fatalf("the pause notice must be the contiguous head: %v", got)
	}
	if _, err := f.service.SetState(ctx, f.actor.String(), StateActive); err != nil {
		t.Fatal(err)
	}
	for range 30 {
		if _, err := f.service.DeliverOnce(ctx); err != nil {
			t.Fatal(err)
		}
		f.advance(time.Minute)
	}
	if got := f.deliveredWithoutStreamFacts(t); !equalIDs(got, ids) {
		t.Fatalf("delivered %v, want %v in order", got, ids)
	}
}

func TestTheRetentionLossSweepRunsWhilePausedAndIsBounded(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	ctx := context.Background()
	f.configure(t)
	ids := f.events(t, f.clock.Add(time.Second), 3)
	// The destination is down, so the final notice fails and the rows stay queued.
	f.sender.failures = []error{failure(FailureUnreachable)}
	if _, err := f.service.SetState(ctx, f.actor.String(), StatePaused); err != nil {
		t.Fatal(err)
	}
	if _, err := f.harness.AdminPool().Exec(ctx, "DELETE FROM audit_events WHERE id = ANY($1::uuid[])", ids[:2]); err != nil {
		t.Fatal(err)
	}
	f.advance(time.Hour)
	if outcome, err := f.service.DeliverOnce(ctx); err != nil || !outcome.Idle {
		t.Fatalf("paused: %+v %v", outcome, err)
	}
	view, _ := f.service.Get(ctx)
	if view.Gap == nil || view.Gap.Reported {
		t.Fatalf("a paused stream must still record what retention took: %+v", view.Gap)
	}
	// The sweep looks at the head of the queue only, a bounded number of rows.
	if sweepRows < 100 || sweepRows > 100000 {
		t.Fatalf("sweepRows %d", sweepRows)
	}
}

func TestServiceGetUnconfiguredIsExpectedRollback(t *testing.T) {
	t.Parallel()
	f := newFixture(t, nil)
	var logs bytes.Buffer
	ctx := obs.WithLogger(context.Background(), slog.New(slog.NewJSONHandler(&logs, nil)))
	if _, err := f.service.Get(ctx); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Get() unconfigured = %v, want ErrNotFound", err)
	}
	if strings.Contains(logs.String(), string(obs.EventTransactionFailed)) || logs.Len() != 0 {
		t.Fatalf("expected rollback logged store failure: %s", logs.String())
	}
}
