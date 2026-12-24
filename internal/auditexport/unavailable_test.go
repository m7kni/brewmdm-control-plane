package auditexport

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

// lazyService builds a Service whose pool never connects: every case here
// stops before a database round trip.
func lazyService(t *testing.T) *Service {
	t.Helper()
	pool, err := pgxpool.New(context.Background(), "postgres://unused@127.0.0.1:1/unused?connect_timeout=1")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	service, err := NewService(pool)
	if err != nil {
		t.Fatal(err)
	}
	return service
}

func decodeRecords(t *testing.T, output *bytes.Buffer) []map[string]any {
	t.Helper()
	var records []map[string]any
	for _, line := range bytes.Split(bytes.TrimSpace(output.Bytes()), []byte("\n")) {
		if len(line) == 0 {
			continue
		}
		var record map[string]any
		if err := json.Unmarshal(line, &record); err != nil {
			t.Fatalf("decode %q: %v", line, err)
		}
		records = append(records, record)
	}
	return records
}

func TestTimelineAdmissionQueuesForAFreedSlot(t *testing.T) {
	service := lazyService(t)
	for range timelineConcurrency {
		service.timelineSlots <- struct{}{}
	}
	go func() {
		time.Sleep(30 * time.Millisecond)
		<-service.timelineSlots
	}()
	ctx, cancel := context.WithTimeout(context.Background(), timelineReadBudget)
	defer cancel()
	release, err := service.admitTimeline(ctx)
	if err != nil {
		t.Fatalf("a read arriving while the slots were briefly full was refused: %v", err)
	}
	release()
}

func TestTimelineUnavailableRecordsClosedCauseWithoutErrorText(t *testing.T) {
	service := lazyService(t)
	service.timelineAdmissionWait = 20 * time.Millisecond
	for range timelineConcurrency {
		service.timelineSlots <- struct{}{}
	}
	var output bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&output, &slog.HandlerOptions{Level: slog.LevelDebug}))
	ctx := obs.WithRequestID(obs.WithLogger(context.Background(), logger), "c0ffee00-0000-4000-8000-000000000001")

	started := time.Now()
	_, err := service.Timeline(ctx, TimelineQuery{})
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("saturated timeline = %v, want unavailable", err)
	}
	if waited := time.Since(started); waited < service.timelineAdmissionWait {
		t.Fatalf("saturated timeline refused after %s, before its admission wait", waited)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := service.Timeline(cancelled, TimelineQuery{}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("cancelled timeline = %v, want unavailable", err)
	}
	if _, err := service.Export(ctx, "7fa55824-4251-4bd9-99a8-e087c293e474", Scope{WindowToken: "a.b"}, JSON); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("saturated window export = %v, want unavailable", err)
	}

	records := decodeRecords(t, &output)
	want := []struct{ level, surface, cause string }{
		{"WARN", "audit-timeline", "busy"},
		{"DEBUG", "audit-timeline", "cancelled"},
		{"WARN", "audit-window-export", "busy"},
	}
	if len(records) != len(want) {
		t.Fatalf("records = %v, want %d", records, len(want))
	}
	for index, expected := range want {
		record := records[index]
		if record["msg"] != "brewmdm.read.unavailable" || record["event.kind"] != "read.unavailable" || record["level"] != expected.level ||
			record["read.surface"] != expected.surface || record["error.stage"] != "admission" || record["error.type"] != expected.cause ||
			record["db.sqlstate"] != "none" || record["http.request.id"] != "c0ffee00-0000-4000-8000-000000000001" {
			t.Fatalf("record %d = %v, want %+v", index, record, expected)
		}
	}
	if strings.Contains(output.String(), "admission stayed full") || strings.Contains(output.String(), "context canceled") {
		t.Fatalf("raw error text reached the log: %s", output.String())
	}
}

func TestArtifactWriteDeadlineTiming(t *testing.T) {
	// Supply clock samples, not sleeps. These represent the Go call boundary,
	// not the time PostgreSQL started or finished executing an insert.
	start := time.Now()
	deadline := start.Add(timelineReadBudget)
	ctx := context.Background()
	for _, test := range []struct {
		name                        string
		writeStarted, writeDone     time.Duration // Offsets from the deadline.
		prepare, elapsed, remaining time.Duration
	}{
		{"expired before Exec", 17 * time.Millisecond, 26 * time.Millisecond, timelineReadBudget - 115*time.Millisecond, 9 * time.Millisecond, -17 * time.Millisecond},
		{"expired during Exec", -600 * time.Millisecond, 11 * time.Millisecond, timelineReadBudget - 732*time.Millisecond, 611 * time.Millisecond, 600 * time.Millisecond},
	} {
		t.Run(test.name, func(t *testing.T) {
			phases := artifactWritePhases{
				admissionStarted: start.Add(3 * time.Millisecond), admissionDone: start.Add(16 * time.Millisecond),
				beginStarted: start.Add(21 * time.Millisecond), beginDone: start.Add(50 * time.Millisecond),
				readStarted: start.Add(61 * time.Millisecond), readDone: start.Add(132 * time.Millisecond),
				writeStarted: deadline.Add(test.writeStarted),
			}
			failure := describeUnavailable(ctx, ctx, "write-artifact", context.DeadlineExceeded)
			phases.attachDeadlineTiming(failure, deadline, deadline.Add(test.writeDone))
			want := artifactWriteTiming{
				admission: 13 * time.Millisecond, begin: 29 * time.Millisecond, read: 71 * time.Millisecond,
				prepareArtifact: test.prepare, writeArtifact: test.elapsed, remainingBeforeArtifact: test.remaining,
			}
			if failure.writeTiming == nil || *failure.writeTiming != want {
				t.Fatalf("timing = %+v, want %+v", failure.writeTiming, want)
			}
			if !errors.Is(failure, ErrUnavailable) || failure.Error() != "audit export unavailable: stage=write-artifact cause=deadline sqlstate=none" {
				t.Fatal("internal timing changed the closed error")
			}
		})
	}

	t.Run("no timing for statement timeout", func(t *testing.T) {
		failure := describeUnavailable(ctx, ctx, "write-artifact", &pgconn.PgError{Code: "57014"})
		phases := artifactWritePhases{writeStarted: start}
		phases.attachDeadlineTiming(failure, deadline, deadline)
		if failure.writeTiming != nil {
			t.Fatal("statement timeout acquired deadline timing")
		}
	})
}

func TestClassifyUnavailableSeparatesCallerBudgetAndDatabase(t *testing.T) {
	live := context.Background()
	gone, cancel := context.WithCancel(live)
	cancel()
	expired, expire := context.WithDeadline(live, time.Now().Add(-time.Second))
	defer expire()
	for _, test := range []struct {
		name            string
		caller, bounded context.Context
		err             error
		cause           obs.ReadUnavailableCause
		sqlstate        string
	}{
		{"busy", live, live, errTimelineBusy, obs.ReadCauseBusy, "none"},
		{"client aborted", gone, gone, context.Canceled, obs.ReadCauseCancelled, "none"},
		{"own budget", live, expired, context.DeadlineExceeded, obs.ReadCauseDeadline, "none"},
		{"statement timeout", live, live, &pgconn.PgError{Code: "57014", Message: "private text"}, obs.ReadCauseStatementTimeout, "57014"},
		{"serialization", live, live, &pgconn.PgError{Code: "40001"}, obs.ReadCauseSerialization, "40001"},
		{"deadlock", live, live, &pgconn.PgError{Code: "40P01"}, obs.ReadCauseSerialization, "40P01"},
		{"admin shutdown", live, live, &pgconn.PgError{Code: "57P01"}, obs.ReadCauseConnection, "57P01"},
		{"too many connections", live, live, &pgconn.PgError{Code: "53300"}, obs.ReadCauseConnection, "53300"},
		{"other database", live, live, &pgconn.PgError{Code: "42P01"}, obs.ReadCauseDatabase, "42P01"},
		{"malformed sqlstate", live, live, &pgconn.PgError{Code: "x"}, obs.ReadCauseDatabase, "none"},
		{"unknown", live, live, errors.New("private text"), obs.ReadCauseOther, "none"},
	} {
		t.Run(test.name, func(t *testing.T) {
			cause, sqlstate := classifyUnavailable(test.caller, test.bounded, test.err)
			if cause != test.cause || sqlstate != test.sqlstate {
				t.Fatalf("classify = %s/%s, want %s/%s", cause, sqlstate, test.cause, test.sqlstate)
			}
		})
	}
}
