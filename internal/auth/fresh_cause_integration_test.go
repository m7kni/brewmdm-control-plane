package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
	"github.com/m7kni/brewmdm-control-plane/internal/obs/obstest"
	storepkg "github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"go.opentelemetry.io/otel/trace"
)

// freshnessFaultTx forwards to a real transaction except for the one statement
// whose text contains match, which answers with row instead. It drives the
// driver-failure and race branches a healthy PostgreSQL cannot be made to take,
// while every other statement still runs against the real schema.
type freshnessFaultTx struct {
	pgx.Tx
	match string
	err   error
}

func (tx freshnessFaultTx) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	if strings.Contains(sql, tx.match) {
		return nil, tx.err
	}
	return tx.Tx.Query(ctx, sql, args...)
}

func (tx freshnessFaultTx) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	if strings.Contains(sql, tx.match) {
		return freshnessErrorRow{err: tx.err}
	}
	return tx.Tx.QueryRow(ctx, sql, args...)
}

type freshnessErrorRow struct{ err error }

func (row freshnessErrorRow) Scan(...any) error { return row.err }

const freshnessPrincipalStatement = `session.idle_expires_at, session.absolute_expires_at, session.created_at, session.last_seen_at`

type freshnessFixture struct {
	harness *testdb.Harness
}

func (fixture freshnessFixture) exec(ctx context.Context, t *testing.T, statement string, args ...any) {
	t.Helper()
	if _, err := fixture.harness.MigrationPool().Exec(ctx, statement, args...); err != nil {
		t.Fatalf("adjust freshness fixture: %v", err)
	}
}

func (fixture freshnessFixture) native(ctx context.Context, t *testing.T, userID, sessionID uuid.UUID, fault *freshnessFaultTx) error {
	t.Helper()
	return storepkg.WithTx(ctx, fixture.harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := storepkg.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		if fault != nil {
			fault.Tx = tx
			tx = *fault
		}
		return RequireFreshNativeOwnerSession(ctx, tx, userID, sessionID, now)
	})
}

func (fixture freshnessFixture) general(ctx context.Context, t *testing.T, userID, sessionID string) error {
	t.Helper()
	return storepkg.WithTx(ctx, fixture.harness.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
		now, err := storepkg.DatabaseNow(ctx, tx)
		if err != nil {
			return err
		}
		return requireFreshGeneralSession(ctx, tx, userID, sessionID, now)
	})
}

type freshnessCase struct {
	name  string
	cause obs.AuthenticationCause
	// run returns the refusal and every identifier the fixture used, so the
	// privacy assertion can prove none of them reached a signal.
	run func(context.Context, *testing.T) ([]uuid.UUID, error)
}

// TestSessionFreshnessRefusalsNameEachCondition drives every condition the
// two freshness predicates fold into ErrSessionUnavailable and proves that
// each one: keeps the exact public sentinel; carries its closed cause by
// wrapping; emits exactly one span, one counter point and one warn log naming
// it; and puts no user, session or credential identifier on any signal.
func TestSessionFreshnessRefusalsNameEachCondition(t *testing.T) {
	harness := startAuthSchema(t)
	setup := context.Background()
	fixture := freshnessFixture{harness: harness}
	staleBy := "-" + (authz.FreshnessWindow + time.Minute).String()

	cases := []freshnessCase{
		{name: "native/input invalid", cause: obs.CauseSessionFreshnessInputInvalid, run: func(ctx context.Context, _ *testing.T) ([]uuid.UUID, error) {
			userID, sessionID := uuid.New(), uuid.New()
			return []uuid.UUID{userID, sessionID}, RequireFreshNativeOwnerSession(ctx, nil, userID, sessionID, time.Now())
		}},
		{name: "native/principal unresolved", cause: obs.CauseSessionFreshnessPrincipalUnresolved, run: func(ctx context.Context, t *testing.T) ([]uuid.UUID, error) {
			userID, sessionID := seedSignedInSession(setup, t, harness, "owner")
			fault := &freshnessFaultTx{match: freshnessPrincipalStatement, err: errors.New("connection reset")}
			return []uuid.UUID{userID, sessionID}, fixture.native(ctx, t, userID, sessionID, fault)
		}},
		{name: "native/role not owner", cause: obs.CauseSessionFreshnessRoleNotOwner, run: func(ctx context.Context, t *testing.T) ([]uuid.UUID, error) {
			userID, sessionID := seedSignedInSession(setup, t, harness, "admin")
			return []uuid.UUID{userID, sessionID}, fixture.native(ctx, t, userID, sessionID, nil)
		}},
		{name: "native/outside freshness window", cause: obs.CauseSessionFreshnessOutsideWindow, run: func(ctx context.Context, t *testing.T) ([]uuid.UUID, error) {
			userID, sessionID := seedSignedInSession(setup, t, harness, "owner")
			fixture.exec(setup, t, `UPDATE sessions SET fresh_at=clock_timestamp()+$2::interval WHERE id=$1`, sessionID, staleBy)
			return []uuid.UUID{userID, sessionID}, fixture.native(ctx, t, userID, sessionID, nil)
		}},

		{name: "general/input invalid", cause: obs.CauseSessionFreshnessInputInvalid, run: func(ctx context.Context, t *testing.T) ([]uuid.UUID, error) {
			sessionID := uuid.New()
			return []uuid.UUID{sessionID}, fixture.general(ctx, t, "not-a-user", sessionID.String())
		}},
		{name: "general/outside freshness window", cause: obs.CauseSessionFreshnessOutsideWindow, run: func(ctx context.Context, t *testing.T) ([]uuid.UUID, error) {
			userID, sessionID := seedSignedInSession(setup, t, harness, "admin")
			fixture.exec(setup, t, `UPDATE sessions SET fresh_at=clock_timestamp()+$2::interval WHERE id=$1`, sessionID, staleBy)
			return []uuid.UUID{userID, sessionID}, fixture.general(ctx, t, userID.String(), sessionID.String())
		}},
		{name: "cause outside the closed set", cause: obs.CauseSessionFreshnessUnclassifiedRefusal, run: func(ctx context.Context, _ *testing.T) ([]uuid.UUID, error) {
			return nil, freshSessionRefusal(ctx, obs.CauseSessionNotFound)
		}},
	}

	// The serving rules resolve the principal and its provider proof in one
	// place, so whatever ends the session is one cause (#1668).
	for name, end := range map[string]string{
		"revoked":           `UPDATE sessions SET revoked_at=clock_timestamp() WHERE id=$1`,
		"idle expiry":       `UPDATE sessions SET idle_expires_at=clock_timestamp()-interval '1 minute' WHERE id=$1`,
		"user inactive":     `UPDATE users SET state='disabled' WHERE id=(SELECT user_id FROM sessions WHERE id=$1)`,
		"no provider proof": `UPDATE sessions SET oidc_identity_id=NULL WHERE id=$1`,
		"identity ended":    `UPDATE oidc_identities SET state='disabled', disabled_at=clock_timestamp() WHERE id=(SELECT oidc_identity_id FROM sessions WHERE id=$1)`,
	} {
		for predicate, check := range map[string]func(context.Context, *testing.T, uuid.UUID, uuid.UUID) error{
			"native": func(ctx context.Context, t *testing.T, userID, sessionID uuid.UUID) error {
				return fixture.native(ctx, t, userID, sessionID, nil)
			},
			"general": func(ctx context.Context, t *testing.T, userID, sessionID uuid.UUID) error {
				return fixture.general(ctx, t, userID.String(), sessionID.String())
			},
		} {
			cases = append(cases, freshnessCase{name: predicate + "/signed in, " + name, cause: obs.CauseSessionFreshnessPrincipalUnresolved, run: func(ctx context.Context, t *testing.T) ([]uuid.UUID, error) {
				userID, sessionID := seedSignedInSession(setup, t, harness, "owner")
				fixture.exec(setup, t, end, sessionID)
				return []uuid.UUID{userID, sessionID}, check(ctx, t, userID, sessionID)
			}})
		}
	}

	emitted := map[obs.AuthenticationCause]bool{}
	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			// Global providers: these subtests must stay sequential.
			capture := obstest.NewCapture(t)
			logged := &bytes.Buffer{}
			ctx := obs.WithLogger(context.Background(), slog.New(slog.NewJSONHandler(logged, &slog.HandlerOptions{Level: slog.LevelDebug})))
			identifiers, err := testCase.run(ctx, t)
			if !errors.Is(err, ErrSessionUnavailable) || err.Error() != ErrSessionUnavailable.Error() {
				t.Fatalf("error = %v, want the public session sentinel unchanged", err)
			}
			refusal, ok := obs.RefusalOf(err)
			want := obs.Refusal{Surface: obs.SurfaceSession, Step: obs.StepFreshness, Cause: obs.Cause(testCase.cause)}
			if !ok || refusal != want {
				t.Fatalf("carried refusal = %+v (%t), want %+v", refusal, ok, want)
			}
			assertFreshnessSignals(t, capture, logged.Bytes(), testCase.cause)
			exported := append(capture.ExportedFields(t), logged.Bytes()...)
			for _, identifier := range identifiers {
				raw := identifier
				obstest.AssertNoLeaks(t, exported, []byte(identifier.String()), raw[:])
			}
			emitted[testCase.cause] = true
		})
	}

	// A declared freshness cause no branch emits is a vocabulary entry a log
	// reader would wait for forever.
	for _, cause := range sessionFreshnessCauses {
		if !emitted[cause] {
			t.Errorf("declared session-freshness cause %q is never emitted by any branch", cause)
		}
	}
}

func assertFreshnessSignals(t *testing.T, capture *obstest.Capture, logged []byte, cause obs.AuthenticationCause) {
	t.Helper()
	var spans int
	var spanContext trace.SpanContext
	for _, span := range capture.Traces.GetSpans() {
		attributes := attribute.NewSet(span.Attributes...)
		value, _ := attributes.Value("error.type")
		if value.AsString() != string(cause) {
			continue
		}
		spans++
		spanContext = span.SpanContext
		surface, _ := attributes.Value("brewmdm.surface")
		step, _ := attributes.Value("brewmdm.step")
		if span.Name != "brewmdm.step.session.freshness" || span.SpanKind != trace.SpanKindInternal || span.Status.Code != codes.Error || span.Status.Description != "" ||
			surface.AsString() != string(obs.SurfaceSession) || step.AsString() != string(obs.StepFreshness) {
			t.Fatalf("freshness span = %s kind %v status %v, want an internal Error session freshness step", span.Name, span.SpanKind, span.Status)
		}
	}
	if spans != 1 {
		t.Fatalf("freshness spans naming %q = %d, want exactly one", cause, spans)
	}

	var points int
	for _, scope := range capture.Metrics(t).ScopeMetrics {
		for _, metric := range scope.Metrics {
			if metric.Name != "brewmdm.refusals" {
				continue
			}
			sum, ok := metric.Data.(metricdata.Sum[int64])
			if !ok {
				t.Fatal("refusal counter type")
			}
			for _, point := range sum.DataPoints {
				points++
				want := map[attribute.Key]string{"surface": string(obs.SurfaceSession), "step": string(obs.StepFreshness), "cause": string(cause)}
				if point.Value != 1 || point.Attributes.Len() != len(want) {
					t.Fatalf("refusal counter value %d with %d dimensions", point.Value, point.Attributes.Len())
				}
				for key, expected := range want {
					if value, _ := point.Attributes.Value(key); value.AsString() != expected {
						t.Fatalf("refusal counter %s = %q, want %q", key, value.AsString(), expected)
					}
				}
			}
		}
	}
	if points != 1 {
		t.Fatalf("refusal counter points = %d, want exactly one", points)
	}

	var records int
	for line := range strings.SplitSeq(strings.TrimSpace(string(logged)), "\n") {
		if line == "" {
			continue
		}
		var record map[string]any
		if err := json.Unmarshal([]byte(line), &record); err != nil {
			t.Fatalf("decode log line: %v", err)
		}
		if record["msg"] != "brewmdm.refusal" {
			continue
		}
		records++
		if record["level"] != "WARN" || record["error.type"] != string(cause) || record["brewmdm.surface"] != string(obs.SurfaceSession) || record["brewmdm.step"] != string(obs.StepFreshness) {
			t.Fatalf("refusal record = %v, want a WARN session freshness record naming %q", record, cause)
		}
	}
	if records != 1 {
		t.Fatalf("refusal records = %d, want exactly one", records)
	}
	if !spanContext.IsValid() {
		t.Fatal("freshness span has no valid context")
	}
}
