package auth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/authz"
	"github.com/m7kni/brewmdm-control-plane/internal/obs"
)

// captureSessionCauses returns a context carrying a logger and a reader for the
// authentication-failure causes it collected, plus the raw lines so a test can
// assert nothing sensitive leaked.
func captureSessionCauses(t *testing.T) (context.Context, func() ([]obs.AuthenticationCause, string)) {
	t.Helper()
	buffer := &bytes.Buffer{}
	logger := slog.New(slog.NewJSONHandler(buffer, &slog.HandlerOptions{Level: slog.LevelDebug}))
	return obs.WithLogger(context.Background(), logger), func() ([]obs.AuthenticationCause, string) {
		var causes []obs.AuthenticationCause
		for line := range strings.SplitSeq(strings.TrimSpace(buffer.String()), "\n") {
			if line == "" {
				continue
			}
			var record struct {
				Message   string `json:"msg"`
				Cause     string `json:"error.type"`
				Subsystem string `json:"error.subsystem"`
			}
			if err := json.Unmarshal([]byte(line), &record); err != nil {
				t.Fatalf("decode log line %q: %v", line, err)
			}
			if record.Message != "brewmdm.authentication.failed" {
				continue
			}
			if record.Subsystem != string(obs.AuthenticationSubsystemSession) {
				t.Fatalf("session gate emitted subsystem %q", record.Subsystem)
			}
			causes = append(causes, obs.AuthenticationCause(record.Cause))
		}
		return causes, buffer.String()
	}
}

func onlySessionCause(t *testing.T, causes []obs.AuthenticationCause) obs.AuthenticationCause {
	t.Helper()
	if len(causes) != 1 {
		t.Fatalf("emitted causes = %v, want exactly one so a reader is not left guessing which branch fired", causes)
	}
	return causes[0]
}

// unreachableSessionPool satisfies the non-nil pool guard without a database, so
// the branches AuthorizeSession decides before its first query can be driven
// without the container harness. An operation that does reach the pool fails at
// connection acquisition, which is the untagged path the unclassified cause
// exists to cover.
func unreachableSessionPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	pool, err := pgxpool.New(context.Background(), "postgres://unreachable:unreachable@127.0.0.1:1/unreachable")
	if err != nil {
		t.Fatalf("build unreachable pool: %v", err)
	}
	t.Cleanup(pool.Close)
	return pool
}

// TestAuthorizeSessionRefusalsEmitDistinctCausesWithoutChangingTheOutcome is the
// counterpart to the gate's deliberate public indistinguishability: every
// refusal stays ErrSessionUnavailable to the caller and is separable in the log.
//
// The transaction-local branches compose exactly what AuthorizeSession composes -
// the real branch code, then the real single emission point - against a
// transaction double, because a driver failure mid-transaction cannot be
// provoked against a healthy PostgreSQL.
func TestAuthorizeSessionRefusalsEmitDistinctCausesWithoutChangingTheOutcome(t *testing.T) {
	t.Parallel()

	tokenBytes, csrfBytes, ok := sessionCredentialLengths(GeneralSession)
	if !ok {
		t.Fatal("general session credential lengths are unavailable")
	}
	emitted := map[obs.AuthenticationCause]bool{}

	t.Run("pre-transaction branches", func(t *testing.T) {
		for name, testCase := range map[string]struct {
			store       func(*testing.T) *Store
			token, csrf []byte
			scope       authz.SessionScope
			cause       obs.AuthenticationCause
		}{
			"absent store": {
				store: func(*testing.T) *Store { return nil },
				token: make([]byte, tokenBytes), csrf: make([]byte, csrfBytes), scope: GeneralSession,
				cause: obs.CauseSessionStoreUnavailable,
			},
			"store without a pool": {
				store: func(*testing.T) *Store { return &Store{} },
				token: make([]byte, tokenBytes), csrf: make([]byte, csrfBytes), scope: GeneralSession,
				cause: obs.CauseSessionStoreUnavailable,
			},
			"scope outside the closed set": {
				store: func(t *testing.T) *Store { return &Store{pool: unreachableSessionPool(t)} },
				token: make([]byte, tokenBytes), csrf: make([]byte, csrfBytes), scope: authz.SessionScope("agent"),
				cause: obs.CauseSessionScopeUnknown,
			},
			"credential of the wrong length": {
				store: func(t *testing.T) *Store { return &Store{pool: unreachableSessionPool(t)} },
				token: make([]byte, tokenBytes-1), csrf: make([]byte, csrfBytes), scope: GeneralSession,
				cause: obs.CauseSessionCredentialLengthInvalid,
			},
			"CSRF credential of the wrong length": {
				store: func(t *testing.T) *Store { return &Store{pool: unreachableSessionPool(t)} },
				token: make([]byte, tokenBytes), csrf: make([]byte, csrfBytes+1), scope: GeneralSession,
				cause: obs.CauseSessionCredentialLengthInvalid,
			},
		} {
			t.Run(name, func(t *testing.T) {
				ctx, causes := captureSessionCauses(t)
				session, err := testCase.store(t).AuthorizeSession(ctx, testCase.token, testCase.csrf, testCase.scope)
				if !errors.Is(err, ErrSessionUnavailable) || err.Error() != ErrSessionUnavailable.Error() {
					t.Fatalf("AuthorizeSession() error = %v, want the bare public sentinel", err)
				}
				if session.ID != "" {
					t.Fatalf("AuthorizeSession() session = %#v", session)
				}
				collected, _ := causes()
				got := onlySessionCause(t, collected)
				if got != testCase.cause {
					t.Fatalf("cause = %q, want %q", got, testCase.cause)
				}
				emitted[got] = true
			})
		}
	})

	t.Run("transaction-local branches", func(t *testing.T) {
		for name, testCase := range map[string]struct {
			tx       *sessionGateTx
			cause    obs.AuthenticationCause
			unusable bool
		}{
			"the session is past the idle timeout in force": {
				tx:    &sessionGateTx{row: agedSessionRow(time.Hour, 31*time.Minute)},
				cause: obs.CauseSessionIdleTimeout,
			},
			"the session is past the absolute lifetime in force": {
				tx:    &sessionGateTx{row: agedSessionRow(13*time.Hour, 0)},
				cause: obs.CauseSessionAbsoluteLifetime,
			},
			"the lifetimes in force cannot be read": {
				tx:       &sessionGateTx{row: liveSessionRow()},
				cause:    obs.CauseSessionLifetimeUnreadable,
				unusable: true,
			},
			"PostgreSQL clock is unreadable": {
				tx:    &sessionGateTx{clockErr: errors.New("connection reset")},
				cause: obs.CauseSessionClockUnreadable,
			},
			"no row matches the paired credential and scope": {
				tx:    &sessionGateTx{lookupErr: pgx.ErrNoRows},
				cause: obs.CauseSessionNotFound,
			},
			"the session proves no active identity": {
				tx:    &sessionGateTx{row: liveSessionRow(), provenanceErr: pgx.ErrNoRows},
				cause: obs.CauseSessionNotFound,
			},
			"the identity read failed": {
				tx:    &sessionGateTx{row: liveSessionRow(), provenanceErr: errors.New("connection reset")},
				cause: obs.CauseSessionLookupFailed,
			},
			"the lookup itself failed": {
				tx:    &sessionGateTx{lookupErr: errors.New("connection reset")},
				cause: obs.CauseSessionLookupFailed,
			},
			"the stored row is incomplete": {
				tx:    &sessionGateTx{row: liveSessionRow(), incompleteRow: true},
				cause: obs.CauseSessionRowIncomplete,
			},
			"the touch affected no row": {
				tx:    &sessionGateTx{row: liveSessionRow(), touchTag: "UPDATE 0"},
				cause: obs.CauseSessionTouchFailed,
			},
			"the touch failed": {
				tx:    &sessionGateTx{row: liveSessionRow(), touchErr: errors.New("connection reset")},
				cause: obs.CauseSessionTouchFailed,
			},
		} {
			t.Run(name, func(t *testing.T) {
				ctx, causes := captureSessionCauses(t)
				if testCase.unusable {
					ctx = withGeneralSessionLifetimeSource(ctx, func(context.Context, pgx.Tx) (GeneralSessionLifetimes, error) {
						return GeneralSessionLifetimes{}, errors.New("settings store down")
					})
				}
				_, branchErr := authorizeSessionWithin(ctx, testCase.tx, sha256.Sum256([]byte("token")), sha256.Sum256([]byte("csrf")), GeneralSession)
				if branchErr == nil {
					t.Fatal("authorizeSessionWithin() returned no error")
				}
				err := reportedSessionFailure(ctx, branchErr)
				if !errors.Is(err, ErrSessionUnavailable) && !strings.Contains(err.Error(), "connection reset") && !strings.Contains(err.Error(), "one row") {
					t.Fatalf("public error = %v, want the unchanged branch outcome", err)
				}
				// Only a refusal may sign a person out; the rest are outages.
				refused := testCase.cause == obs.CauseSessionNotFound || testCase.cause == obs.CauseSessionIdleTimeout ||
					testCase.cause == obs.CauseSessionAbsoluteLifetime
				if SessionOutage(err) == refused {
					t.Errorf("SessionOutage() = %t for cause %q", !refused, testCase.cause)
				}
				collected, _ := causes()
				got := onlySessionCause(t, collected)
				if got != testCase.cause {
					t.Fatalf("cause = %q, want %q", got, testCase.cause)
				}
				emitted[got] = true
			})
		}
	})

	t.Run("a transaction that never began reports the unclassified cause", func(t *testing.T) {
		ctx, causes := captureSessionCauses(t)
		store := &Store{pool: unreachableSessionPool(t)}
		if _, err := store.AuthorizeSession(ctx, make([]byte, tokenBytes), make([]byte, csrfBytes), GeneralSession); !SessionOutage(err) {
			t.Fatalf("AuthorizeSession() against an unreachable pool = %v, want an outage", err)
		}
		collected, _ := causes()
		got := onlySessionCause(t, collected)
		if got != obs.CauseSessionUnclassifiedRefusal {
			t.Fatalf("cause = %q, want %q", got, obs.CauseSessionUnclassifiedRefusal)
		}
		emitted[got] = true
	})

	// The mechanical half of the contract: a declared cause nobody emits is a
	// vocabulary entry a log reader will wait for forever.
	for _, cause := range sessionCauses {
		if !emitted[cause] {
			t.Errorf("declared session cause %q is never emitted by any branch", cause)
		}
	}
}

// TestAuthorizeSessionRecordCarriesNoCredentialMaterial drives a real refusal
// with recognisable credentials and asserts the record contains neither them nor
// anything derived from them.
func TestAuthorizeSessionRecordCarriesNoCredentialMaterial(t *testing.T) {
	t.Parallel()

	tokenBytes, csrfBytes, ok := sessionCredentialLengths(GeneralSession)
	if !ok {
		t.Fatal("general session credential lengths are unavailable")
	}
	sessionToken := bytes.Repeat([]byte{0xA5}, tokenBytes)
	csrfToken := bytes.Repeat([]byte{0x5A}, csrfBytes)
	tokenDigest := secretDigest("brewmdm.session-token/v1", sessionToken)
	csrfDigest := secretDigest("brewmdm.session-csrf/v1", csrfToken)

	ctx, causes := captureSessionCauses(t)
	store := &Store{pool: unreachableSessionPool(t)}
	// A wrong-length CSRF credential refuses before the pool is touched, so the
	// record is produced from the real credentials rather than a stub.
	if _, err := store.AuthorizeSession(ctx, sessionToken, csrfToken[:csrfBytes-1], GeneralSession); !errors.Is(err, ErrSessionUnavailable) {
		t.Fatalf("AuthorizeSession() error = %v", err)
	}
	collected, raw := causes()
	if onlySessionCause(t, collected) != obs.CauseSessionCredentialLengthInvalid {
		t.Fatalf("causes = %v", collected)
	}
	for name, forbidden := range map[string]string{
		"raw session token":     string(sessionToken),
		"raw CSRF token":        string(csrfToken),
		"hex session token":     hex.EncodeToString(sessionToken),
		"hex CSRF token":        hex.EncodeToString(csrfToken),
		"base64 session token":  base64.RawURLEncoding.EncodeToString(sessionToken),
		"base64 CSRF token":     base64.RawURLEncoding.EncodeToString(csrfToken),
		"hex session digest":    hex.EncodeToString(tokenDigest[:]),
		"hex CSRF digest":       hex.EncodeToString(csrfDigest[:]),
		"base64 session digest": base64.RawURLEncoding.EncodeToString(tokenDigest[:]),
	} {
		if strings.Contains(raw, forbidden) {
			t.Errorf("record leaked the %s: %q", name, raw)
		}
	}
}

func liveSessionRow() sessionAuthorizationRow {
	now := time.Now().UTC()
	future := now.Add(time.Hour)
	return sessionAuthorizationRow{
		id:                pgtype.UUID{Bytes: [16]byte{1}, Valid: true},
		userID:            pgtype.UUID{Bytes: [16]byte{2}, Valid: true},
		scope:             string(GeneralSession),
		freshAt:           pgtype.Timestamptz{Time: now, Valid: true},
		idleExpiresAt:     pgtype.Timestamptz{Time: future, Valid: true},
		absoluteExpiresAt: pgtype.Timestamptz{Time: future, Valid: true},
		createdAt:         pgtype.Timestamptz{Time: now, Valid: true},
		lastSeenAt:        pgtype.Timestamptz{Time: now, Valid: true},
	}
}

// agedSessionRow is a live row, by its stored expiry, created createdAgo ago
// and last used lastSeenAgo ago.
func agedSessionRow(createdAgo, lastSeenAgo time.Duration) sessionAuthorizationRow {
	row := liveSessionRow()
	row.createdAt.Time = row.createdAt.Time.Add(-createdAgo)
	row.lastSeenAt.Time = row.lastSeenAt.Time.Add(-lastSeenAgo)
	return row
}

type sessionAuthorizationRow struct {
	id                pgtype.UUID
	userID            pgtype.UUID
	scope             string
	freshAt           pgtype.Timestamptz
	idleExpiresAt     pgtype.Timestamptz
	absoluteExpiresAt pgtype.Timestamptz
	createdAt         pgtype.Timestamptz
	lastSeenAt        pgtype.Timestamptz
}

// sessionGateTx supplies only the three reads and one write the session gate
// performs. It exists so each driver-failure branch can be driven; the happy
// path is covered against real PostgreSQL in store_integration_test.go.
type sessionGateTx struct {
	clockErr      error
	lookupErr     error
	row           sessionAuthorizationRow
	incompleteRow bool
	provenanceErr error
	touchTag      string
	touchErr      error
	queries       int
}

func (tx *sessionGateTx) QueryRow(context.Context, string, ...any) pgx.Row {
	tx.queries++
	if tx.queries == 1 {
		return sessionGateRow{clockErr: tx.clockErr}
	}
	return sessionGateRow{lookupErr: tx.lookupErr, row: tx.row, incomplete: tx.incompleteRow, provenanceErr: tx.provenanceErr}
}

func (tx *sessionGateTx) Exec(context.Context, string, ...any) (pgconn.CommandTag, error) {
	if tx.touchErr != nil {
		return pgconn.CommandTag{}, tx.touchErr
	}
	tag := tx.touchTag
	if tag == "" {
		tag = "UPDATE 1"
	}
	return pgconn.NewCommandTag(tag), nil
}

func (tx *sessionGateTx) Begin(context.Context) (pgx.Tx, error) { return tx, nil }
func (*sessionGateTx) Commit(context.Context) error             { return nil }
func (*sessionGateTx) Rollback(context.Context) error           { return nil }
func (*sessionGateTx) CopyFrom(context.Context, pgx.Identifier, []string, pgx.CopyFromSource) (int64, error) {
	return 0, errors.New("unexpected CopyFrom")
}
func (*sessionGateTx) SendBatch(context.Context, *pgx.Batch) pgx.BatchResults { return nil }
func (*sessionGateTx) LargeObjects() pgx.LargeObjects                         { return pgx.LargeObjects{} }
func (*sessionGateTx) Prepare(context.Context, string, string) (*pgconn.StatementDescription, error) {
	return nil, errors.New("unexpected Prepare")
}
func (*sessionGateTx) Query(context.Context, string, ...any) (pgx.Rows, error) {
	return nil, errors.New("unexpected Query")
}
func (*sessionGateTx) Conn() *pgx.Conn { return nil }

type sessionGateRow struct {
	clockErr      error
	lookupErr     error
	row           sessionAuthorizationRow
	incomplete    bool
	provenanceErr error
}

func (row sessionGateRow) Scan(destinations ...any) error {
	if len(destinations) == 1 {
		if row.clockErr != nil {
			return row.clockErr
		}
		timestamp, ok := destinations[0].(*pgtype.Timestamptz)
		if !ok {
			return errors.New("unexpected clock destination")
		}
		*timestamp = pgtype.Timestamptz{Time: time.Now().UTC(), Valid: true}
		return nil
	}
	if row.lookupErr != nil {
		return row.lookupErr
	}
	if len(destinations) == 2 {
		identity, identityOK := destinations[0].(*uuid.UUID)
		provedAt, provedOK := destinations[1].(*time.Time)
		if !identityOK || !provedOK {
			return errors.New("unexpected session provenance destinations")
		}
		*identity, *provedAt = uuid.UUID{3}, row.row.freshAt.Time
		return row.provenanceErr
	}
	if len(destinations) != 8 {
		return errors.New("unexpected session destinations")
	}
	createdAt, createdOK := destinations[6].(*pgtype.Timestamptz)
	lastSeenAt, lastSeenOK := destinations[7].(*pgtype.Timestamptz)
	if !createdOK || !lastSeenOK {
		return errors.New("unexpected session destination types")
	}
	*createdAt, *lastSeenAt = row.row.createdAt, row.row.lastSeenAt
	id, idOK := destinations[0].(*pgtype.UUID)
	userID, userOK := destinations[1].(*pgtype.UUID)
	scope, scopeOK := destinations[2].(*string)
	freshAt, freshOK := destinations[3].(*pgtype.Timestamptz)
	idleExpiresAt, idleOK := destinations[4].(*pgtype.Timestamptz)
	expiresAt, expiresOK := destinations[5].(*pgtype.Timestamptz)
	if !idOK || !userOK || !scopeOK || !freshOK || !idleOK || !expiresOK {
		return errors.New("unexpected session destination types")
	}
	*id, *userID, *scope = row.row.id, row.row.userID, row.row.scope
	*freshAt, *idleExpiresAt, *expiresAt = row.row.freshAt, row.row.idleExpiresAt, row.row.absoluteExpiresAt
	if row.incomplete {
		// A NULL fresh_at is the shape a partially written row arrives in.
		*freshAt = pgtype.Timestamptz{}
	}
	return nil
}
