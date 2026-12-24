package managedscript

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/m7kni/brewmdm-control-plane/internal/auth"
	"github.com/m7kni/brewmdm-control-plane/internal/runtimesettings"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/testdb"
)

func TestManagedScriptDetailFreshAuthority(t *testing.T) {
	f := startScriptFixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	pool := f.harness.ApplicationPool()
	reader := seedScriptUserSession(ctx, t, f.harness, "owner")
	user := uuid.MustParse(reader.UserID)
	identity := testdb.EnsureIdentity(ctx, t, pool, user)
	var browser auth.OIDCGeneralSessionV1
	if err := store.WithTx(ctx, pool, pgx.TxOptions{}, func(tx pgx.Tx) (err error) {
		browser, err = auth.MintOIDCGeneralSessionV1(ctx, tx, user, identity, rand.Reader)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	draft := Draft{Interpreter: "zsh", ExecutionContext: ContextRoot, Body: "# first", TimeoutMilliseconds: 10000, OutputBytesPerStream: 1024}
	script, err := f.service.Create(ctx, f.owner, CreateInput{Name: "Authority fixture", Draft: draft})
	if err != nil {
		t.Fatal(err)
	}

	// The first clock read has established a snapshot but no user or session
	// lock yet. Run the other request to commit on the untraced pool there.
	t.Run("renewal during post-commit detail", func(t *testing.T) {
		config := pool.Config()
		var committed, renewed bool
		var refreshErr error
		var state string
		config.ConnConfig.Tracer = afterScriptQuery(func(sql string, err error) {
			var pgErr *pgconn.PgError
			if errors.As(err, &pgErr) {
				state = pgErr.Code
			}
			if err == nil && strings.EqualFold(sql, "commit") {
				committed = true
			}
			if committed && !renewed && err == nil && strings.Contains(sql, "name: DatabaseNow") {
				var session auth.Session
				session, refreshErr = auth.NewStore(pool).AuthorizeSession(ctx, browser.Credentials.SessionToken, browser.Credentials.CSRFToken, auth.GeneralSession)
				renewed = session.ID == browser.Session.ID
			}
		})
		traced, err := pgxpool.NewWithConfig(ctx, config)
		if err != nil {
			t.Fatal(err)
		}
		defer traced.Close()
		next := draft
		next.Body = "# second"
		got, err := NewService(traced).Revise(ctx, browser.Session, script.ID, next)
		if !renewed || refreshErr != nil {
			t.Fatalf("post-commit session renewal: renewed=%t error=%v", renewed, refreshErr)
		}
		stored, readErr := f.service.Get(ctx, browser.Session, script.ID)
		if readErr != nil || stored.LatestRevision != 2 || len(stored.Revisions) != 2 {
			t.Fatalf("expected one committed revision: latest=%d error=%v", stored.LatestRevision, readErr)
		}
		if err != nil || got.LatestRevision != 2 || got.Revisions[0].Body != next.Body || state != "" {
			t.Fatalf("committed revision 2, receipt revision=%d error=%v SQLSTATE=%s", got.LatestRevision, err, state)
		}
	})

	t.Run("shorter lifetime before authority", func(t *testing.T) {
		settings := runtimesettings.NewStore(pool, runtimesettings.Shipped)
		idle := runtimesettings.SessionIdleTimeoutSeconds
		previous := auth.UseGeneralSessionLifetimes(func(ctx context.Context, tx pgx.Tx) (auth.GeneralSessionLifetimes, error) {
			absolute := runtimesettings.SessionAbsoluteLifetimeSeconds
			source, err := settings.ReadInTx(ctx, tx, idle.Key(), absolute.Key())
			if err != nil {
				return auth.GeneralSessionLifetimes{}, err
			}
			value, err := idle.Get(ctx, source)
			if err != nil {
				return auth.GeneralSessionLifetimes{}, err
			}
			lifetime, err := absolute.Get(ctx, source)
			return auth.GeneralSessionLifetimes{Idle: runtimesettings.Seconds(value), Absolute: runtimesettings.Seconds(lifetime)}, err
		})
		t.Cleanup(func() { auth.UseGeneralSessionLifetimes(previous) })
		if _, err := pool.Exec(ctx, `UPDATE sessions SET created_at=now()-interval '1 hour', last_seen_at=now()-interval '20 minutes', idle_expires_at=now()+interval '10 minutes', absolute_expires_at=now()+interval '11 hours' WHERE id=$1`, browser.Session.ID); err != nil {
			t.Fatal(err)
		}
		if _, err := f.service.Get(ctx, browser.Session, script.ID); err != nil {
			t.Fatalf("live before settings change: %v", err)
		}
		config := pool.Config()
		var changed bool
		var updateErr error
		config.ConnConfig.Tracer = afterScriptQuery(func(sql string, err error) {
			if !changed && err == nil && strings.Contains(sql, "name: DatabaseNow") {
				_, updateErr = settings.Update(ctx, f.owner, idle.Key(), json.RawMessage("900"), 0)
				changed = true
			}
		})
		traced, err := pgxpool.NewWithConfig(ctx, config)
		if err != nil {
			t.Fatal(err)
		}
		defer traced.Close()
		_, err = NewService(traced).Get(ctx, browser.Session, script.ID)
		if !changed || updateErr != nil {
			t.Fatalf("concurrent setting change: changed=%t error=%v", changed, updateErr)
		}
		if !errors.Is(err, ErrForbidden) {
			t.Fatalf("20-minute idle session after 15-minute timeout committed: got %v, want forbidden", err)
		}
	})
}
