package auth

import (
	"context"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"testing"
	"time"
)

type summaryQuerier interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

func assertSignInSummary(ctx context.Context, t *testing.T, q summaryQuerier, userID, sessionID, method string) {
	t.Helper()
	var actualSession, actualMethod string
	var exactTime bool
	err := q.QueryRow(ctx, `SELECT summary.session_id::text,summary.method,summary.signed_in_at=s.created_at FROM auth_user_sign_in_summaries summary JOIN sessions s ON s.id=summary.session_id WHERE summary.user_id=$1`, userID).Scan(&actualSession, &actualMethod, &exactTime)
	if err != nil || actualSession != sessionID || actualMethod != method || !exactTime {
		t.Fatalf("summary session=%s method=%s exactTime=%v err=%v; want %s %s", actualSession, actualMethod, exactTime, err, sessionID, method)
	}
}

func TestSignInSummaryIgnoresActivityRecoveryRollbackAndCleanup(t *testing.T) {
	t.Parallel()
	h := startAuthSchema(t)
	ctx := context.Background()
	user := uuid.New()
	first, newer, recovery := uuid.New(), uuid.New(), uuid.New()
	if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO users(id,role,state) VALUES($1,'owner','active')`, user); err != nil {
		t.Fatal(err)
	}
	oldTime := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, r := range []struct {
		id    uuid.UUID
		scope string
		at    time.Time
	}{{first, "general", oldTime}, {newer, "general", oldTime.Add(time.Hour)}, {recovery, "recovery", oldTime.Add(2 * time.Hour)}} {
		token, csrf := secretDigest("token", []byte(r.id.String())), secretDigest("csrf", []byte(r.id.String()))
		if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO sessions(id,user_id,scope,token_digest,csrf_digest,created_at,fresh_at,last_seen_at,idle_expires_at,absolute_expires_at) VALUES($1,$2,$3,$4,$5,$6,$6,$6,'infinity','infinity')`, r.id, user, r.scope, token[:], csrf[:], r.at); err != nil {
			t.Fatal(err)
		}
	}
	record := func(id uuid.UUID, method SignInMethod, commit bool) error {
		tx, err := h.ApplicationPool().Begin(ctx)
		if err != nil {
			return err
		}
		defer func() { _ = tx.Rollback(ctx) }()
		if err = recordSuccessfulSignInTx(ctx, tx, id, user, method); err != nil {
			return err
		}
		if commit {
			return tx.Commit(ctx)
		}
		return nil
	}
	if err := record(first, "passkey", true); err != nil {
		t.Fatal(err)
	}
	if _, err := h.ApplicationPool().Exec(ctx, `UPDATE sessions SET last_seen_at=clock_timestamp(),fresh_at=clock_timestamp() WHERE user_id=$1`, user); err != nil {
		t.Fatal(err)
	}
	assertSignInSummary(ctx, t, h.ApplicationPool(), user.String(), first.String(), "passkey")
	if err := record(recovery, "email", true); err == nil {
		t.Fatal("recovery recorded as general sign-in")
	}
	if err := record(newer, "sso", false); err != nil {
		t.Fatal(err)
	}
	assertSignInSummary(ctx, t, h.ApplicationPool(), user.String(), first.String(), "passkey")
	if err := record(newer, "sso", true); err != nil {
		t.Fatal(err)
	}
	if err := record(first, "development", true); err != nil {
		t.Fatal(err)
	}
	assertSignInSummary(ctx, t, h.ApplicationPool(), user.String(), newer.String(), "sso")
	// Source-session deletion must not erase or block the latest authentication fact.
	if _, err := h.AdminPool().Exec(ctx, `DELETE FROM sessions WHERE user_id=$1`, user); err != nil {
		t.Fatal(err)
	}
	var method string
	var at time.Time
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT method,signed_in_at FROM auth_user_sign_in_summaries WHERE user_id=$1`, user).Scan(&method, &at); err != nil || method != "sso" || !at.Equal(oldTime.Add(time.Hour)) {
		t.Fatalf("cleanup summary=%s %v err=%v", method, at, err)
	}
}
