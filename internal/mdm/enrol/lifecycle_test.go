package enrol

import (
	"context"
	"crypto/sha256"
	"testing"
	"time"
)

func TestTransactionalProfileIssuanceUsesExactDatabaseTimeAndRollsBack(t *testing.T) {
	t.Parallel()
	h := identityTestDatabase(t)
	ctx := context.Background()
	tx, err := h.ApplicationPool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	issuance, digest, err := ReserveProfileIssuance(ctx, tx, AccessRights, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(issuance.challenge) != 43 || digest != sha256.Sum256([]byte(issuance.challenge)) {
		t.Fatal("invalid opaque challenge reservation")
	}
	var issued, expires time.Time
	if err := tx.QueryRow(ctx, `SELECT rights.issued_at, challenge.expires_at FROM mdm_issued_profile_rights rights JOIN mdm_scep_challenges challenge ON challenge.digest=rights.challenge_sha256 WHERE rights.challenge_sha256=$1`, digest[:]).Scan(&issued, &expires); err != nil {
		t.Fatal(err)
	}
	if !issued.Equal(now) || !expires.Equal(now.Add(15*time.Minute)) {
		t.Fatal("reservation time differs from transaction database clock")
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT count(*) FROM mdm_scep_challenges`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("rollback count=%d err=%v", count, err)
	}
}
