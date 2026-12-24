package retention

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/m7kni/brewmdm-control-plane/internal/store"
	"github.com/m7kni/brewmdm-control-plane/internal/store/retentiondb"
)

// Equality is expired for refusal slots (unlike several historical classes).
// Exercise the same deletion function and real SQL relation as Service.Run,
// with one database observation supplying all boundary timestamps.
func TestADERefusalDeletionExpiresEqualityAndHonoursBatch(t *testing.T) {
	t.Parallel()
	h := startRetentionSchema(t)
	ctx := context.Background()
	var cutoff time.Time
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&cutoff); err != nil {
		t.Fatal(err)
	}
	for i, reason := range []string{"update-not-supported", "update-device-id-unavailable", "catalogue-unavailable"} {
		received := cutoff.Add(time.Duration(i-1) * time.Microsecond)
		if _, err := h.ApplicationPool().Exec(ctx, `INSERT INTO mdm_ade_minimum_refusal_slots(reason,attempt_id,received_at,minimum_os,observed_os) VALUES($1,$2,$3,'27','26')`, reason, uuid.New(), received); err != nil {
			t.Fatal(err)
		}
	}
	for _, want := range []int64{1, 1, 0} {
		err := store.WithTx(ctx, h.ApplicationPool(), pgx.TxOptions{}, func(tx pgx.Tx) error {
			count, err := deleteClass(ctx, tx, retentiondb.New(tx), ADEMinimumRefusals, cutoff, cutoff, 1)
			if err != nil {
				return err
			}
			if count != want {
				t.Fatalf("affected=%d want=%d", count, want)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	var retained string
	if err := h.ApplicationPool().QueryRow(ctx, `SELECT reason FROM mdm_ade_minimum_refusal_slots`).Scan(&retained); err != nil || retained != "catalogue-unavailable" {
		t.Fatalf("boundary survivor=%q error=%v", retained, err)
	}
}
